#!/usr/bin/env python3
# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Plan bounded overlapping network evidence windows for completed lab sessions."""
import argparse
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_CEILING
import hashlib
import json
from pathlib import Path
import sys
import subprocess
import tempfile

from evidence_manager import capture_inputs, prepare, read_manifest, validate_completed_capture

VERSION = '0.1.1'
ROOT = Path(__file__).resolve().parent
RULES = ('port_scan', 'service_discovery', 'ssh_failed', 'icmp_anomaly', 'http_suspicious')


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError('Expected an ISO 8601 timestamp')
    t = datetime.fromisoformat(value)
    if t.tzinfo is None or t.utcoffset() is None:
        raise ValueError('Timestamp must contain a UTC offset')
    return t.astimezone(timezone.utc)


def configuration(path):
    raw = Path(path).read_bytes()
    config = json.loads(raw)
    windows = {}
    for rule in RULES:
        try:
            val = config[rule]['window_seconds']
            if isinstance(val, bool):
                raise ValueError('Boolean window')
            seconds = Decimal(str(val))
            if not seconds.is_finite() or not 0 < seconds <= 86400:
                raise ValueError('Window outside supported range (0, 86400]')
            windows[rule] = str(seconds)
        except (KeyError, TypeError, InvalidOperation, ValueError) as exc:
            raise ValueError(f'Invalid configured window: {rule}') from exc
    lookback = int(max(map(Decimal, windows.values())).to_integral_value(rounding=ROUND_CEILING))
    return windows, lookback, hashlib.sha256(raw).hexdigest()


def session_info(directory):
    m, source = read_manifest(directory, 'capture_manifest.json')
    if m.get('status') != 'complete':
        return None
    validate_completed_capture(directory, m)
    start, finish = timestamp(m['started_utc']), timestamp(m['finished_utc'])
    if finish <= start:
        raise ValueError(f'Invalid session interval: {directory}')
    if not isinstance(m.get('interface'), str) or not m['interface']:
        raise ValueError(f'Invalid interface: {directory}')
    return {'path': str(directory), 'manifest_sha256': source['sha256'],
            'interface': m['interface'], 'start': start, 'finish': finish}


def plan(capture_root, target_session, config):
    root = Path(capture_root).resolve(strict=True)
    target = Path(target_session).resolve(strict=True)
    if target.parent != root or not target.name.startswith('session_'):
        raise ValueError('Target must be a session directory directly inside capture root')
    windows, lookback, config_hash = configuration(config)
    current = session_info(target)
    if current is None:
        raise ValueError('Target session must be complete')
    start = current['start'] - timedelta(seconds=lookback)
    end = current['finish']
    selected, skipped = [], []
    for path in sorted(root.glob('session_*')):
        if path.is_symlink() or not path.is_dir():
            raise ValueError(f'Unsafe session directory: {path}')
        info = session_info(path)
        if info is None:
            skipped.append({'path': str(path), 'reason': 'not_complete'})
            continue
        if info['interface'] != current['interface']:
            continue
        if info['finish'] <= start or info['start'] >= end:
            continue
        if info['finish'] > end:
            raise ValueError(f'Session overlaps target cutoff: {path}')
        selected.append(info)
    selected.sort(key=lambda i: (i['start'], i['finish'], i['path']))
    if not any(i['path'] == str(target) for i in selected):
        raise ValueError('Target session not selected')
    gaps = []
    cursor = start
    for i, item in enumerate(selected):
        if i and item['start'] < selected[i-1]['finish']:
            raise ValueError('Overlapping session intervals; cannot exclude duplicate collection')
        if item['start'] > cursor:
            gaps.append({'start_utc': cursor.isoformat(), 'end_utc': item['start'].isoformat(),
                         'seconds': (item['start']-cursor).total_seconds()})
        cursor = max(cursor, item['finish'])
    if cursor < end:
        gaps.append({'start_utc': cursor.isoformat(), 'end_utc': end.isoformat(),
                     'seconds': (end-cursor).total_seconds()})
    # Validate selected manifests and inventory using the existing manager.
    captures, manifests = capture_inputs([Path(x['path']) for x in selected])
    expected = {x['path']: x['manifest_sha256'] for x in selected}
    if any(expected[str(Path(m['path']).parent)] != m['sha256'] for m in manifests):
        raise ValueError('Capture manifest changed during planning')
    return {'schema_version': '1.0', 'window_manager_version': VERSION,
            'status': 'planned', 'target_session': str(target), 'interface': current['interface'],
            'configuration_sha256': config_hash, 'rule_windows_seconds': windows,
            'lookback_seconds': lookback, 'requested_start_utc': start.isoformat(),
            'requested_end_utc': end.isoformat(),
            'sessions': [{'path': x['path'], 'manifest_sha256': x['manifest_sha256'],
                          'started_utc': x['start'].isoformat(), 'finished_utc': x['finish'].isoformat()} for x in selected],
            'capture_count': len(captures), 'nominal_gaps': gaps,
            'nominal_coverage_complete': not gaps, 'skipped_incomplete_sessions': skipped,
            'limitations': ['Whole completed sessions are selected, not exact packet-time slices.',
                            'Collector timestamps are not packet coverage or packet loss guarantees.',
                            'Network-only planning; SSH temporal selection is not implemented.',
                            'No cross-window deduplication, continuous acquisition or publication.']}


def prepare_network(result, output_root, executable='mergecap'):
    # Reuse the existing evidence manager. It verifies hashes on copied bytes.
    sessions = [Path(s['path']) for s in result['sessions']]
    for s in result['sessions']:
        _, p = read_manifest(Path(s['path']), 'capture_manifest.json')
        if p['sha256'] != s['manifest_sha256']:
            raise ValueError('Capture manifest changed after planning')
    output_root = Path(output_root).resolve()
    output_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Do not expose a batch until its selected manifests match the plan.
    with tempfile.TemporaryDirectory(prefix='.window-', dir=output_root) as stage:
        batch, manifest = prepare(sessions, None, Path(stage), executable)
        if {m['path']: m['sha256'] for m in manifest['capture_manifests']} != {
                str(Path(s['path']) / 'capture_manifest.json'): s['manifest_sha256'] for s in result['sessions']}:
            raise ValueError('Capture manifest changed during preparation')
        note = batch / 'window_plan.json'
        note.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
        note.chmod(0o600)
        destination = output_root / batch.name
        if destination.exists():
            raise ValueError('Window batch already exists')
        batch.rename(destination)
    return destination


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--capture-root', type=Path, default=ROOT/'live/captures')
    p.add_argument('--target-session', type=Path, required=True)
    p.add_argument('--config', type=Path, default=ROOT/'config/lab.json')
    p.add_argument('--prepare-network', action='store_true', help='Explicitly prepare an offline network-only batch')
    p.add_argument('--output-root', type=Path, default=ROOT/'live/window_batches')
    p.add_argument('--mergecap', default='mergecap')
    a = p.parse_args(argv)
    try:
        result = plan(a.capture_root, a.target_session, a.config)
        if a.prepare_network:
            result['offline_batch'] = str(prepare_network(result, a.output_root, a.mergecap))
        print(json.dumps(result, indent=2))
        return 0
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        print(f'Window manager error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
