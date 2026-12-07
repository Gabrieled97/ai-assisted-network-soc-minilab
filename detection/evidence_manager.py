#!/usr/bin/env python3
# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Prepare a bounded, verified offline evidence batch for the SOC lab."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import uuid

VERSION = '0.1.2'
ROOT = Path(__file__).resolve().parent / 'live'
RESERVE = 512 * 1024**2
HEX = re.compile(r'[0-9a-f]{64}')


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def digest(path):
    with path.open('rb') as stream:
        h = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
        return h.hexdigest()


def number(value, label, minimum=0):
    if type(value) is not int or value < minimum:
        raise ValueError(f'Invalid {label}: {value!r}')
    return value


def read_manifest(directory, name):
    path = directory / name
    if path.is_symlink() or not path.is_file():
        raise ValueError(f'Missing or unsafe manifest: {path}')
    raw = path.read_bytes()
    manifest = json.loads(raw)
    if not isinstance(manifest, dict) or manifest.get('schema_version') != '1.0':
        raise ValueError(f'Unsupported manifest: {path}')
    return manifest, {'path': str(path), 'sha256': hashlib.sha256(raw).hexdigest()}


def entry_path(directory, entry, suffix):
    name = entry['file']
    if not isinstance(name, str) or Path(name).name != name or not name.endswith(suffix):
        raise ValueError(f'Unsafe evidence name: {name!r}')
    path = directory / name
    if path.is_symlink() or not path.is_file():
        raise ValueError(f'Missing or unsafe evidence: {path}')
    number(entry['bytes'], 'bytes', 1)
    if not isinstance(entry['sha256'], str) or not HEX.fullmatch(entry['sha256']):
        raise ValueError(f'Invalid SHA-256: {path}')
    return path


def validate_completed_capture(directory, m):
    """Accept a finished session or a sealed group of collector-announced closed files."""
    if m.get('status') != 'complete' or m.get('unregistered_files') != []:
        raise ValueError(f'Capture session is not complete: {directory}')
    if m.get('capture_kind') != 'closed_segment_group':
        if m.get('capture_kind') is not None or m.get('dumpcap_exit_code') != 0:
            raise ValueError(f'Invalid completed capture: {directory}')
        return
    if m.get('dumpcap_exit_code') is not None:
        raise ValueError('Segment group must not claim a Dumpcap exit code')
    source, provenance = read_manifest(directory, 'source_manifest.json')
    if source.get('status') not in ('running', 'complete'):
        raise ValueError('Invalid source collector snapshot status')
    if provenance['sha256'] != m['source_manifest_sha256']:
        raise ValueError('Source manifest snapshot changed')
    first = number(m['source_first_index'], 'source_first_index')
    entries = m['captures']
    if not entries or source['captures'][first:first + len(entries)] != entries:
        raise ValueError('Segment group does not match registered closed files')
    if m['interface'] != source['interface']:
        raise ValueError('Segment group interface mismatch')
    expected_start = source['started_utc'] if first == 0 else source['captures'][first-1]['registered_utc']
    if m['started_utc'] != expected_start or m['finished_utc'] != entries[-1]['registered_utc']:
        raise ValueError('Segment group nominal boundaries mismatch')


def capture_inputs(sessions):
    records, manifests, seen = [], [], set()
    for directory in sessions:
        directory = directory.resolve(strict=True)
        if directory in seen:
            raise ValueError(f'Duplicate session: {directory}')
        seen.add(directory)
        m, provenance = read_manifest(directory, 'capture_manifest.json')
        validate_completed_capture(directory, m)
        entries = m['captures']
        if not isinstance(entries, list) or len(entries) != number(m['max_files'], 'max_files', 1):
            raise ValueError(f'Capture count mismatch: {directory}')
        paths = [entry_path(directory, e, '.pcapng') for e in entries]
        if len(set(paths)) != len(paths):
            raise ValueError(f'Duplicate capture entry: {directory}')
        if set(paths) != set(directory.glob('*.pcapng')):
            raise ValueError(f'Unregistered capture found: {directory}')
        manifests.append(provenance | {'started_utc': m['started_utc'], 'finished_utc': m['finished_utc'], 'interface': m['interface']} | ({'capture_kind': 'closed_segment_group', 'source_manifest_sha256': m['source_manifest_sha256'], 'source_session': m['source_session']} if m.get('capture_kind') == 'closed_segment_group' else {}))
        records.extend(zip(paths, entries))
    if not records:
        raise ValueError('At least one closed capture is required')
    if len({m['interface'] for m in manifests}) != 1:
        raise ValueError('Mixed capture interfaces are not supported')
    return records, manifests


def ssh_inputs(directory):
    if directory is None:
        return [], None
    directory = directory.resolve(strict=True)
    m, provenance = read_manifest(directory, 'ssh_manifest.json')
    records, seen, ends = [], set(), {}
    for e in m['chunks']:
        path = entry_path(directory, e, '.log')
        dev = number(e['source_device'], 'source_device')
        ino = number(e['source_inode'], 'source_inode', 1)
        start = number(e['start_offset'], 'start_offset')
        end = number(e['end_offset'], 'end_offset', 1)
        number(e['lines'], 'lines', 1)
        expected = f"auth_{dev}_{ino}_{start}_{end}_{e['sha256']}.log"
        if path.name != expected or end - start != e['bytes'] or path in seen:
            raise ValueError(f'Invalid SSH chunk: {path}')
        key = (dev, ino)
        if key in ends and start != ends[key]:
            raise ValueError(f'Noncontiguous SSH chunks: {path}')
        ends[key] = end
        seen.add(path)
        records.append((path, e))
    return records, provenance | {'source': m['source'], 'cursor': m['cursor']}


def verified_copy(source, entry, target, is_log=False):
    # Copy first, then verify the exact bytes that will be used. Never modify inputs.
    shutil.copyfile(source, target)
    target.chmod(0o600)
    if target.stat().st_size != entry['bytes'] or digest(target) != entry['sha256']:
        raise ValueError(f'Evidence size or SHA-256 mismatch: {source}')
    if is_log:
        data = target.read_bytes()  # Collector chunks are bounded to 1 MiB.
        if not data.endswith(b'\n') or data.count(b'\n') != entry['lines']:
            raise ValueError(f'SSH line count or boundary mismatch: {source}')
    return {'source_path': str(source), **entry}


def merge(paths, target, executable):
    command = [executable, '-F', 'pcapng', '-w', str(target), *map(str, paths)]
    result = subprocess.run(command, capture_output=True, text=True, timeout=120)
    if result.returncode or not target.is_file() or not target.stat().st_size:
        raise RuntimeError(f'Mergecap failed ({result.returncode}): {result.stderr.strip()}')
    target.chmod(0o600)
    return result.stderr.strip()


def prepare(sessions, ssh_root, output_root, executable='mergecap', *, ssh_window=None, ssh_settings=None):
    from ssh_temporal_window import bounds, select
    if ssh_window is not None:
        bounds(*ssh_window)
    captures, capture_manifests = capture_inputs(sessions)
    logs, ssh_manifest = ssh_inputs(ssh_root)
    output_root = output_root.expanduser().resolve()
    output_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    total_capture_bytes = sum(e['bytes'] for _, e in captures)
    total_log_bytes = sum(e['bytes'] for _, e in logs)
    if shutil.disk_usage(output_root).free < RESERVE + 3 * total_capture_bytes + total_log_bytes:
        raise RuntimeError('Insufficient free space for verified copies and merged evidence')
    batch = 'batch_' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '_' + uuid.uuid4().hex[:8]
    final = output_root / batch
    stage = Path(tempfile.mkdtemp(prefix='.pending-', dir=output_root))
    try:
        raw = stage / 'raw'
        raw.mkdir(mode=0o700)
        copies = stage / 'verified_sources'
        copies.mkdir(mode=0o700)
        capture_records, log_records, paths = [], [], []
        for i, (path, entry) in enumerate(captures):
            target = copies / f'{i:06d}.pcapng'
            capture_records.append(verified_copy(path, entry, target))
            paths.append(target)
        selections = []
        for path, entry in logs:
            if ssh_window is None:
                log_records.append(verified_copy(path, entry, raw / path.name, is_log=True))
            else:
                verified = copies / path.name
                verified_copy(path, entry, verified, is_log=True)
                derived, selection = select(verified, path, entry, raw, *ssh_window, ssh_settings or {})
                selections.append(selection)
                if derived is not None:
                    log_records.append(derived)
        merged = raw / 'traffic_merged.pcapng'
        merge_warning = merge(paths, merged, executable)
        # Original PCAPNGs stay in their collector directories; temporary copies
        # are not included in the analysis dataset (would double-count packets).
        shutil.rmtree(copies)
        manifest = {'schema_version': '1.0', 'manager_version': VERSION,
                    'batch_id': batch, 'created_utc': utc_now(), 'status': 'ready',
                    'selection_policy': ('explicit_sealed_groups_and_committed_ssh_snapshot' if any(m.get('capture_kind') == 'closed_segment_group' for m in capture_manifests) else 'explicit_completed_sessions_and_committed_ssh_snapshot'),
                    'temporal_alignment_validated': False,
                    'capture_manifests': capture_manifests, 'ssh_manifest': ssh_manifest,
                    'captures': capture_records, 'ssh_chunks': log_records,
                    'merged_capture': {'file': merged.name, 'bytes': merged.stat().st_size, 'sha256': digest(merged)},
                    'mergecap_stderr': merge_warning,
                    'limitations': ['No automatic window selection or cross-batch deduplication.',
                                    'SSH chunks are a snapshot of all committed chunks, not time-filtered.',
                                    'Source capture hashes are retained; merged frame numbers differ from originals.']}
        if ssh_window is not None:
            manifest['selection_policy'] += '_ssh_timestamp_filtered'
            manifest['ssh_temporal_selection'] = {
                'version':'0.1.0', 'start_utc':ssh_window[0], 'end_utc':ssh_window[1],
                'interval':'start_inclusive_end_exclusive', 'source_chunks':selections,
                'counts': {key:sum(r[key] for r in selections) for key in
                           ('included_lines','before_window_lines','at_or_after_window_lines','ignored_non_auth_lines')},
                'coverage_validated':False}
            manifest['limitations'][1] = ('SSH password records selected by timestamp from committed chunks only; '
                                          'late arrivals and clock/coverage gaps are not ruled out. Original logs retained.')
        (stage / 'evidence_manifest.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
        (stage / 'evidence_manifest.json').chmod(0o600)
        stage.rename(final)
    finally:
        if stage.exists():
            shutil.rmtree(stage)
    return final, manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--session', type=Path, action='append', required=True, help='Completed capture session directory (repeatable)')
    parser.add_argument('--ssh-root', type=Path, help='Optional SSH collector directory; includes all committed chunks')
    parser.add_argument('--output-root', type=Path, default=ROOT / 'evidence_batches')
    args = parser.parse_args(argv)
    try:
        final, manifest = prepare(args.session, args.ssh_root, args.output_root)
        print(f'Batch: {final}')
        print(f"Verified captures: {len(manifest['captures'])}")
        print(f"Verified SSH chunks: {len(manifest['ssh_chunks'])}")
        print(f'Raw dataset: {final / "raw"}')
        print('Status: ready | Temporal alignment not validated')
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f'Evidence manager error: {error}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
