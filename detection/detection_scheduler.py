#!/usr/bin/env python3
# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the existing SOC Detection Engine against a verified, prepared batch.

This version performs one explicitly requested analysis. It neither publishes
alerts nor selects overlapping time windows.
"""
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

VERSION = '0.1.0'
ROOT = Path(__file__).resolve().parent
REPORTS = ('alerts.json', 'run_report.json', 'summary.txt', 'triage_input.json')
HEX = re.compile(r'[0-9a-f]{64}')
RESERVE = 512 * 1024**2


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def read_json(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f'Missing or unsafe JSON file: {path}')
    result = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(result, dict):
        raise ValueError(f'Expected JSON object: {path}')
    return result


def atomic_json(path, data):
    # The manifest is the completion marker, not the presence of report files.
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent,
                                     prefix='.manifest-', delete=False) as stream:
        temp = Path(stream.name)
        try:
            json.dump(data, stream, indent=2, ensure_ascii=False)
            stream.write('\n')
            stream.flush()
        except BaseException:
            temp.unlink(missing_ok=True)
            raise
    try:
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def verify_batch(batch):
    manifest_path = batch / 'evidence_manifest.json'
    manifest = read_json(manifest_path)
    if (manifest.get('schema_version') != '1.0' or manifest.get('status') != 'ready'
            or manifest.get('batch_id') != batch.name):
        raise ValueError('Evidence batch is not ready or has an invalid identity/schema')
    raw = batch / 'raw'
    if raw.is_symlink() or not raw.is_dir():
        raise ValueError('Missing or unsafe raw directory')
    merged = manifest['merged_capture']
    logs = manifest['ssh_chunks']
    if not isinstance(logs, list):
        raise ValueError('Invalid SSH chunk list')
    verified = {}
    for i, entry in enumerate([merged, *logs]):
        name = entry['file']
        if (not isinstance(name, str) or Path(name).name != name
                or (i == 0 and name != 'traffic_merged.pcapng')
                or (i != 0 and not name.endswith('.log')) or name in verified):
            raise ValueError(f'Invalid or duplicate raw filename: {name!r}')
        size = entry['bytes']
        sha = entry['sha256']
        if type(size) is not int or size < 1 or not isinstance(sha, str) or not HEX.fullmatch(sha):
            raise ValueError(f'Invalid evidence metadata: {name}')
        path = raw / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size != size or digest(path) != sha:
            raise ValueError(f'Raw evidence size/SHA-256 mismatch: {path}')
        verified[name] = {'bytes': size, 'sha256': sha}
    if {p.name for p in raw.iterdir()} != set(verified):
        raise ValueError('Raw directory contains unregistered files or directories')
    return {'batch_id': manifest['batch_id'], 'manifest_sha256': digest(manifest_path),
            'temporal_alignment_validated': manifest.get('temporal_alignment_validated') is True,
            'raw_files': verified}


def verify_reports(output, inputs):
    files = {}
    for name in REPORTS:
        path = output / name
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise ValueError(f'Missing or empty report: {name}')
        files[name] = {'bytes': path.stat().st_size, 'sha256': digest(path)}
    report = read_json(output / 'run_report.json')
    alerts = read_json(output / 'alerts.json')
    triage = read_json(output / 'triage_input.json')
    if any(obj.get('schema_version') != '1.0' for obj in (report, alerts, triage)):
        raise ValueError('Unsupported report schema')
    items = report.get('alerts')
    if not isinstance(items, list) or items != alerts.get('alerts') or items != triage.get('alerts'):
        raise ValueError('Alert lists disagree across reports')
    if report.get('evidence_verification', {}).get('status') != 'passed':
        raise ValueError('Detection Engine evidence verification did not pass')
    extraction = report['extraction_manifest']
    if extraction.get('producer') != 'tshark':
        raise ValueError('Expected canonical TShark extraction')
    extracted = {}
    for name, sha in [(e['capture'], e['capture_sha256']) for e in extraction['captures']] + [(e['file'], e['sha256']) for e in extraction['logs']]:
        if name in extracted:
            raise ValueError('Duplicate extraction entry')
        extracted[name] = sha
    if extracted != {name: info['sha256'] for name, info in inputs['raw_files'].items()}:
        raise ValueError('Extraction evidence differs from verified batch')
    packet_rows = report['summary']['packet_rows']
    if type(packet_rows) is not int or packet_rows < 0:
        raise ValueError('Invalid packet count')
    return {'engine_version': report['engine_version'], 'packet_rows': packet_rows,
            'alert_count': len(items), 'reports': files}


def run_batch(batch, project_root=ROOT, config=None, tshark='tshark', timeout=300):
    batch = Path(batch).resolve(strict=True)
    project_root = Path(project_root).resolve(strict=True)
    config = Path(config or project_root / 'config/lab.json').resolve(strict=True)
    engine = project_root / 'run.py'
    if not engine.is_file() or not config.is_file():
        raise ValueError('Detection Engine or configuration missing')
    if not 1 <= timeout <= 3600:
        raise ValueError('Timeout must be between 1 and 3600 seconds')
    inputs = verify_batch(batch)
    if shutil.disk_usage(batch).free < RESERVE:
        raise RuntimeError('Insufficient free space (512 MiB reserve)')
    runs = batch / 'scheduled_runs'
    runs.mkdir(mode=0o700, exist_ok=True)
    if runs.is_symlink() or not runs.is_dir():
        raise ValueError('Unsafe scheduled_runs directory')
    run = runs / ('run_' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '_' + uuid.uuid4().hex[:8])
    run.mkdir(mode=0o700)
    manifest_path = run / 'scheduler_manifest.json'
    state = {'schema_version': '1.0', 'scheduler_version': VERSION,
             'run_id': run.name, 'status': 'running', 'started_utc': utc_now(),
             'inputs': inputs, 'publication_enabled': False,
             'limitations': ['Explicit single-batch analysis; no automatic window selection.',
                             'No cross-batch alert deduplication or publication.',
                             'Temporal alignment is inherited from the Evidence Manager, not established here.']}
    try:
        snapshot = run / 'config.json'
        shutil.copyfile(config, snapshot)
        state['configuration_sha256'] = digest(snapshot)
        state['configuration_source'] = str(config)
        command = [sys.executable, str(engine), 'run', '--raw-dir', str(batch / 'raw'),
                   '--processed-dir', str(run / 'processed'), '--output', str(run / 'alerts'),
                   '--config', str(snapshot), '--tshark', tshark]
        state['command'] = command
        atomic_json(manifest_path, state)
        with (run / 'engine_stdout.txt').open('wb') as stdout, (run / 'engine_stderr.txt').open('wb') as stderr:
            result = subprocess.run(command, cwd=project_root, stdout=stdout, stderr=stderr, timeout=timeout)
        state['engine_exit_code'] = result.returncode
        if result.returncode:
            raise RuntimeError(f'Detection Engine exited with code {result.returncode}')
        if verify_batch(batch) != inputs or digest(snapshot) != state['configuration_sha256']:
            raise ValueError('Inputs changed during analysis')
        state.update(verify_reports(run / 'alerts', inputs))
        state['status'] = 'complete'
    except (Exception, KeyboardInterrupt) as error:
        state['status'] = 'failed'
        state['error'] = f'{type(error).__name__}: {error}'
    state['finished_utc'] = utc_now()
    atomic_json(manifest_path, state)
    return run, state


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--batch', type=Path, required=True)
    parser.add_argument('--config', type=Path)
    parser.add_argument('--tshark', default='tshark')
    parser.add_argument('--timeout', type=int, default=300)
    args = parser.parse_args(argv)
    try:
        run, state = run_batch(args.batch, config=args.config, tshark=args.tshark, timeout=args.timeout)
        print(f'Run: {run}')
        print(f"Status: {state['status']}")
        if state['status'] != 'complete':
            print(state.get('error', 'Analysis failed'), file=sys.stderr)
            return 2
        print(f"Packets analyzed: {state['packet_rows']}")
        print(f"Alerts: {state['alert_count']}")
        print(f"Reports: {run / 'alerts'}")
        print('Publication: disabled')
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as error:
        print(f'Detection scheduler error: {error}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
