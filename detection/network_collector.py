#!/usr/bin/env python3
# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded network collection for the isolated SOC lab (stage 1)."""
import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import uuid


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def digest(path):
    result = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(block)
    return result.hexdigest()


def command_for(executable, interface, duration, max_kb, max_files, directory):
    return [executable, '-i', interface, '-b', f'duration:{duration}',
            '-b', f'filesize:{max_kb}', '-b', 'printname:stdout',
            '-a', f'files:{max_files}', '-w', str(directory / 'traffic.pcapng')]


def save_manifest(directory, manifest):
    target = directory / 'capture_manifest.json'
    temporary = directory / '.capture_manifest.tmp'
    temporary.write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
    temporary.replace(target)


def add_closed_file(directory, name, manifest):
    path = Path(name.strip())
    if not path.is_absolute():
        path = directory / path
    if path.is_symlink() or path.resolve().parent != directory.resolve():
        raise ValueError(f'Unexpected capture path: {name}')
    if path.suffix != '.pcapng' or not path.is_file():
        raise ValueError(f'Invalid capture path: {name}')
    if any(entry['file'] == path.name for entry in manifest['captures']):
        return False
    manifest['captures'].append({'file': path.name, 'bytes': path.stat().st_size,
                                 'sha256': digest(path), 'registered_utc': utc_now()})
    save_manifest(directory, manifest)
    return True


def collect(root, interface, duration, max_kb, max_files, executable='dumpcap'):
    root = root.expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    if not shutil.which(executable):
        raise RuntimeError(f'Dumpcap not found: {executable}')
    # Conservative reserve; the filesize threshold is not a hard byte limit.
    if shutil.disk_usage(root).free < (max_kb * max_files * 1000 * 2 + 512 * 1024**2):
        raise RuntimeError('Insufficient free disk space for this bounded capture session')
    directory = root / ('session_' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '_' + uuid.uuid4().hex[:8])
    directory.mkdir(mode=0o700)
    manifest = {'schema_version': '1.0', 'collector_version': '0.1.0',
                'interface': interface, 'started_utc': utc_now(), 'status': 'running',
                'duration_seconds': duration, 'max_file_kb': max_kb, 'max_files': max_files,
                'captures': []}
    save_manifest(directory, manifest)
    print(f'Session: {directory}', flush=True)
    process = None
    interrupted = False
    old_handlers = {}

    def stop(signum, frame):
        nonlocal interrupted
        interrupted = True
        if process is not None and process.poll() is None:
            process.send_signal(signal.SIGINT)

    try:
        # Separate process group so Ctrl+C is handled and forwarded once by Python.
        for sig in (signal.SIGINT, signal.SIGTERM):
            old_handlers[sig] = signal.signal(sig, stop)
        process = subprocess.Popen(command_for(executable, interface, duration, max_kb, max_files, directory),
                                   stdout=subprocess.PIPE, stderr=None, text=True, encoding='utf-8',
                                   errors='strict', start_new_session=True)
        if interrupted and process.poll() is None:
            process.send_signal(signal.SIGINT)
        with process.stdout:
            for line in process.stdout:
                if line.strip() and add_closed_file(directory, line, manifest):
                    print(f"Closed capture: {manifest['captures'][-1]['file']}", flush=True)
        code = process.wait()
        manifest['dumpcap_exit_code'] = code
        # Never infer file completion from directory contents. Unannounced files
        # are retained, but not registered as closed evidence.
        registered = {entry['file'] for entry in manifest['captures']}
        manifest['unregistered_files'] = sorted(p.name for p in directory.glob('*.pcapng') if p.name not in registered)
        complete = code == 0 and not manifest['unregistered_files'] and len(registered) == max_files
        manifest['status'] = 'interrupted' if interrupted else ('complete' if complete else 'incomplete')
    except BaseException as error:
        manifest['status'] = 'error'
        manifest['error'] = str(error)
        raise
    finally:
        if process is not None and process.poll() is None:
            process.send_signal(signal.SIGINT)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        for sig, handler in old_handlers.items():
            signal.signal(sig, handler)
        manifest['finished_utc'] = utc_now()
        save_manifest(directory, manifest)
    print(f"Status: {manifest['status']} | Closed captures: {len(manifest['captures'])}", flush=True)
    return directory, manifest


def bounded_int(value):
    result = int(value)
    if not 1 <= result <= 100:
        raise argparse.ArgumentTypeError('Expected an integer between 1 and 100')
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parent / 'live' / 'captures')
    parser.add_argument('--interface', default='enp0s3')
    parser.add_argument('--duration', type=bounded_int, default=30)
    parser.add_argument('--max-files', type=bounded_int, default=3)
    parser.add_argument('--max-kb', type=int, choices=range(1000, 10001, 1000), default=10000)
    args = parser.parse_args(argv)
    try:
        _, manifest = collect(args.root, args.interface, args.duration, args.max_kb, args.max_files)
        return 0 if manifest['status'] == 'complete' else 2
    except (OSError, RuntimeError, ValueError) as error:
        print(f'Collector error: {error}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
