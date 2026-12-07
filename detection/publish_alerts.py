# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Publish immutable Detection Engine snapshots to the shared inbox."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time


def atomic_bytes(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix='.tmp-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def publish(source, exchange):
    # The source is a completed engine report. Avoid publishing a partial write.
    raw = source.read_bytes()
    data = json.loads(raw.decode('utf-8-sig'))
    if not isinstance(data, dict) or data.get('schema_version') != '1.0' or not isinstance(data.get('alerts'), list):
        raise ValueError('Unsupported Detection Engine snapshot')
    if raw != source.read_bytes():
        raise ValueError('Source changed during read; retry on the next poll')
    key = hashlib.sha256(raw).hexdigest()
    destination = exchange / 'inbox' / (key + '.json')
    if destination.exists():
        if destination.read_bytes() != raw:
            raise ValueError('Existing snapshot does not match its SHA-256 filename')
        return None
    atomic_bytes(destination, raw)
    return destination


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, default=Path.home() / 'ai-assisted-soc-network-lab-v1/alerts/latest/triage_input.json')
    p.add_argument('--exchange', type=Path, required=True)
    p.add_argument('--watch', action='store_true')
    p.add_argument('--interval', type=float, default=5)
    a = p.parse_args()
    if a.interval < 1:
        p.error('Interval must be at least one second')
    # Do not silently create a substitute for an unmounted share.
    if not a.exchange.is_dir():
        p.error('Exchange directory must already exist on the shared folder')
    try:
        while True:
            try:
                result = publish(a.source, a.exchange)
                if result:
                    print('Published:', result, flush=True)
                elif not a.watch:
                    print('Snapshot already published', flush=True)
            except (OSError, ValueError) as exc:
                print('Publish error:', exc, flush=True)
                if not a.watch:
                    return 1
            if not a.watch:
                return 0
            time.sleep(a.interval)
    except KeyboardInterrupt:
        return 0


if __name__ == '__main__':
    raise SystemExit(main())
