#!/usr/bin/env python3
# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Transfer committed Alert Outbox snapshots to an existing exchange inbox."""
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import sys

from alert_outbox import parse
from publish_alerts import atomic_bytes

VERSION = '0.1.0'


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def publish_queue(state, exchange):
    state, exchange = Path(state).resolve(strict=True), Path(exchange).resolve(strict=True)
    if not exchange.is_dir():
        raise ValueError('Exchange must be an existing directory')
    if state == exchange or state in exchange.parents or exchange in state.parents:
        raise ValueError('Keep local state separate from exchange')
    db_path, queue = state / 'history.sqlite3', state / 'outbox'
    if not db_path.is_file() or not queue.is_dir():
        raise ValueError('Existing local outbox state required')
    if db_path.is_symlink() or queue.is_symlink():
        raise ValueError('Symlinked state components are not supported')
    # SQLite is authoritative; filenames alone do not prove a committed payload.
    with closing(sqlite3.connect(db_path.as_uri() + '?mode=ro', uri=True, timeout=30)) as db:
        db.execute('BEGIN')
        if db.execute("SELECT value FROM settings WHERE key='schema_version'").fetchone() != ('1.0',):
            raise ValueError('Unsupported outbox schema')
        rows = db.execute('SELECT sha,payload FROM outbox ORDER BY sha').fetchall()
    expected = {sha + '.json' for sha, _ in rows}
    actual = {p.name for p in queue.glob('*.json')}
    if actual != expected:
        raise ValueError('Exported queue differs from committed database; rerun staging or investigate')
    inbox = exchange / 'inbox'
    if inbox.is_symlink() or (inbox.exists() and not inbox.is_dir()):
        raise ValueError('Invalid inbox directory')
    validated = []
    # Validate all payloads and existing destinations before any transfer.
    for sha, raw in rows:
        if not isinstance(sha, str) or not re.fullmatch(r'[0-9a-f]{64}', sha) or not isinstance(raw, bytes) or digest(raw) != sha:
            raise ValueError('Committed payload SHA-256 mismatch')
        data, _ = parse(raw)
        if not data['alerts']:
            raise ValueError('Unexpected empty queued payload')
        source = queue / (sha + '.json')
        if source.is_symlink() or not source.is_file() or source.read_bytes() != raw:
            raise ValueError('Exported payload mismatch: ' + sha)
        dest = inbox / source.name
        if dest.is_symlink() or (dest.exists() and (not dest.is_file() or dest.read_bytes() != raw)):
            raise ValueError('Existing inbox payload mismatch: ' + sha)
        validated.append((sha, raw, dest))
    results = []
    for sha, raw, dest in validated:
        # Single publisher per exchange is assumed. The worker only reads inbox files.
        if dest.is_symlink():
            raise ValueError('Unexpected inbox symlink')
        if dest.exists():
            if dest.read_bytes() != raw:
                raise ValueError('Existing inbox payload mismatch: ' + sha)
            status = 'already_present'
        else:
            # Reuse the existing publisher's atomic byte-write helper, not a mutable source file.
            atomic_bytes(dest, raw)
            if dest.read_bytes() != raw:
                raise ValueError('Inbox read-back verification failed: ' + sha)
            status = 'published'
        results.append({'sha256': sha, 'status': status, 'destination': str(dest)})
    return {'version': VERSION, 'status': 'complete', 'counts': {'queued_payloads': len(rows),
            'published': sum(r['status'] == 'published' for r in results),
            'already_present': sum(r['status'] == 'already_present' for r in results)},
            'delivery_acknowledgement': 'not_implemented', 'results': results}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--state', type=Path, required=True)
    p.add_argument('--exchange', type=Path, required=True)
    a = p.parse_args(argv)
    try:
        print(json.dumps(publish_queue(a.state, a.exchange), indent=2))
        return 0
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f'Publication error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
