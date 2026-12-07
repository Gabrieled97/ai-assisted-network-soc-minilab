#!/usr/bin/env python3
# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Persist alert observations and stage immutable local publication snapshots."""
import argparse
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile

from alert_deduplicator import fingerprint, VERSION as KEY_VERSION

VERSION = '0.1.0'
POLICIES = ('keep', 'lab-exact-candidate')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(obj):
    return (json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False) + '\n').encode('utf-8')


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f'Duplicate JSON key: {key}')
        obj[key] = value
    return obj


def invalid_constant(value):
    raise ValueError(f'Invalid JSON constant: {value}')


def parse(raw):
    data = json.loads(raw.decode('utf-8-sig'), object_pairs_hook=unique_object,
                      parse_constant=invalid_constant)
    if not isinstance(data, dict) or data.get('schema_version') != '1.0' or not isinstance(data.get('alerts'), list):
        raise ValueError('Unsupported triage snapshot')
    names, ids, evidence_ids = set(), set(), set()
    rows = []
    for a in data['alerts']:
        aid, name = a['alert_id'], a['alert_name']
        if not isinstance(aid, str) or not aid or aid in ids or not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_-]+', name) or name in names:
            raise ValueError('Invalid or duplicate alert ID/name')
        ids.add(aid); names.add(name)
        for ev in a['evidence']:
            eid = ev['evidence_id']
            if not isinstance(eid, str) or not eid.startswith(aid + ':') or eid in evidence_ids:
                raise ValueError('Invalid or duplicate evidence ID')
            evidence_ids.add(eid)
        rows.append((a, fingerprint(a)))
    allowed = data['allowed_evidence_ids']
    if not isinstance(allowed, list) or len(allowed) != len(set(allowed)) or set(allowed) != evidence_ids:
        raise ValueError('Allowed evidence IDs do not match alerts')
    return data, rows


SCHEMA = '''
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reports (sha TEXT PRIMARY KEY, original BLOB NOT NULL, source TEXT NOT NULL, result BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS observations (report_sha TEXT NOT NULL REFERENCES reports(sha), alert_id TEXT NOT NULL, fingerprint TEXT NOT NULL, queued INTEGER NOT NULL, PRIMARY KEY(report_sha, alert_id));
CREATE INDEX IF NOT EXISTS fingerprint_idx ON observations(fingerprint, queued);
CREATE INDEX IF NOT EXISTS alert_id_idx ON observations(alert_id);
CREATE TABLE IF NOT EXISTS outbox (sha TEXT PRIMARY KEY, payload BLOB NOT NULL);
'''


def export_file(path, raw):
    if path.exists():
        if path.read_bytes() != raw:
            raise ValueError(f'Existing outbox file mismatch: {path}')
        return
    fd, name = tempfile.mkstemp(prefix='.tmp-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        # Never overwrite an existing payload, including one created concurrently.
        try:
            os.link(name, path)
        except FileExistsError:
            if path.read_bytes() != raw:
                raise ValueError(f'Existing outbox file mismatch: {path}')
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        Path(name).unlink(missing_ok=True)


def stage(source, state, policy='keep'):
    if policy not in POLICIES:
        raise ValueError('Unknown policy')
    source = Path(source).resolve(strict=True)
    raw = source.read_bytes()
    data, rows = parse(raw)
    if source.read_bytes() != raw:
        raise ValueError('Source report changed during read')
    key = digest(raw)
    state = Path(state).resolve()
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    out = state / 'outbox'
    out.mkdir(exist_ok=True, mode=0o700)
    with closing(sqlite3.connect(state / 'history.sqlite3', timeout=30)) as db:
        db.execute('PRAGMA foreign_keys=ON')
        db.execute('PRAGMA synchronous=FULL')
        db.executescript(SCHEMA)
        with db:
            db.execute('BEGIN IMMEDIATE')
            for k, v in [('schema_version', '1.0'), ('fingerprint_version', KEY_VERSION), ('policy', policy)]:
                db.execute('INSERT OR IGNORE INTO settings VALUES (?,?)', (k, v))
                if db.execute('SELECT value FROM settings WHERE key=?', (k,)).fetchone()[0] != v:
                    raise ValueError(f'State setting mismatch: {k}; use a separate state directory')
            existing = db.execute('SELECT original,result FROM reports WHERE sha=?', (key,)).fetchone()
            if existing:
                if existing[0] != raw:
                    raise ValueError('Report hash collision or database corruption')
                result = json.loads(existing[1]); replay = True
            else:
                replay = False
                counts = Counter(fp for _, fp in rows)
                decisions, queued = [], []
                for a, fp in rows:
                    aid = a['alert_id']
                    if db.execute('SELECT 1 FROM observations WHERE alert_id=? AND fingerprint<>? LIMIT 1', (aid, fp)).fetchone():
                        raise ValueError(f'Alert ID reused with different fingerprint: {aid}')
                    matches = db.execute('SELECT report_sha,alert_id FROM observations WHERE fingerprint=? AND queued=1 ORDER BY report_sha,alert_id', (fp,)).fetchall()
                    # No candidate-based suppression within a batch or for ambiguous matches.
                    hold = policy == 'lab-exact-candidate' and len(matches) == 1 and counts[fp] == 1
                    decision = 'held_duplicate_candidate' if hold else 'queued'
                    if not hold:
                        queued.append(a)
                    decisions.append({'alert_id': aid, 'alert_name': a['alert_name'], 'fingerprint': fp,
                                      'decision': decision, 'matches': [{'report_sha256': r, 'alert_id': i} for r, i in matches]})
                payload_sha = None
                if queued:
                    payload = dict(data, alerts=queued)
                    allowed = {e['evidence_id'] for a in queued for e in a['evidence']}
                    payload['allowed_evidence_ids'] = [e for e in data['allowed_evidence_ids'] if e in allowed]
                    payload_raw = encode(payload)
                    parse(payload_raw)
                    payload_sha = digest(payload_raw)
                    db.execute('INSERT OR IGNORE INTO outbox VALUES (?,?)', (payload_sha, payload_raw))
                    if db.execute('SELECT payload FROM outbox WHERE sha=?', (payload_sha,)).fetchone()[0] != payload_raw:
                        raise ValueError('Outbox hash collision or database corruption')
                result = {'schema_version':'1.0', 'version':VERSION, 'report_sha256':key,
                          'registered_utc':datetime.now(timezone.utc).isoformat(), 'policy':policy,
                          'counts':{'input_alerts':len(rows), 'queued':len(queued), 'held_duplicate_candidates':len(rows)-len(queued)},
                          'outbox_sha256':payload_sha, 'decisions':decisions}
                db.execute('INSERT INTO reports VALUES (?,?,?,?)', (key, raw, str(source), encode(result)))
                db.executemany('INSERT INTO observations VALUES (?,?,?,?)', [(key, d['alert_id'], d['fingerprint'], int(d['decision']=='queued')) for d in decisions])
        # The database commits first. If export fails, rerunning reconstructs missing files.
        for sha, payload in db.execute('SELECT sha,payload FROM outbox ORDER BY sha'):
            if digest(payload) != sha:
                raise ValueError('Stored outbox payload hash mismatch')
            export_file(out / (sha + '.json'), payload)
    return dict(result, replay=replay, publication='disabled', outbox_directory=str(out))


def main(argv=None):
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input', required=True, type=Path)
    p.add_argument('--state', required=True, type=Path, help='Local state directory, not the shared inbox')
    p.add_argument('--policy', choices=POLICIES, default='keep')
    a = p.parse_args(argv)
    try:
        print(json.dumps(stage(a.input, a.state, a.policy), indent=2, ensure_ascii=False))
        return 0
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f'Outbox error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
