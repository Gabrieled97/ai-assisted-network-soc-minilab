# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Select authenticated OpenSSH password records from verified log snapshots."""
from datetime import datetime, timezone
from decimal import Decimal
import hashlib

from src.ssh_logs import EPOCH, load_ssh_events

VERSION = '0.1.0'


def epoch(value):
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError('SSH window requires explicit UTC offsets')
    delta = dt.astimezone(timezone.utc) - EPOCH
    return Decimal(delta.days * 86400 + delta.seconds) + Decimal(delta.microseconds) / Decimal(1000000)


def bounds(start, end):
    lo, hi = epoch(start), epoch(end)
    if lo >= hi:
        raise ValueError('Invalid SSH temporal window')
    return lo, hi


def select(source, original, entry, raw_dir, start, end, settings):
    """Return derived raw entry (if nonempty) and an auditable selection record.

    Source must be a previously verified local copy. Preserve original bytes and
    duplicate lines; the detection parser remains responsible for deduplication.
    """
    lo, hi = bounds(start, end)
    data = source.read_bytes()
    if hashlib.sha256(data).hexdigest() != entry['sha256']:
        raise ValueError('Verified SSH snapshot changed')
    text = data.decode('utf-8-sig')
    lines = data.splitlines(keepends=True)
    if len(lines) != len(text.splitlines()) or len(lines) != entry['lines']:
        raise ValueError('SSH parser line boundaries differ from source')
    # Avoid imposing legacy settings on a chunk with no supported auth records.
    if 'Failed password' in text or 'Accepted password' in text:
        events, diagnostics = load_ssh_events(source, settings)
    else:
        events, diagnostics = [], {'ignored_lines':len(lines)}
    selected, before, after = {}, 0, 0
    for ev in events:
        if ev['normalization']['year_source'] != 'timestamp':
            raise ValueError('Live SSH temporal selection requires explicit ISO timestamps; legacy source preserved')
        indices = [ev['line'], *ev['duplicate_lines']]
        if ev['timestamp'] < lo:
            before += len(indices)
        elif ev['timestamp'] >= hi:
            after += len(indices)
        else:
            for i in indices:
                selected[i] = ev['timestamp']
    offsets = [entry['start_offset']]
    for line in lines:
        offsets.append(offsets[-1] + len(line))
    kept = sorted(selected)
    mapping = [{'derived_line':n,'source_line':i,'source_start_offset':offsets[i-1],
                'source_end_offset':offsets[i], 'timestamp_epoch':str(selected[i])}
               for n,i in enumerate(kept,1)]
    record = {'source_path':str(original), **entry, 'included_lines':len(kept),
              'before_window_lines':before,'at_or_after_window_lines':after,
              'ignored_non_auth_lines':diagnostics['ignored_lines'], 'line_mapping':mapping,
              'derived_file':None}
    if len(kept)+before+after+diagnostics['ignored_lines'] != len(lines):
        raise ValueError('SSH selection accounting mismatch')
    if not kept:
        return None, record
    payload = b''.join(lines[i-1] for i in kept)
    name = 'window_' + entry['file']
    target = raw_dir/name
    with target.open('xb') as f:
        f.write(payload)
    target.chmod(0o600)
    derived = {'file':name,'bytes':len(payload),'sha256':hashlib.sha256(payload).hexdigest(),
               'lines':len(kept),'source_path':str(original),'source_sha256':entry['sha256']}
    record['derived_file'] = derived.copy()
    return derived, record
