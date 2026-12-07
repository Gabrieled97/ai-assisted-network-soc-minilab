#!/usr/bin/env python3
# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Compare verified-engine alert reports without changing or publishing them."""
import argparse
import hashlib
import json
from decimal import Decimal, InvalidOperation
from pathlib import Path
import sys

VERSION = '0.1.0'
RULE_KINDS = {'port_scan': 'packet', 'icmp_anomaly': 'packet',
              'service_discovery': 'http_exchange', 'http_suspicious': 'http_exchange',
              'ssh_failed': 'ssh_log'}
FIELDS = {
    'packet': ('timestamp_epoch', 'source', 'destination', 'source_port', 'destination_port'),
    'http_exchange': ('request_timestamp_epoch', 'response_timestamp_epoch', 'source', 'destination',
                      'source_port', 'destination_port', 'method', 'uri', 'status', 'user_agent'),
    'ssh_log': ('timestamp_epoch', 'raw', 'host', 'status', 'user', 'source', 'source_port'),
}


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False)


def epoch(value):
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError('Expected an epoch string')
    try:
        d = Decimal(value)
    except InvalidOperation as error:
        raise ValueError('Invalid epoch') from error
    if not d.is_finite() or not 0 <= d < Decimal('100000000000') or d.as_tuple().exponent < -18:
        raise ValueError('Epoch outside supported range')
    s = format(d, 'f')
    return (s.rstrip('0').rstrip('.') if '.' in s else s) or '0'


def fingerprint(alert):
    """Versioned exact-evidence candidate key, not proof of event identity."""
    if alert['schema_version'] != '1.0' or alert['evidence_check'] != 'references_and_values_match_loaded_inputs':
        raise ValueError('Expected verified Detection Engine alert schema 1.0')
    rule = alert['rule_id']
    if rule not in RULE_KINDS:
        raise ValueError(f'Unsupported rule: {rule}')
    kind = RULE_KINDS[rule]
    evidence = alert['evidence']
    if not isinstance(evidence, list) or not evidence:
        raise ValueError('Missing evidence')
    entries = []
    for item in evidence:
        if rule == 'ssh_failed' and item['kind'] == 'packet' and item.get('role') == 'matching_ssh_connection_context':
            continue
        if item['kind'] != kind:
            raise ValueError('Unexpected evidence kind')
        row = {field: item[field] for field in FIELDS[kind]}
        for field in row:
            if field.endswith('timestamp_epoch'):
                row[field] = epoch(row[field])
        if kind == 'ssh_log' and row['status'] != 'failed':
            raise ValueError('Expected failed SSH authentication')
        entries.append(canonical(row))
    if not entries:
        raise ValueError('No primary evidence')
    # Sorting retains multiplicity; frame, stream, file and evidence IDs are deliberately excluded.
    identity = {'key_version': VERSION, 'rule_id': rule,
                'source_ip': alert['source_ip'], 'destination_ip': alert['destination_ip'],
                'destination_port': alert['destination_port'], 'severity': alert['severity'],
                'first_epoch': epoch(alert['time']['first_epoch']),
                'alert_epoch': epoch(alert['time']['alert_epoch']),
                'window': alert['window'], 'thresholds': alert['thresholds'],
                'primary_evidence': sorted(entries)}
    return hashlib.sha256(canonical(identity).encode('utf-8')).hexdigest()


def load_report(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    report = json.loads(raw.decode('utf-8-sig'))
    if report['schema_version'] != '1.0' or not isinstance(report['alerts'], list):
        raise ValueError('Unsupported report schema')
    ids = set()
    records = []
    for alert in report['alerts']:
        aid = alert['alert_id']
        if not isinstance(aid, str) or not aid or aid in ids:
            raise ValueError('Invalid or repeated alert ID in report')
        ids.add(aid)
        records.append({'alert_id': aid, 'alert_name': alert['alert_name'], 'rule_id': alert['rule_id'],
                        'fingerprint': fingerprint(alert)})
    return {'path': str(path), 'sha256': hashlib.sha256(raw).hexdigest(), 'records': records}


def compare(current, previous):
    history = {}
    for path in previous:
        report = load_report(path)
        for row in report['records']:
            history.setdefault(row['fingerprint'], []).append({'report': report['path'], 'report_sha256': report['sha256'],
                                                               'alert_id': row['alert_id']})
    report = load_report(current)
    counts = {'new_candidate': 0, 'duplicate_candidate': 0}
    rows = []
    for row in report['records']:
        matches = list(history.get(row['fingerprint'], []))
        status = 'duplicate_candidate' if matches else 'new_candidate'
        counts[status] += 1
        rows.append(dict(row, status=status, matches=matches))
        history.setdefault(row['fingerprint'], []).append({'report': report['path'], 'report_sha256': report['sha256'],
                                                           'alert_id': row['alert_id']})
    return {'schema_version': '1.0', 'deduplicator_version': VERSION, 'status': 'preview_only',
            'input': report['path'], 'input_sha256': report['sha256'], 'counts': counts, 'results': rows,
            'limitations': ['Candidate matching only; no alert suppression, publication or persistent state.',
                            'Identical primary evidence fields may refer to distinct packets with indistinguishable metadata.',
                            'Changed threshold-crossing evidence may produce a different key for overlapping activity.',
                            'Input evidence-check marker is required but raw evidence is not reverified here.',
                            'SSH connection context is deliberately excluded from the key.']}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', required=True, type=Path)
    parser.add_argument('--previous', action='append', type=Path, default=[])
    args = parser.parse_args(argv)
    try:
        print(json.dumps(compare(args.input, args.previous), indent=2, ensure_ascii=False, allow_nan=False))
        return 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f'Comparison failed: {error}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
