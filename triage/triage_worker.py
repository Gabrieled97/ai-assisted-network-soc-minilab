# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Local Windows triage worker. Reuses benchmark v0.4.5 without editing it."""
import argparse
from contextlib import contextmanager
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import time
from types import SimpleNamespace

from publish_alerts import atomic_bytes
from soc_case_correlation import correlate

BASE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('benchmark045', BASE / 'ai_benchmark_v0.4.5.py')
bench = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bench)
OPTIONS = SimpleNamespace(model='qwen3:4b-instruct', temperature=.1, num_ctx=8192, num_predict=256)
PROMPT = BASE / 'soc_action_prompt_v0.6.6.txt'


def write_json(path, obj):
    atomic_bytes(path, (json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False) + '\n').encode('utf-8'))


def read_json(path):
    return bench.strict_loads(path.read_text(encoding='utf-8-sig'))


@contextmanager
def worker_lock(state):
    """OS advisory lock released when the process exits, including crashes."""
    state.mkdir(parents=True, exist_ok=True)
    with (state / 'worker.lock').open('a+b') as f:
        f.seek(0, 2)
        if not f.tell():
            f.write(b'0'); f.flush()
        f.seek(0)
        if __import__('os').name == 'nt':
            import msvcrt
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def compose(folder, facts, result):
    # Existing report composer expects the raw response next to its report.
    # Use the attempt directory when available; atomically expose the result.
    report = dict(facts)
    report['metadata'] = dict(facts['metadata'])
    report['report_schema_version'] = bench.REPORT_SCHEMA
    report['analysis_status'] = result['status']
    report['review_status'] = result['review_status']
    report['metadata']['ai_model_returned'] = result.get('model_returned')
    report['detection_summary'] = facts['python_context']['executive_summary']
    report['ai_recommended_action'] = result.get('recommended_action') if result['status'] == 'checks_passed' else None
    report['raw_ai_report'] = result.get('raw_ai_report')
    report['ai_review_notice'] = 'AI suggestions are untrusted and require analyst review. No response is executed.'
    write_json(folder / 'case_report.json', report)


def ingest(snapshot, state, prompt_path=PROMPT):
    key = snapshot.stem
    raw = snapshot.read_bytes()
    if not re.fullmatch('[a-f0-9]{64}', key) or hashlib.sha256(raw).hexdigest() != key:
        raise ValueError('Snapshot SHA-256 mismatch')
    batch = state / 'batches' / key
    if (batch / 'ingested.json').exists():
        return 0
    batch.mkdir(parents=True, exist_ok=True)
    original = batch / 'triage_input.json'
    atomic_bytes(original, raw)
    data = bench.strict_loads(raw.decode('utf-8-sig'))
    if not isinstance(data, dict) or data.get('schema_version') != '1.0' or not isinstance(data.get('alerts'), list):
        raise ValueError('Invalid snapshot schema')
    if not data['alerts']:
        if data.get('allowed_evidence_ids') != []:
            raise ValueError('Unexpected evidence IDs in empty snapshot')
        write_json(batch / 'ingested.json', {'cases': [], 'ingested_utc': bench.utc()})
        return 0
    data, prompt, _, prompt_raw = bench.load_inputs(original, prompt_path)
    prepared = {a['alert_id']: bench.prepare_detection(a) for a in data['alerts']}
    cases = correlate(data['alerts'], {aid: p[1] for aid, p in prepared.items()})
    new = 0
    for case in cases:
        folder = state / 'cases' / case['case_id']
        if (folder / 'ready.json').exists():
            continue
        folder.mkdir(parents=True, exist_ok=True)
        view, request = bench.make_case_request(case, prompt, OPTIONS, prepared)
        facts = bench.build_case_facts(case, view, OPTIONS.model)
        # Keep ATT&CK metadata out of the model request and benchmark facts.
        facts['mitre_attack_by_detection'] = {
            a['alert_name']: a.get('mitre_attack', {
                'framework': 'MITRE ATT&CK Enterprise', 'status': 'not_available',
                'techniques': [], 'note': 'Legacy alert without ATT&CK metadata.'})
            for a in case['detections']}
        write_json(folder / 'case_original.json', case)
        write_json(folder / 'case_facts.json', facts)
        write_json(folder / 'ai_input.json', view)
        write_json(folder / 'request.json', request)
        atomic_bytes(folder / 'system_prompt.txt', prompt_raw)
        issues = view['input_integrity_issues']
        result = {'status': 'input_rejected' if issues else 'pending',
                  'review_status': 'input_review_required' if issues else 'not_run',
                  'recommended_action': None, 'input_integrity_issues': issues}
        compose(folder, facts, result)
        write_json(folder / 'ready.json', {'batch_sha256': key, 'prompt_sha256': hashlib.sha256(prompt_raw).hexdigest()})
        new += 1
    write_json(batch / 'ingested.json', {'cases': [c['case_id'] for c in cases], 'ingested_utc': bench.utc()})
    print(f'Ingested {len(data["alerts"])} detections -> {len(cases)} cases ({new} new)', flush=True)
    return new


def check_local_model():
    installed = bench.strict_loads(bench.http('/api/tags', timeout=15).decode('utf-8'))
    model = next((m for m in installed.get('models', []) if OPTIONS.model in (m.get('name'), m.get('model'))), None)
    if not model or model.get('remote_host') or model.get('remote_model'):
        raise ValueError('Required local model not installed or model is remote')


def process_pending(state, timeout=120, retry_seconds=60, max_attempts=3, retry_errors=False):
    for folder in sorted((state / 'cases').glob('case-*')):
        if not (folder / 'ready.json').exists():
            continue
        report = read_json(folder / 'case_report.json')
        status = report['analysis_status']
        attempts = folder / 'attempts'
        previous = sorted(attempts.glob('attempt-*'))
        if status not in {'pending', 'technical_error'}:
            continue
        if status == 'technical_error' and not retry_errors:
            if len(previous) >= max_attempts or time.time() - (folder / 'case_report.json').stat().st_mtime < retry_seconds:
                continue
        case = read_json(folder / 'case_original.json')
        facts = read_json(folder / 'case_facts.json')
        view = read_json(folder / 'ai_input.json')
        request = read_json(folder / 'request.json')
        attempt = attempts / f'attempt-{len(previous)+1:06d}'
        attempt.mkdir(parents=True, exist_ok=False)
        try:
            check_local_model()
            result = bench.evaluate(case, view, request, attempt, timeout)
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            result = {'status': 'technical_error', 'review_status': 'not_validated',
                      'recommended_action': None, 'error': str(exc), 'finished_utc': bench.utc()}
        if (attempt / 'ai_report.txt').is_file():
            result['raw_ai_report'] = (attempt / 'ai_report.txt').relative_to(folder).as_posix()
        write_json(attempt / 'evaluation.json', result)
        compose(folder, facts, result)
        print(case['case_name'], '|', result['status'], '|', result['review_status'], flush=True)
        if result.get('recommended_action'):
            print('  AI:', result['recommended_action'], flush=True)


def cycle(exchange, state, timeout=120, retry_seconds=60, max_attempts=3, retry_errors=False):
    for snapshot in sorted((exchange / 'inbox').glob('*.json')):
        try:
            ingest(snapshot, state)
        except (OSError, ValueError, KeyError, TypeError, ArithmeticError, AttributeError) as exc:
            print('Snapshot rejected:', snapshot.name, str(exc), flush=True)
    process_pending(state, timeout, retry_seconds, max_attempts, retry_errors)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--exchange', type=Path, required=True)
    p.add_argument('--state', type=Path, default=BASE / 'pipeline_state')
    p.add_argument('--once', action='store_true')
    p.add_argument('--retry-errors', action='store_true', help='Retry technical errors once on startup, including exhausted cases')
    p.add_argument('--interval', type=float, default=5)
    a = p.parse_args()
    if a.interval < 1 or not a.exchange.is_dir():
        p.error('Existing exchange directory and interval >= 1 required')
    try:
        with worker_lock(a.state):
            print('Triage worker watching:', a.exchange / 'inbox', flush=True)
            retry = a.retry_errors
            while True:
                cycle(a.exchange, a.state, retry_errors=retry)
                retry = False
                if a.once:
                    return 0
                time.sleep(a.interval)
    except KeyboardInterrupt:
        return 0
    except OSError as exc:
        print('Worker error:', exc, flush=True)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
