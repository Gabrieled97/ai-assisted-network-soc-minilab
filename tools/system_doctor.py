# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only preflight and optional artifact audit for AI-Assisted Network SOC MiniLab."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import urllib.request
from collections import Counter

VERSION = '0.1.0'
GIB = 1024 ** 3
MODEL = 'qwen3:4b-instruct'
UBUNTU_FILES = ('run.py', 'config/lab.json', 'src/main.py', 'src/reporting.py',
                'src/attack_mapping.py', 'network_collector.py', 'ssh_log_collector.py',
                'evidence_manager.py', 'detection_scheduler.py', 'window_manager.py',
                'alert_deduplicator.py', 'alert_outbox.py', 'outbox_publisher.py',
                'soc_orchestrator.py', 'continuous_acquisition.py',
                'ssh_temporal_window.py', 'acquisition_supervisor.py')
WINDOWS_FILES = ('triage_worker.py', 'ai_benchmark_v0.4.5.py', 'publish_alerts.py',
                 'case_alert_facts.py', 'case_context_v045.py', 'case_input_integrity.py',
                 'soc_case_correlation.py', 'soc_action_prompt_v0.6.6.txt')
CASE_FILES = ('case_original.json', 'case_facts.json', 'ai_input.json', 'request.json',
              'system_prompt.txt', 'case_report.json', 'ready.json')


def load_json(path):
    with path.open(encoding='utf-8-sig') as f:
        return json.load(f)


def sha256(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def command(*args):
    result = subprocess.run(args, capture_output=True, text=True, errors='replace', timeout=20)
    if result.returncode:
        raise RuntimeError(f'{args[0]} returned {result.returncode}')
    return result.stdout.strip()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def api(path):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open('http://127.0.0.1:11434' + path, timeout=5) as response:
        return json.load(response)


class Doctor:
    def __init__(self):
        self.results = []

    def add(self, status, name, detail):
        self.results.append((status, name, str(detail)))

    def check(self, name, fn, error_status='FAIL'):
        try:
            status, detail = fn()
            self.add(status, name, detail)
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError, subprocess.SubprocessError) as exc:
            self.add(error_status, name, f'{type(exc).__name__}: {exc}')

    def require_files(self, root, names, name):
        missing = [n for n in names if not (root / n).is_file() or not os.access(root / n, os.R_OK)]
        self.add('FAIL' if missing else 'PASS', name,
                 'Missing/unreadable: ' + ', '.join(missing) if missing else f'{len(names)}/{len(names)} files present and readable')

    def disk(self, path, reserve):
        def run():
            target = path
            while not target.exists() and target != target.parent:
                target = target.parent
            free = shutil.disk_usage(target).free / GIB
            return ('FAIL' if free < reserve else 'PASS', f'{free:.2f} GiB free at {target}; reserve {reserve:g} GiB')
        self.check('Disk capacity', run)

    def access(self, path, mode, label):
        ok = path.exists() and os.access(path, mode)
        self.add('PASS' if ok else 'FAIL', label, f'{path}: ' + ('permission check passed' if ok else 'missing or access denied'))

    def audit_inbox(self, exchange, expected):
        def run():
            inbox = exchange / 'inbox'
            if not inbox.is_dir():
                return ('FAIL' if expected else 'WARNING', 'Inbox absent; no payloads audited')
            files = sorted(inbox.glob('*.json'))
            bad = []
            for p in files:
                try:
                    if not re.fullmatch(r'[a-f0-9]{64}', p.stem) or sha256(p) != p.stem:
                        bad.append(p.name)
                    else:
                        data = load_json(p)
                        if not isinstance(data, dict) or data.get('schema_version') != '1.0' or not isinstance(data.get('alerts'), list):
                            bad.append(p.name)
                except (OSError, ValueError):
                    bad.append(p.name)
            if bad or (expected is not None and len(files) != expected):
                return 'FAIL', f'{len(files)-len(bad)}/{len(files)} valid; expected={expected}; invalid={bad}'
            return ('PASS' if files else 'WARNING', f'{len(files)}/{len(files)} SHA-256 and basic schema checks passed; no source authentication')
        self.check('Inbox audit', run)

    def audit_cases(self, state, expected):
        def run():
            folders = sorted(p for p in (state / 'cases').glob('case-*') if p.is_dir())
            bad, incomplete, statuses = [], [], Counter()
            for folder in folders:
                try:
                    missing = [n for n in CASE_FILES if not (folder / n).is_file()]
                    if missing:
                        raise ValueError('missing ' + ', '.join(missing))
                    objects = {n: load_json(folder / n) for n in CASE_FILES if n.endswith('.json')}
                    if not all(isinstance(v, dict) for v in objects.values()):
                        raise ValueError('expected JSON objects')
                    report, ready = objects['case_report.json'], objects['ready.json']
                    if report['metadata']['case_id'] != folder.name:
                        raise ValueError('case ID mismatch')
                    if sha256(folder / 'system_prompt.txt') != ready['prompt_sha256']:
                        raise ValueError('prompt hash mismatch')
                    batch_key = ready['batch_sha256']
                    if not isinstance(batch_key, str) or not re.fullmatch('[a-f0-9]{64}', batch_key):
                        raise ValueError('invalid batch identifier')
                    batch = state / 'batches' / batch_key
                    if sha256(batch / 'triage_input.json') != batch_key:
                        raise ValueError('batch hash mismatch')
                    if folder.name not in load_json(batch / 'ingested.json')['cases']:
                        raise ValueError('case absent from batch index')
                    status = report['analysis_status']
                    statuses[status] += 1
                    if status == 'checks_passed':
                        raw = report.get('raw_ai_report')
                        if not isinstance(raw, str) or not re.fullmatch(r'attempts/attempt-[0-9]+/ai_report\.txt', raw):
                            raise ValueError('invalid raw AI report reference')
                        attempt = (folder / raw).parent
                        if not all((attempt / n).is_file() for n in ('ai_report.txt', 'evaluation.json', 'api_response.json')):
                            raise ValueError('missing AI attempt artifacts')
                        load_json(attempt / 'evaluation.json')
                        load_json(attempt / 'api_response.json')
                    else:
                        incomplete.append(folder.name)
                except (OSError, ValueError, KeyError, TypeError) as exc:
                    bad.append(f'{folder.name}: {exc}')
            detail = f'{len(folders)-len(bad)}/{len(folders)} cases structurally valid; analysis={dict(statuses)}'
            if bad or (expected is not None and len(folders) != expected):
                return 'FAIL', detail + f'; expected={expected}; errors={bad}'
            return ('WARNING' if not folders or incomplete else 'PASS', detail + '; no cryptographic authentication of original evidence')
        self.check('Case archive audit', run)

    def report(self):
        for status, name, detail in self.results:
            print(f'[{status}] {name}: {detail}')
        counts = Counter(s for s, _, _ in self.results)
        print(f"Summary: PASS={counts['PASS']} WARNING={counts['WARNING']} FAIL={counts['FAIL']}")
        print('Read-only checks; no capture, model generation, or pipeline changes performed.')
        return 2 if counts['FAIL'] else 1 if counts['WARNING'] else 0


def tool_version(tool):
    return 'PASS', command(tool, '--version').splitlines()[0]


def mount_check(mount):
    info = json.loads(command('findmnt', '--json', '--mountpoint', str(mount), '-o', 'TARGET,FSTYPE,OPTIONS'))
    fs = info.get('filesystems', [])
    if len(fs) != 1:
        return 'FAIL', 'Expected mount not found'
    row = fs[0]
    ok = row['fstype'] == 'vboxsf' and 'rw' in row['options'].split(',')
    return ('PASS' if ok else 'FAIL', f"{row['target']}: {row['fstype']} {row['options']}")


def model_check(model):
    items = api('/api/tags')['models']
    found = next((m for m in items if model in (m.get('name'), m.get('model'))), None)
    if not found or found.get('remote_host') or found.get('remote_model'):
        return 'FAIL', 'Required local model missing or marked remote'
    return 'PASS', f"{model}; digest={found.get('digest', 'not reported')}; details={found.get('details', {})}"


def binding_check():
    text = command('powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
                   '$ErrorActionPreference="Stop"; Get-NetTCPConnection -LocalPort 11434 -State Listen | Select-Object -ExpandProperty LocalAddress')
    addresses = text.splitlines()
    ok = bool(addresses) and all(a.strip() in ('127.0.0.1', '::1') for a in addresses)
    return ('PASS' if ok else 'FAIL', ', '.join(addresses) or 'No listeners found')


def ubuntu(d, a):
    d.require_files(a.project, UBUNTU_FILES, 'Detection components')
    d.check('Configuration JSON', lambda: ('PASS', 'Readable JSON object') if isinstance(load_json(a.project / 'config/lab.json'), dict) else ('FAIL', 'Not an object'))
    for tool in ('tshark', 'dumpcap', 'mergecap'):
        d.check(tool, lambda tool=tool: tool_version(tool))
    def interface():
        lines = command('dumpcap', '-D').splitlines()
        found = any(re.match(r'^\d+\.\s+' + re.escape(a.interface) + r'(?:\s|$)', l) for l in lines)
        return ('PASS' if found else 'FAIL', f'{a.interface}: enumerated by dumpcap={found}; no capture performed')
    d.check('Capture interface', interface)
    d.access(a.auth_log, os.R_OK, 'SSH log')
    d.check('VirtualBox shared mount', lambda: mount_check(a.mount))
    d.access(a.mount, os.R_OK | os.W_OK | os.X_OK, 'Shared mount permissions (no write probe)')
    d.check('NTP synchronization', lambda: ('PASS', 'System reports synchronized') if command('timedatectl', 'show', '-p', 'NTPSynchronized', '--value') == 'yes' else ('WARNING', 'Not synchronized; clock alignment is not guaranteed'), 'WARNING')
    d.disk(a.state or a.project, a.reserve_gib)
    d.disk(a.mount, a.reserve_gib)
    if a.raw_dir:
        def offline():
            if not a.raw_dir.is_dir():
                return 'FAIL', 'Directory missing'
            n = sum(p.is_file() for p in a.raw_dir.rglob('*') if p.suffix.lower() in ('.pcapng', '.pcap'))
            return ('PASS' if n else 'WARNING', f'{n} capture files present; content not tested')
        d.check('Offline dataset', offline)
    if a.exchange:
        try:
            a.exchange.resolve().relative_to(a.mount.resolve())
        except ValueError:
            d.add('FAIL', 'Exchange location', 'Exchange is outside configured shared mount')
        else:
            d.add('PASS', 'Exchange location', 'Within configured shared mount')


def windows(d, a):
    d.require_files(a.project, WINDOWS_FILES, 'AI triage components')
    d.check('Ollama CLI', lambda: tool_version('ollama'))
    d.check('Ollama API', lambda: ('PASS', str(api('/api/version')['version'])))
    d.check('Local model', lambda: model_check(a.model))
    d.check('Ollama listener', binding_check)
    d.disk(a.state or a.project, a.reserve_gib)
    if a.exchange:
        d.disk(a.exchange, a.reserve_gib)
    if a.dashboard:
        d.require_files(a.dashboard, ('soc_dashboard.py', 'test_soc_dashboard.py', 'README_DASHBOARD.md'), 'Dashboard components')
        html = a.dashboard / 'soc_dashboard.html'
        d.add('PASS' if html.is_file() else 'WARNING', 'Dashboard HTML', 'Present; freshness and browser rendering not verified' if html.is_file() else 'Not generated yet')
    if a.state:
        d.audit_cases(a.state, a.expect_cases)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--project', type=Path, required=True, help='Detection root on Ubuntu; pipeline_v1 on Windows')
    p.add_argument('--state', type=Path)
    p.add_argument('--exchange', type=Path)
    p.add_argument('--dashboard', type=Path)
    p.add_argument('--raw-dir', type=Path)
    p.add_argument('--mount', type=Path, default=Path('/media/sf_SOC-LAB'))
    p.add_argument('--auth-log', type=Path, default=Path('/var/log/auth.log'))
    p.add_argument('--interface', default='enp0s3')
    p.add_argument('--model', default=MODEL)
    p.add_argument('--reserve-gib', type=float, default=2)
    p.add_argument('--expect-payloads', type=int)
    p.add_argument('--expect-cases', type=int)
    a = p.parse_args(argv)
    if a.reserve_gib <= 0 or any(n is not None and n < 0 for n in (a.expect_cases, a.expect_payloads)):
        p.error('Invalid reserve or expected count')
    if (a.expect_payloads is not None and not a.exchange) or (a.expect_cases is not None and not a.state):
        p.error('Expected counts require the corresponding directory')
    d = Doctor()
    print(f'SOC System Doctor {VERSION} | {platform.system()} | Python {platform.python_version()}')
    d.add('PASS' if sys.version_info[:2] == (3, 14) else 'WARNING', 'Python', 'Tested series: Python 3.14; other versions not certified')
    if platform.system() == 'Linux':
        ubuntu(d, a)
    elif platform.system() == 'Windows':
        windows(d, a)
    else:
        d.add('FAIL', 'Operating system', 'Unsupported; use Ubuntu or Windows')
    if a.exchange:
        d.access(a.exchange, os.R_OK, 'Exchange directory')
        d.audit_inbox(a.exchange, a.expect_payloads)
    return d.report()


if __name__ == '__main__':
    sys.exit(main())
