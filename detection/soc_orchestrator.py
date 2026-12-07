#!/usr/bin/env python3
# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded automatic SOC lab cycles using the existing validated modules."""
import argparse
import hashlib
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
import uuid

import alert_outbox
import detection_scheduler as scheduler
import evidence_manager as evidence
import outbox_publisher
import ssh_log_collector as ssh
import window_manager as windows

VERSION = '0.1.0'
PROJECT = Path(__file__).resolve().parent
LIMITATIONS = [
    'Bounded sequential cycles: network capture stops during analysis and publication; gaps are possible.',
    'Whole completed capture sessions are selected; nominal coverage is not proof of packet coverage.',
    'SSH input contains all committed chunks in this state root, not an exact time slice or interface filter.',
    'Candidate suppression is a lab policy, not proof of identical events.',
    'No automatic deletion, worker acknowledgement or cross-batch case correlation.',
    'An incomplete cycle is retained for inspection; automatic crash recovery is not implemented.',
]


def utc_now():
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def exclusive(root):
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (root / '.orchestrator.lock').open('a+b') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def safe_root(project, root):
    live = (project / 'live').resolve()
    root = Path(root).expanduser().resolve()
    if live not in root.parents:
        raise ValueError('Use a dedicated state directory beneath project/live (AppArmor compatibility)')
    return root


def check_exchange(exchange, mount):
    mount = Path(mount).resolve(strict=True)
    exchange = Path(exchange).resolve(strict=True)
    if not mount.is_mount() or mount not in exchange.parents or not exchange.is_dir():
        raise ValueError('Exchange must exist below the mounted shared folder')
    return exchange


def drain(ssh_root, source, limit=32):
    previous = None
    for _ in range(limit):
        manifest = ssh.poll(ssh_root, source)
        current = manifest['cursor']
        if current == previous:
            return manifest
        previous = current.copy()
    raise RuntimeError('SSH drain exceeded the bounded poll count; committed evidence retained')


def capture_and_poll(project, captures, ssh_root, source, interface, duration, max_files, max_kb, interval):
    captures.mkdir(parents=True, exist_ok=True, mode=0o700)
    before = set(captures.glob('session_*'))
    ssh.poll(ssh_root, source)
    command = [sys.executable, str(project / 'network_collector.py'), '--root', str(captures),
               '--interface', interface, '--duration', str(duration), '--max-files', str(max_files),
               '--max-kb', str(max_kb)]
    process = subprocess.Popen(command, cwd=project, start_new_session=True)
    deadline = time.monotonic() + duration * max_files + 60
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('Network collector exceeded capture deadline')
            try:
                code = process.wait(timeout=min(interval, remaining))
                break
            except subprocess.TimeoutExpired:
                ssh.poll(ssh_root, source)
        if code:
            raise RuntimeError(f'Network collector exited with code {code}')
        new = set(captures.glob('session_*')) - before
        if len(new) != 1:
            raise RuntimeError('Expected exactly one newly created session; inspect capture root')
        target = new.pop()
        if target.is_symlink() or not target.is_dir():
            raise ValueError('Unexpected capture session path')
        evidence.capture_inputs([target])
        drain(ssh_root, source)
        return target
    finally:
        if process.poll() is None:
            # The collector forwards SIGTERM to its Dumpcap child and seals the manifest.
            process.terminate()
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                print('WARNING: collector did not stop gracefully; inspect Dumpcap before restarting', file=sys.stderr)


def prepare_checked(plan, ssh_root, output, config, *, filter_ssh=False):
    selected = [Path(s['path']) for s in plan['sessions']]
    expected = {str(Path(s['path']) / 'capture_manifest.json'): s['manifest_sha256'] for s in plan['sessions']}
    if scheduler.digest(config) != plan['configuration_sha256']:
        raise ValueError('Configuration changed after planning')
    options = {}
    if filter_ssh:
        raw_config = config.read_bytes()
        if hashlib.sha256(raw_config).hexdigest() != plan['configuration_sha256']:
            raise ValueError('Configuration changed after planning')
        options = {'ssh_window':(plan['requested_start_utc'],plan['requested_end_utc']),
                   'ssh_settings':json.loads(raw_config)['ssh_failed']}
    batch, manifest = evidence.prepare(selected, ssh_root, output, **options)
    actual = {m['path']: m['sha256'] for m in manifest['capture_manifests']}
    if actual != expected:
        raise ValueError('Capture manifest changed between planning and preparation')
    scheduler.atomic_json(batch / 'window_plan.json', plan)
    return batch


def cycle(project, root, config, source, interface='enp0s3', duration=30, max_files=3,
          max_kb=10000, interval=5, policy='keep', exchange=None, mount=None):
    cycle_dir = root / 'cycles' / ('cycle_' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '_' + uuid.uuid4().hex[:8])
    cycle_dir.mkdir(parents=True, mode=0o700)
    path = cycle_dir / 'orchestrator_manifest.json'
    state = {'schema_version': '1.0', 'orchestrator_version': VERSION,
             'status': 'running', 'stage': 'preflight', 'started_utc': utc_now(),
             'publication_requested': exchange is not None, 'policy': policy, 'limitations': LIMITATIONS}

    def save(stage, **fields):
        state.update(stage=stage, **fields)
        scheduler.atomic_json(path, state)
        print(f'Stage: {stage}', flush=True)

    try:
        if exchange is not None:
            check_exchange(exchange, mount)
        snapshot = cycle_dir / 'config.json'
        shutil.copyfile(config, snapshot)
        _, _, sha = windows.configuration(snapshot)
        save('capture', configuration_sha256=sha)
        target = capture_and_poll(project, root/'captures', root/'ssh_logs', source,
                                  interface, duration, max_files, max_kb, interval)
        save('window_planning', target_session=str(target))
        plan = windows.plan(root/'captures', target, snapshot)
        save('evidence_preparation', window_plan=plan)
        batch = prepare_checked(plan, root/'ssh_logs', root/'evidence_batches', snapshot)
        save('detection', batch=str(batch))
        run, result = scheduler.run_batch(batch, project_root=project, config=snapshot)
        save('detection_validation', scheduled_run=str(run), detection=result)
        if result['status'] != 'complete':
            raise RuntimeError(result.get('error', 'Detection Scheduler failed'))
        if result['configuration_sha256'] != sha or scheduler.digest(snapshot) != sha:
            raise ValueError('Configuration mismatch during detection')
        report = run / 'alerts' / 'triage_input.json'
        if scheduler.digest(report) != result['reports']['triage_input.json']['sha256']:
            raise ValueError('Triage input changed after verification')
        save('outbox', packet_rows=result['packet_rows'], alert_count=result['alert_count'])
        decision = alert_outbox.stage(report, root/'alert_state', policy)
        if decision['report_sha256'] != result['reports']['triage_input.json']['sha256']:
            raise ValueError('Outbox input differs from scheduler report; do not publish')
        save('outbox_committed', outbox=decision)
        if exchange is not None:
            save('publication')
            checked = check_exchange(exchange, mount)
            publication = outbox_publisher.publish_queue(root/'alert_state', checked)
            save('publication_complete', publication=publication)
        else:
            state['publication'] = 'disabled'
        state.update(status='complete', stage='complete', finished_utc=utc_now())
    except (Exception, KeyboardInterrupt) as exc:
        state.update(status='interrupted' if isinstance(exc, KeyboardInterrupt) else 'failed',
                     error=f'{type(exc).__name__}: {exc}', finished_utc=utc_now())
    scheduler.atomic_json(path, state)
    return cycle_dir, state


def bounded(lo, hi):
    def parse(value):
        result = int(value)
        if not lo <= result <= hi:
            raise argparse.ArgumentTypeError(f'Expected integer {lo}..{hi}')
        return result
    return parse


def main(argv=None):
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--state-root', type=Path, default=PROJECT/'live/orchestrator_test')
    p.add_argument('--config', type=Path, default=PROJECT/'config/lab.json')
    p.add_argument('--source', type=Path, default=Path('/var/log/auth.log'))
    p.add_argument('--interface', default='enp0s3')
    p.add_argument('--duration', type=bounded(1,100), default=30)
    p.add_argument('--max-files', type=bounded(1,100), default=3)
    p.add_argument('--max-kb', type=int, choices=range(1000,10001,1000), default=10000)
    p.add_argument('--ssh-interval', type=bounded(1,60), default=5)
    p.add_argument('--cycles', type=bounded(1,10), default=1)
    p.add_argument('--policy', choices=alert_outbox.POLICIES, default='keep')
    p.add_argument('--exchange', type=Path, help='Explicitly enable publication to an existing exchange')
    p.add_argument('--mount', type=Path, default=Path('/media/sf_SOC-LAB'))
    a = p.parse_args(argv)
    try:
        root = safe_root(PROJECT, a.state_root)
        config, source = a.config.resolve(strict=True), a.source.absolute()
        if not source.is_file() or not os.access(source, os.R_OK):
            raise ValueError('SSH source is not readable')
        for name in ('dumpcap', 'mergecap', 'tshark'):
            if not shutil.which(name):
                raise ValueError(f'Missing dependency: {name}')
        with exclusive(root):
            for i in range(a.cycles):
                print(f'Cycle {i+1}/{a.cycles}', flush=True)
                folder, result = cycle(PROJECT, root, config, source, a.interface, a.duration,
                                       a.max_files, a.max_kb, a.ssh_interval, a.policy, a.exchange, a.mount)
                print(f'Cycle manifest: {folder / "orchestrator_manifest.json"}', flush=True)
                print(f'Status: {result["status"]}', flush=True)
                if result['status'] != 'complete':
                    print(result['error'], file=sys.stderr)
                    return 130 if result['status']=='interrupted' else 2
                print(f'Packets analyzed: {result["packet_rows"]} | Alerts: {result["alert_count"]}', flush=True)
                print(f'Outbox: {result["outbox"]["counts"]}', flush=True)
                print(f'Publication: {result["publication"]}', flush=True)
                print(f'Nominal gaps: {len(result["window_plan"]["nominal_gaps"])}', flush=True)
        return 0
    except KeyboardInterrupt:
        return 130
    except (OSError, RuntimeError, ValueError, KeyError) as exc:
        print(f'Orchestrator error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
