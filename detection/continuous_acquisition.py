#!/usr/bin/env python3
# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded parallel acquisition and analysis, using collector-announced closed files."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

import soc_orchestrator as orch
import evidence_manager as evidence
import window_manager as windows
import detection_scheduler as scheduler
import alert_outbox
import ssh_log_collector as ssh

VERSION = '0.1.2'
LIMITATIONS = [
    'One bounded Dumpcap session; no intentional capture stop between analysis groups. No zero-loss guarantee.',
    'Only collector-announced closed files are sealed; registration timestamps are nominal boundaries, not packet timestamps.',
    'SSH password records filtered by nominal UTC window from committed chunks; late arrivals and clock gaps remain possible.',
    'No automatic deletion, crash recovery, publication or worker acknowledgement; disk reserve is not a quota.',
    'A failed collector can leave already analyzed groups; inspect the run manifest and original evidence.',
    'Lab candidate deduplication is not proof of event identity.',
]


def seal_group(source, raw_manifest, first, count, root):
    m = json.loads(raw_manifest)
    if m['schema_version'] != '1.0' or m['status'] not in ('running', 'complete'):
        raise ValueError('Source collector not running or complete')
    entries = m['captures'][first:first+count]
    if not entries or len(entries) != count:
        raise ValueError('Requested group is not fully closed')
    start = m['started_utc'] if first == 0 else m['captures'][first-1]['registered_utc']
    end = entries[-1]['registered_utc']
    if windows.timestamp(end) <= windows.timestamp(start):
        raise ValueError('Invalid nominal group boundaries')
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    final = root / ('session_' + source.name.removeprefix('session_') + f'_group_{first:04d}')
    if final.exists():
        raise ValueError('Group already exists')
    stage = Path(tempfile.mkdtemp(prefix='.sealing-', dir=root))
    try:
        for entry in entries:
            path = evidence.entry_path(source, entry, '.pcapng')
            evidence.verified_copy(path, entry, stage/path.name)
        (stage/'source_manifest.json').write_bytes(raw_manifest)
        manifest = {'schema_version':'1.0', 'collector_version':m['collector_version'],
                    'capture_kind':'closed_segment_group', 'status':'complete', 'interface':m['interface'],
                    'started_utc':start, 'finished_utc':end, 'captures':entries, 'max_files':count,
                    'dumpcap_exit_code':None, 'unregistered_files':[], 'source_session':str(source),
                    'source_first_index':first, 'source_manifest_sha256':hashlib.sha256(raw_manifest).hexdigest()}
        scheduler.atomic_json(stage/'capture_manifest.json', manifest)
        evidence.capture_inputs([stage])
        stage.rename(final)
    finally:
        if stage.exists():
            shutil.rmtree(stage)
    return final


def analyze(project, root, group, config, policy):
    plan = windows.plan(root/'groups', group, config)
    batch = orch.prepare_checked(plan, root/'ssh_logs', root/'evidence_batches', config, filter_ssh=True)
    run, result = scheduler.run_batch(batch, project_root=project, config=config)
    if result['status'] != 'complete':
        raise RuntimeError(result.get('error', 'Detection failed'))
    if result['configuration_sha256'] != plan['configuration_sha256'] or scheduler.digest(config) != plan['configuration_sha256']:
        raise ValueError('Configuration changed during analysis')
    report = run/'alerts/triage_input.json'
    expected = result['reports']['triage_input.json']['sha256']
    if scheduler.digest(report) != expected:
        raise ValueError('Triage report changed')
    decision = alert_outbox.stage(report, root/'alert_state', policy)
    if decision['report_sha256'] != expected:
        raise ValueError('Outbox input changed')
    return {'group':str(group), 'batch':str(batch), 'scheduled_run':str(run),
            'packet_rows':result['packet_rows'], 'alert_count':result['alert_count'],
            'outbox':decision['counts'], 'nominal_gaps':len(plan['nominal_gaps']),
            'ssh_temporal_selection':json.loads((batch/'evidence_manifest.json').read_text(encoding='utf-8'))['ssh_temporal_selection']['counts']}


def run_parallel(project, root, config, source, interface='enp0s3', duration=30, max_files=6,
                 group_files=2, max_kb=10000, interval=1, policy='keep', guard=None):
    if not 1 <= group_files < max_files <= 30 or not 1 <= duration <= 100:
        raise ValueError('Require 1 <= group-files < max-files <= 30 and duration 1..100')
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    run_dir = root/'runs'/('run_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'_'+uuid.uuid4().hex[:8])
    run_dir.mkdir(parents=True, mode=0o700)
    snapshot = run_dir/'config.json'
    shutil.copyfile(config, snapshot)
    windows.configuration(snapshot)
    state = {'schema_version':'1.0','version':VERSION,'status':'running','started_utc':orch.utc_now(),
             'publication':'disabled','groups':[], 'limitations':LIMITATIONS}
    path = run_dir/'continuous_manifest.json'
    def save(): scheduler.atomic_json(path, state)
    save()
    captures = root/'captures'; captures.mkdir(exist_ok=True, mode=0o700)
    before = set(captures.glob('session_*'))
    proc = None; pool = None; pending = []; registered = 0; target = None; previous_entries = []
    deadline = time.monotonic() + duration*max_files+60
    next_ssh_poll = time.monotonic() + 5
    final_drained = False
    try:
        if guard is not None: guard()
        ssh.poll(root/'ssh_logs', source)
        cmd = [sys.executable,str(project/'network_collector.py'),'--root',str(captures),'--interface',interface,
               '--duration',str(duration),'--max-files',str(max_files),'--max-kb',str(max_kb)]
        proc = subprocess.Popen(cmd,cwd=project,start_new_session=True)
        pool = ThreadPoolExecutor(max_workers=1)
        while True:
            if guard is not None: guard()
            code = proc.poll()
            if code is not None and code != 0:
                raise RuntimeError(f'Network collector exited with {code}')
            if code is None and time.monotonic() >= next_ssh_poll:
                ssh.poll(root/'ssh_logs',source)
                next_ssh_poll = time.monotonic() + 5
            if code == 0 and not final_drained:
                orch.drain(root/'ssh_logs',source)
                final_drained = True
            new = set(captures.glob('session_*')) - before
            if len(new)>1:
                raise ValueError('More than one new collector session')
            if new:
                discovered = next(iter(new))
                if discovered.is_symlink() or not discovered.is_dir() or (target is not None and target != discovered):
                    raise ValueError('Unexpected collector session')
                target = discovered
                mp = target/'capture_manifest.json'
                if mp.is_file() and not mp.is_symlink():
                    raw = mp.read_bytes(); m = json.loads(raw)
                    entries = m['captures']
                    if entries[:len(previous_entries)] != previous_entries or len(entries)>max_files:
                        raise ValueError('Collector manifest changed previously closed entries')
                    previous_entries = entries
                    if code == 0:
                        evidence.capture_inputs([target])
                    while len(entries)-registered >= group_files or (code == 0 and len(entries)>registered):
                        n = min(group_files,len(entries)-registered)
                        # Wait for the final collector exit and SSH drain before sealing
                        # the last group, rather than snapshotting it before shutdown.
                        if registered + n == max_files and code is None:
                            break
                        if code is None:
                            ssh.poll(root/'ssh_logs', source)
                        if guard is not None: guard()
                        group = seal_group(target,raw,registered,n,root/'groups')
                        registered += n
                        item = {'group':str(group),'status':'queued','collector_running_at_submission':proc.poll() is None,
                                'submitted_utc':orch.utc_now()}
                        state['groups'].append(item); save()
                        print(f'Sealed group: {group.name} | Collector running: {item["collector_running_at_submission"]}',flush=True)
                        # Wrap the task to record whether actual analysis starts while capture is active.
                        def task(g=group):
                            started=orch.utc_now(); active=proc.poll() is None
                            print(f'Analysis started: {g.name} | Collector running: {active}',flush=True)
                            if guard is not None: guard()
                            r=analyze(project,root,g,snapshot,policy)
                            return r | {'analysis_started_utc':started,'collector_running_at_analysis_start':active,
                                        'analysis_finished_utc':orch.utc_now()}
                        pending.append((item,pool.submit(task)))
            for item,future in pending:
                if item['status']=='queued' and future.done():
                    item.update(future.result(),status='complete'); save()
                    print(f'Analysis complete: {Path(item["group"]).name} | Packets: {item["packet_rows"]} | Alerts: {item["alert_count"]}',flush=True)
            if code == 0:
                if target is None or registered != max_files:
                    raise RuntimeError('Collector completed without expected closed files')
                if all(i['status']=='complete' for i,_ in pending):
                    break
            elif time.monotonic()>deadline:
                raise TimeoutError('Capture deadline exceeded')
            time.sleep(interval)
        state.update(status='complete',source_session=str(target),closed_files=registered)
    except (Exception,KeyboardInterrupt) as exc:
        state.update(status='interrupted' if isinstance(exc,KeyboardInterrupt) else 'failed',error=f'{type(exc).__name__}: {exc}')
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try: proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill(); proc.wait(); state['warning']='Collector forced to stop; inspect Dumpcap before restart'
        if pool is not None:
            pool.shutdown(wait=True,cancel_futures=True)
        for item,future in pending:
            if item['status']=='complete': continue
            if future.cancelled(): item['status']='cancelled'
            else:
                try: item.update(future.result(),status='complete')
                except Exception as exc: item.update(status='failed',error=f'{type(exc).__name__}: {exc}')
        state.update(finished_utc=orch.utc_now(),closed_files=registered,source_session=str(target) if target else None)
        save()
    return path,state


def main(argv=None):
    os.umask(0o077)
    project=Path(__file__).resolve().parent
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--state-root',type=Path,default=project/'live/continuous_test')
    p.add_argument('--config',type=Path,default=project/'config/lab.json')
    p.add_argument('--source',type=Path,default=Path('/var/log/auth.log'))
    p.add_argument('--interface',default='enp0s3')
    p.add_argument('--duration',type=orch.bounded(1,100),default=30)
    p.add_argument('--max-files',type=orch.bounded(2,30),default=6)
    p.add_argument('--group-files',type=orch.bounded(1,29),default=2)
    p.add_argument('--policy',choices=alert_outbox.POLICIES,default='keep')
    a=p.parse_args(argv)
    try:
        root=orch.safe_root(project,a.state_root)
        for name in ('dumpcap','mergecap','tshark'):
            if not shutil.which(name): raise ValueError(f'Missing dependency: {name}')
        with orch.exclusive(root):
            path,state=run_parallel(project,root,a.config.resolve(strict=True),a.source.absolute(),a.interface,a.duration,a.max_files,a.group_files,policy=a.policy)
        print(f'Manifest: {path}\nStatus: {state["status"]}\nClosed files: {state["closed_files"]}\nGroups analyzed: {sum(g["status"]=="complete" for g in state["groups"])}\nGroups started during capture: {sum(g.get("collector_running_at_analysis_start",False) for g in state["groups"])}\nPublication: disabled')
        if state['status']!='complete': print(state.get('error'),file=sys.stderr)
        return 0 if state['status']=='complete' else 2
    except (OSError,ValueError,RuntimeError,KeyError) as exc:
        print(f'Continuous acquisition error: {exc}',file=sys.stderr); return 2

if __name__=='__main__': raise SystemExit(main())
