#!/usr/bin/env python3
# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Repeat bounded SOC capture sessions with a conservative disk-space stop policy."""
import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import shutil
import signal
import stat
import sys
import uuid

import alert_outbox
import continuous_acquisition as capture
import detection_scheduler as scheduler
import soc_orchestrator as orch
import outbox_publisher
import window_manager

VERSION = '0.1.0'
MIB = 1024**2
GIB = 1024**3


class StopRequested(RuntimeError):
    pass


class DiskLimit(RuntimeError):
    pass


def state_bytes(root):
    """Sum logical regular-file sizes. Reject symlinks/special files; no deletion."""
    total = 0
    def walk_error(exc):
        if not isinstance(exc, FileNotFoundError):
            raise exc
    for directory, dirs, files in os.walk(root, followlinks=False, onerror=walk_error):
        for name in dirs + files:
            path = Path(directory) / name
            try:
                info = path.lstat()
            except FileNotFoundError:
                # Atomic temporary files may disappear while an analysis runs.
                continue
            if stat.S_ISDIR(info.st_mode):
                continue
            if not stat.S_ISREG(info.st_mode):
                raise ValueError(f'Unsupported state entry: {path}')
            total += info.st_size
    return total


def disk_check(root, state_limit, free_reserve, extra=0):
    used = state_bytes(root)
    free = shutil.disk_usage(root).free
    if used + extra >= state_limit:
        raise DiskLimit(f'State size limit: {used} bytes used, {extra} bytes planned, limit {state_limit}')
    if free - extra < free_reserve:
        raise DiskLimit(f'Free space reserve: {free} bytes free, {extra} bytes planned, reserve {free_reserve}')
    return {'state_bytes':used,'filesystem_free_bytes':free}


def supervise(project, root, config, source, *, sessions=0, duration=30, max_files=6,
              group_files=2, max_kb=10000, state_limit=4*GIB, free_reserve=2*GIB,
              policy='keep', interface='enp0s3', exchange=None, mount=None, stop=None, interval=1):
    """Caller holds the existing per-state orchestrator lock."""
    if sessions < 0 or state_limit <= 0 or free_reserve < 512*MIB:
        raise ValueError('Invalid session count or disk limits')
    if not 1 <= group_files < max_files <= 30 or not 1 <= duration <= 100:
        raise ValueError('Invalid capture settings')
    if not 1000 <= max_kb <= 10000 or max_kb % 1000:
        raise ValueError('Invalid capture file size')
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    run_dir = root/'supervisor_runs'/('run_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'_'+uuid.uuid4().hex[:8])
    run_dir.mkdir(parents=True, mode=0o700)
    snapshot=run_dir/'config.json'
    shutil.copyfile(config,snapshot)
    _,lookback,config_hash=window_manager.configuration(snapshot)
    path=run_dir/'supervisor_manifest.json'
    state={'version':VERSION,'schema_version':'1.0','status':'running','started_utc':orch.utc_now(),
           'configuration_sha256':config_hash,'lookback_seconds':lookback,'sessions_requested':sessions,
           'sessions':[],'state_limit_bytes':state_limit,'free_reserve_bytes':free_reserve,
           'policy':policy,'publication_requested':exchange is not None,'automatic_deletion':False,
           'limitations':['Bounded Dumpcap sessions are restarted; gaps between sessions are possible.',
                          'Disk checks are periodic soft limits, not hard quotas; active writes can overshoot.',
                          'No automatic deletion, restart recovery, or worker acknowledgement.',
                          'State and shared exchange require separate capacity monitoring.']}
    def save(): scheduler.atomic_json(path,state)
    def guard():
        if stop is not None and stop():
            raise StopRequested('Stop requested')
        return disk_check(root,state_limit,free_reserve)
    save()
    try:
        if exchange is not None:
            orch.check_exchange(exchange,mount)
        while sessions == 0 or len(state['sessions']) < sessions:
            guard()
            # Admission headroom for two copies of the upcoming capture files.
            # Derived CSVs, old-window merges and logs are not bounded by this estimate.
            state['last_disk_check']=disk_check(root,state_limit,free_reserve,extra=2*max_kb*1000*max_files)
            if scheduler.digest(snapshot)!=config_hash:
                raise ValueError('Supervisor config snapshot changed')
            save()
            print(f'Supervisor session {len(state["sessions"])+1}',flush=True)
            manifest,result=capture.run_parallel(project,root,snapshot,source,interface=interface,
                duration=duration,max_files=max_files,group_files=group_files,max_kb=max_kb,policy=policy,guard=guard,interval=interval)
            entry={'manifest':str(manifest),'status':result['status'],'closed_files':result.get('closed_files',0),
                   'groups':len(result.get('groups',[])),'error':result.get('error')}
            state['sessions'].append(entry); save()
            if result['status']!='complete':
                err=result.get('error','Incomplete session')
                if err.startswith('DiskLimit:'): raise DiskLimit(err)
                if err.startswith('StopRequested:') or result['status']=='interrupted': raise StopRequested(err)
                raise RuntimeError(err)
            guard()
            if exchange is not None:
                checked=orch.check_exchange(exchange,mount)
                entry['publication']=outbox_publisher.publish_queue(root/'alert_state',checked)
                save()
            state['last_disk_check']=guard(); save()
        state['status']='complete'
    except DiskLimit as exc:
        state.update(status='stopped_disk_limit',error=str(exc))
    except (StopRequested,KeyboardInterrupt) as exc:
        state.update(status='stopped_by_user',error=str(exc))
    except Exception as exc:
        state.update(status='failed',error=f'{type(exc).__name__}: {exc}')
    finally:
        state['finished_utc']=orch.utc_now(); save()
    return path,state


def main(argv=None):
    os.umask(0o077)
    project=Path(__file__).resolve().parent
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--state-root',type=Path,default=project/'live/supervisor_test')
    p.add_argument('--config',type=Path,default=project/'config/lab.json')
    p.add_argument('--source',type=Path,default=Path('/var/log/auth.log'))
    p.add_argument('--interface',default='enp0s3')
    p.add_argument('--sessions',type=orch.bounded(0,10000),default=1,help='0 repeats until stopped')
    p.add_argument('--duration',type=orch.bounded(1,100),default=30)
    p.add_argument('--max-files',type=orch.bounded(2,30),default=6)
    p.add_argument('--group-files',type=orch.bounded(1,29),default=2)
    p.add_argument('--max-kb',type=int,choices=range(1000,10001,1000),default=10000)
    p.add_argument('--state-limit-mib',type=orch.bounded(64,1048576),default=4096)
    p.add_argument('--free-reserve-mib',type=orch.bounded(512,1048576),default=2048)
    p.add_argument('--policy',choices=alert_outbox.POLICIES,default='keep')
    p.add_argument('--exchange',type=Path)
    p.add_argument('--mount',type=Path,default=Path('/media/sf_SOC-LAB'))
    a=p.parse_args(argv)
    stopping=False
    def request_stop(signum,frame):
        nonlocal stopping
        stopping=True
    old={sig:signal.signal(sig,request_stop) for sig in (signal.SIGINT,signal.SIGTERM)}
    try:
        root=orch.safe_root(project,a.state_root)
        if not a.source.is_file() or not os.access(a.source,os.R_OK): raise ValueError('SSH source not readable')
        for name in ('dumpcap','mergecap','tshark'):
            if not shutil.which(name): raise ValueError(f'Missing dependency: {name}')
        with orch.exclusive(root):
            path,state=supervise(project,root,a.config.resolve(strict=True),a.source.absolute(),sessions=a.sessions,
                duration=a.duration,max_files=a.max_files,group_files=a.group_files,max_kb=a.max_kb,
                state_limit=a.state_limit_mib*MIB,free_reserve=a.free_reserve_mib*MIB,policy=a.policy,
                interface=a.interface,exchange=a.exchange,mount=a.mount,stop=lambda:stopping)
        print(f'Manifest: {path}\nStatus: {state["status"]}\nSessions completed: {sum(s["status"]=="complete" for s in state["sessions"])}\nAutomatic deletion: disabled')
        if state.get('error'): print(state['error'],file=sys.stderr)
        return 0 if state['status'] in ('complete','stopped_by_user') else 2
    except (ValueError,OSError,RuntimeError,KeyError) as exc:
        print(f'Supervisor error: {exc}',file=sys.stderr); return 2
    finally:
        for sig,handler in old.items(): signal.signal(sig,handler)


if __name__=='__main__': raise SystemExit(main())
