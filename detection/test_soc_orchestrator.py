# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Integration tests with simulated Dumpcap, Mergecap and Detection Engine."""
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

import soc_orchestrator as orch
from test_alert_deduplicator import alert


class OrchestratorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.project = Path(temp.name)
        self.root = self.project/'live'/'test'
        self.root.mkdir(parents=True)
        self.config = self.project/'lab.json'
        self.config.write_text(json.dumps({r:{'window_seconds':180 if r=='http_suspicious' else 1}
                                          for r in orch.windows.RULES}), encoding='utf-8')
        self.source = self.project/'auth.log'
        self.source.write_bytes(b'historical\n')
        self.bin = self.project/'bin'
        self.bin.mkdir()
        shutil.copyfile(Path(orch.__file__).parent/'network_collector.py', self.project/'network_collector.py')
        self.fake('dumpcap', '''
import sys, os
from pathlib import Path
root = Path(sys.argv[-1]).parent
count = int(next(x.split(':')[1] for x in sys.argv if x.startswith('files:')))
for i in range(count):
    p = root / f'traffic_{i}.pcapng'
    p.write_bytes(root.name.encode() + str(i).encode())
    with open(os.environ['SOC_TEST_LOG'], 'ab') as log:
        log.write(b'new log record\\n')
    print(p, flush=True)
''')
        self.fake('mergecap', '''
import sys
from pathlib import Path
a=sys.argv.index('-w')
Path(sys.argv[a+1]).write_bytes(b''.join(Path(p).read_bytes() for p in sys.argv[a+2:]))
''')
        self.fake('tshark', 'pass\n')
        self.fixture = self.project/'alert.json'
        self.fixture.write_text(json.dumps(alert()), encoding='utf-8')
        (self.project/'run.py').write_text('''
import hashlib,json,sys
from pathlib import Path
arg=lambda flag: Path(sys.argv[sys.argv.index(flag)+1])
raw, out=arg('--raw-dir'),arg('--output'); out.mkdir()
sha=lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
cap=raw/'traffic_merged.pcapng'
a=json.loads((Path(__file__).parent/'alert.json').read_text())
a['alert_id']='sim-'+sha(cap)[:16]
a['evidence'][0].update(capture_sha256=sha(cap),evidence_id=a['alert_id']+':e0001')
alerts=[a]
report={'schema_version':'1.0','engine_version':'0.1.2','alerts':alerts,
'evidence_verification':{'status':'passed'},'summary':{'packet_rows':12},
'extraction_manifest':{'producer':'tshark','captures':[{'capture':cap.name,'capture_sha256':sha(cap)}],
'logs':[{'file':p.name,'sha256':sha(p)} for p in sorted(raw.glob('*.log'))]}}
triage={'schema_version':'1.0','alerts':alerts,'allowed_evidence_ids':[a['evidence'][0]['evidence_id']]}
for name,data in [('run_report.json',report),('alerts.json',{'schema_version':'1.0','alerts':alerts}),('triage_input.json',triage)]:
 (out/name).write_text(json.dumps(data),encoding='utf-8')
(out/'summary.txt').write_text('simulated report',encoding='utf-8')
''', encoding='utf-8')
        env = patch.dict(os.environ, {'PATH':str(self.bin)+os.pathsep+os.environ.get('PATH',''),
                                      'SOC_TEST_LOG':str(self.source)})
        env.start(); self.addCleanup(env.stop)

    def fake(self, name, body):
        path=self.bin/name
        path.write_text('#!/usr/bin/env python3\n'+body, encoding='utf-8')
        path.chmod(0o700)

    def run_cycle(self, **kw):
        with orch.exclusive(self.root):
            folder, result = orch.cycle(self.project,self.root,self.config,self.source,
                                        duration=1,max_files=1,interval=1,policy='lab-exact-candidate',**kw)
        self.assertEqual(json.loads((folder/'orchestrator_manifest.json').read_text()),result)
        return result

    def test_complete_real_module_chain(self):
        r=self.run_cycle()
        self.assertEqual(r['status'],'complete',r.get('error'))
        self.assertEqual(r['outbox']['counts']['queued'],1)
        self.assertEqual(r['publication'],'disabled')
        self.assertFalse(r['window_plan']['nominal_coverage_complete'])
        manifest=json.loads((self.root/'ssh_logs/ssh_manifest.json').read_text())
        self.assertEqual(len(manifest['chunks']),1)
        self.assertEqual((self.root/'ssh_logs'/manifest['chunks'][0]['file']).read_bytes(),b'new log record\n')

    def test_two_cycles_deduplicate_and_keep_history(self):
        a=self.run_cycle(); b=self.run_cycle()
        self.assertEqual(a['status'],'complete',a.get('error'))
        self.assertEqual(b['status'],'complete',b.get('error'))
        self.assertEqual(len(b['window_plan']['sessions']),2)
        self.assertEqual(b['outbox']['counts']['held_duplicate_candidates'],1)
        self.assertEqual(len(list((self.root/'alert_state/outbox').glob('*.json'))),1)

    def test_capture_failure_stops_before_analysis(self):
        self.fake('dumpcap','raise SystemExit(1)\n')
        r=self.run_cycle()
        self.assertEqual(r['status'],'failed')
        self.assertEqual(r['stage'],'capture')
        self.assertFalse((self.root/'alert_state').exists())

    def test_merge_failure_stops_before_analysis(self):
        self.fake('mergecap','raise SystemExit(1)\n')
        r=self.run_cycle()
        self.assertEqual(r['status'],'failed')
        self.assertEqual(r['stage'],'evidence_preparation')
        self.assertFalse((self.root/'alert_state').exists())

    def test_engine_failure_stops_before_outbox(self):
        (self.project/'run.py').write_text('raise SystemExit(2)\n')
        r=self.run_cycle()
        self.assertEqual(r['status'],'failed')
        self.assertEqual(r['stage'],'detection_validation')
        self.assertFalse((self.root/'alert_state').exists())

    def test_explicit_publication_and_replay(self):
        exchange=self.project/'exchange'; exchange.mkdir()
        with patch.object(orch,'check_exchange',return_value=exchange):
            a=self.run_cycle(exchange=exchange,mount=self.project)
            b=self.run_cycle(exchange=exchange,mount=self.project)
        self.assertEqual(a['status'],'complete',a.get('error'))
        self.assertEqual(b['status'],'complete',b.get('error'))
        self.assertEqual(a['publication']['counts']['published'],1)
        self.assertEqual(b['publication']['counts']['already_present'],1)
        self.assertEqual(len(list((exchange/'inbox').glob('*.json'))),1)

    def test_unmounted_exchange_fails_before_capture(self):
        exchange=self.project/'exchange'; exchange.mkdir()
        r=self.run_cycle(exchange=exchange,mount=self.project)
        self.assertEqual(r['status'],'failed')
        self.assertEqual(r['stage'],'preflight')
        self.assertFalse((self.root/'captures').exists())

    def test_lock_excludes_second_orchestrator(self):
        with orch.exclusive(self.root):
            with self.assertRaises(BlockingIOError):
                with orch.exclusive(self.root):
                    self.fail('unexpected second lock')

    def test_state_outside_live_rejected(self):
        with self.assertRaises(ValueError):
            orch.safe_root(self.project,self.project/'other')

if __name__=='__main__': unittest.main()
