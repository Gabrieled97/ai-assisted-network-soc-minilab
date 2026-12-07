# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Parallel integration with fake Dumpcap, Mergecap and Detection Engine."""
import json
from pathlib import Path
import unittest
from unittest.mock import patch
import continuous_acquisition as c
import test_soc_orchestrator as fixture


class ParallelTests(unittest.TestCase):
    setUp = fixture.OrchestratorTests.setUp
    fake = fixture.OrchestratorTests.fake

    def slow_collector(self, failure=False):
        self.fake('dumpcap', '''
import sys,time
from pathlib import Path
root=Path(sys.argv[-1]).parent
for i in range(3):
    p=root/f'traffic_{i}.pcapng'
    p.write_bytes(str(i).encode())
    print(p,flush=True)
    time.sleep(0.65)
''' + ('raise SystemExit(2)\n' if failure else ''))

    def run_parallel(self):
        path,r=c.run_parallel(self.project,self.root,self.config,self.source,duration=1,max_files=3,group_files=1,interval=0.1,policy='lab-exact-candidate')
        self.assertEqual(json.loads(path.read_text()),r)
        return r

    def test_parallel_real_chain(self):
        self.slow_collector()
        r=self.run_parallel()
        self.assertEqual(r['status'],'complete',r.get('error'))
        self.assertEqual(r['closed_files'],3)
        self.assertEqual(len(r['groups']),3)
        self.assertTrue(r['groups'][0]['collector_running_at_analysis_start'])
        self.assertTrue(all(g['status']=='complete' for g in r['groups']))
        self.assertEqual(len(list((self.root/'alert_state/outbox').glob('*.json'))),1)
        self.assertEqual(r['groups'][1]['outbox']['held_duplicate_candidates'],1)
        group=Path(r['groups'][0]['group'])
        m=json.loads((group/'capture_manifest.json').read_text())
        self.assertIsNone(m['dumpcap_exit_code'])
        self.assertEqual(m['capture_kind'],'closed_segment_group')
        self.assertEqual(len(m['captures']),1)
        original=Path(r['source_session'])
        self.assertEqual(len(list(original.glob('*.pcapng'))),3)

    def test_collector_failure(self):
        self.slow_collector(failure=True)
        r=self.run_parallel()
        self.assertEqual(r['status'],'failed')
        self.assertIn('collector exited',r['error'])
        self.assertEqual(r['publication'],'disabled')

    def test_analysis_failure(self):
        self.slow_collector()
        (self.project/'run.py').write_text('raise SystemExit(2)\n')
        r=self.run_parallel()
        self.assertEqual(r['status'],'failed')
        self.assertFalse((self.root/'alert_state').exists())

    def test_reject_invalid_group_size(self):
        with self.assertRaises(ValueError):
            c.run_parallel(self.project,self.root,self.config,self.source,max_files=2,group_files=2)

    def test_seal_only_registered_files_and_tamper(self):
        source=self.root/'session_source'; source.mkdir()
        a=source/'a.pcapng'; a.write_bytes(b'closed')
        (source/'open.pcapng').write_bytes(b'open')
        m={'schema_version':'1.0','collector_version':'0.1.0','status':'running','interface':'enp0s3','started_utc':'2026-01-01T00:00:00+00:00','captures':[{'file':a.name,'bytes':a.stat().st_size,'sha256':c.evidence.digest(a),'registered_utc':'2026-01-01T00:00:01+00:00'}]}
        raw=json.dumps(m).encode()
        with self.assertRaises(ValueError): c.seal_group(source,raw,0,2,self.root/'groups')
        group=c.seal_group(source,raw,0,1,self.root/'groups')
        self.assertFalse((group/'open.pcapng').exists())
        c.evidence.capture_inputs([group])
        (group/'source_manifest.json').write_bytes(raw+b' ')
        with self.assertRaises(ValueError): c.evidence.capture_inputs([group])
        a.write_bytes(b'altered')
        with self.assertRaises(ValueError): c.seal_group(source,raw,0,1,self.root/'other')

if __name__=='__main__': unittest.main()
