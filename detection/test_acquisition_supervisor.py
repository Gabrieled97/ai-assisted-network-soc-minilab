# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Supervisor policy tests and integration with the existing simulated tool fixture."""
import json
from pathlib import Path
import unittest
from unittest.mock import patch
import acquisition_supervisor as s
import test_soc_orchestrator as fixture


class SupervisorTests(unittest.TestCase):
    setUp = fixture.OrchestratorTests.setUp
    fake = fixture.OrchestratorTests.fake

    def run_supervisor(self, **kw):
        options=dict(sessions=2,duration=1,max_files=3,group_files=1,max_kb=1000,
                     state_limit=64*s.MIB,free_reserve=512*s.MIB,policy='lab-exact-candidate',interval=0.1)
        options.update(kw)
        with s.orch.exclusive(self.root):
            path,result=s.supervise(self.project,self.root,self.config,self.source,**options)
        self.assertEqual(json.loads(path.read_text()),result)
        return result

    def test_two_sessions_preserve_state(self):
        r=self.run_supervisor()
        self.assertEqual(r['status'],'complete',r.get('error'))
        self.assertEqual(len(r['sessions']),2)
        self.assertTrue(all(x['closed_files']==3 for x in r['sessions']))
        self.assertEqual(len(list((self.root/'captures').glob('session_*'))),2)
        self.assertEqual(len(list((self.root/'alert_state/outbox').glob('*.json'))),1)

    def test_state_limit_preflight_preserves_files(self):
        p=self.root/'retained.bin'; p.write_bytes(b'original')
        r=self.run_supervisor(state_limit=1024)
        self.assertEqual(r['status'],'stopped_disk_limit')
        self.assertEqual(p.read_bytes(),b'original')
        self.assertFalse((self.root/'captures').exists())

    def test_free_reserve_preflight(self):
        r=self.run_supervisor(free_reserve=10**18)
        self.assertEqual(r['status'],'stopped_disk_limit')
        self.assertEqual(r['sessions'],[])

    def test_mid_session_disk_guard(self):
        # Stop after the preflight and first guard within the acquisition runner.
        original=s.disk_check; calls=0
        def check(*args,**kwargs):
            nonlocal calls
            calls+=1
            if calls>=4: raise s.DiskLimit('simulated disk pressure')
            return original(*args,**kwargs)
        with patch.object(s,'disk_check',side_effect=check):
            r=self.run_supervisor()
        self.assertEqual(r['status'],'stopped_disk_limit',r.get('error'))
        self.assertEqual(len(r['sessions']),1)
        self.assertEqual(r['sessions'][0]['status'],'failed')

    def test_stop_request(self):
        r=self.run_supervisor(sessions=0,stop=lambda:True)
        self.assertEqual(r['status'],'stopped_by_user')
        self.assertEqual(r['sessions'],[])

    def test_failed_collector_no_restart(self):
        self.fake('dumpcap','raise SystemExit(2)\n')
        r=self.run_supervisor()
        self.assertEqual(r['status'],'failed')
        self.assertEqual(len(r['sessions']),1)

    def test_publication_idempotent(self):
        exchange=self.project/'exchange'; exchange.mkdir()
        with patch.object(s.orch,'check_exchange',return_value=exchange):
            r=self.run_supervisor(exchange=exchange,mount=self.project)
        self.assertEqual(r['status'],'complete',r.get('error'))
        self.assertEqual(r['sessions'][0]['publication']['counts']['published'],1)
        self.assertEqual(r['sessions'][1]['publication']['counts']['already_present'],1)
        self.assertEqual(len(list((exchange/'inbox').glob('*.json'))),1)

    def test_symlink_rejected(self):
        (self.root/'link').symlink_to(self.source)
        with self.assertRaises(ValueError): s.state_bytes(self.root)


if __name__=='__main__': unittest.main()
