# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from window_manager import RULES, configuration, plan, prepare_network


class WindowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.captures = self.root / 'captures'
        self.captures.mkdir()
        self.config = self.root / 'lab.json'
        self.cfg = {r: {'window_seconds': '180' if r == 'http_suspicious' else '1'} for r in RULES}
        self.config.write_text(json.dumps(self.cfg))
        self.base = datetime(2026, 12, 4, tzinfo=timezone.utc)
        self.target = self.session('target', 180, 270)

    def ts(self, seconds):
        return (self.base + timedelta(seconds=seconds)).isoformat()

    def session(self, name, start, end, status='complete', interface='enp0s3'):
        p = self.captures / ('session_' + name)
        p.mkdir()
        data = name.encode()
        (p/'traffic.pcapng').write_bytes(data)
        m = {'schema_version':'1.0', 'status':status, 'dumpcap_exit_code':0,
             'unregistered_files':[], 'max_files':1, 'interface':interface,
             'started_utc':self.ts(start), 'finished_utc':self.ts(end),
             'captures':[{'file':'traffic.pcapng','bytes':len(data),
                          'sha256':hashlib.sha256(data).hexdigest()}]}
        (p/'capture_manifest.json').write_text(json.dumps(m))
        return p

    def get(self):
        return plan(self.captures, self.target, self.config)

    def test_single_session_reports_missing_history(self):
        p = self.get()
        self.assertEqual(p['lookback_seconds'], 180)
        self.assertEqual(p['nominal_gaps'][0]['seconds'], 180)
        self.assertFalse(p['nominal_coverage_complete'])
        self.assertEqual(p['capture_count'], 1)

    def test_adjacent_sessions_selected_in_order(self):
        a = self.session('z', -10, 90)
        b = self.session('a', 90, 180)
        p = self.get()
        self.assertEqual([x['path'] for x in p['sessions']], list(map(str, (a,b,self.target))))
        self.assertTrue(p['nominal_coverage_complete'])

    def test_gap_between_sessions(self):
        self.session('old', 0, 175)
        self.assertEqual(self.get()['nominal_gaps'][0]['seconds'], 5)

    def test_old_future_and_other_interface_excluded(self):
        self.session('old', -100, 0)
        self.session('future', 270, 360)
        self.session('other', 0, 180, interface='eth0')
        self.assertEqual(len(self.get()['sessions']),1)

    def test_incomplete_ignored(self):
        self.session('running', 0, 180, status='running')
        self.assertEqual(len(self.get()['skipped_incomplete_sessions']),1)

    def test_incomplete_target_rejected(self):
        self.target = self.session('running', 0, 90, status='running')
        with self.assertRaisesRegex(ValueError,'must be complete'):
            self.get()

    def test_overlapping_sessions_rejected(self):
        self.session('overlap', 0, 190)
        with self.assertRaisesRegex(ValueError,'Overlapping'):
            self.get()

    def test_session_crossing_cutoff_rejected(self):
        self.session('cross', 200, 300)
        with self.assertRaisesRegex(ValueError,'cutoff'):
            self.get()

    def test_configuration_used_and_rounded_up(self):
        self.cfg['http_suspicious']['window_seconds']='181.25'
        self.config.write_text(json.dumps(self.cfg))
        self.assertEqual(self.get()['lookback_seconds'],182)

    def test_bad_configuration_rejected(self):
        self.cfg['http_suspicious']['window_seconds']='NaN'
        self.config.write_text(json.dumps(self.cfg))
        with self.assertRaisesRegex(ValueError,'Invalid configured window'):
            self.get()

    def test_unregistered_capture_rejected(self):
        (self.target/'extra.pcapng').write_bytes(b'extra')
        with self.assertRaisesRegex(ValueError,'Unregistered'):
            self.get()

    def test_plan_is_read_only(self):
        before = {p: p.read_bytes() for p in self.root.rglob('*') if p.is_file()}
        self.get()
        self.assertEqual(before,{p:p.read_bytes() for p in self.root.rglob('*') if p.is_file()})

    def test_prepare_uses_existing_manager(self):
        result = self.get()
        def fake_prepare(sessions, ssh, stage, executable):
            self.assertEqual(sessions,[self.target])
            self.assertIsNone(ssh)
            self.assertEqual(executable,'mergecap')
            batch = stage / 'batch_test'
            batch.mkdir()
            return batch, {'capture_manifests':[{'path':str(self.target/'capture_manifest.json'),'sha256':result['sessions'][0]['manifest_sha256']}]}
        with patch('window_manager.prepare',side_effect=fake_prepare):
            out = prepare_network(result,self.root/'out')
            self.assertEqual(out,self.root/'out/batch_test')
            self.assertEqual(json.loads((out/'window_plan.json').read_text()),result)

    def test_manifest_change_during_prepare_rejected(self):
        result = self.get()
        def fake_prepare(sessions, ssh, stage, executable):
            batch = stage / 'batch_test'
            batch.mkdir()
            return batch, {'capture_manifests':[{'path':str(self.target/'capture_manifest.json'),'sha256':'0'*64}]}
        with patch('window_manager.prepare',side_effect=fake_prepare):
            with self.assertRaisesRegex(ValueError,'changed during preparation'):
                prepare_network(result,self.root/'out')
        self.assertEqual(list((self.root/'out').iterdir()),[])

    def test_manifest_change_before_prepare_rejected(self):
        result = self.get()
        path = self.target/'capture_manifest.json'
        path.write_text(path.read_text()+'\n')
        with self.assertRaisesRegex(ValueError,'changed after planning'):
            prepare_network(result,self.root/'out')


if __name__=='__main__':
    unittest.main()
