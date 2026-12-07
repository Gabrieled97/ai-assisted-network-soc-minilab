# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
import copy
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from alert_outbox import stage, digest
from test_alert_deduplicator import alert


class OutboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.state = self.root / 'state'
        self.a = alert()
        self.b = copy.deepcopy(self.a)
        self.b.update(alert_id='b', alert_name='ICMP-002')
        self.b['evidence'][0].update(evidence_id='b:e0001', capture_sha256='c'*64, frame=30)

    def report(self, name, alerts):
        p = self.root / (name+'.json')
        p.write_text(json.dumps({'schema_version':'1.0','alerts':alerts,'allowed_evidence_ids':[e['evidence_id'] for a in alerts for e in a['evidence']]}),encoding='utf-8')
        return p

    def run_report(self, name, alerts, policy='lab-exact-candidate'):
        return stage(self.report(name,alerts),self.state,policy)

    def test_first_and_replay(self):
        a=self.run_report('a',[self.a]); b=self.run_report('b',[self.a]); self.assertFalse(a['replay']); self.assertTrue(b['replay']); self.assertEqual(a['outbox_sha256'],b['outbox_sha256']); self.assertEqual(len(list((self.state/'outbox').glob('*.json'))),1)

    def test_cross_capture_candidate(self):
        self.run_report('a',[self.a]); b=self.run_report('b',[self.b]); self.assertEqual(b['counts']['held_duplicate_candidates'],1); self.assertIsNone(b['outbox_sha256'])
        with sqlite3.connect(self.state/'history.sqlite3') as db:
            self.assertEqual(db.execute('SELECT count(*) FROM reports').fetchone()[0],2); self.assertEqual(db.execute('SELECT count(*) FROM observations').fetchone()[0],2)

    def test_keep_policy(self):
        self.run_report('a',[self.a],'keep'); b=self.run_report('b',[self.b],'keep'); self.assertEqual(b['counts']['queued'],1)

    def test_changed_evidence(self):
        self.run_report('a',[self.a]); self.b['evidence'][0]['timestamp_epoch']='1795643715.356258060'; b=self.run_report('b',[self.b]); self.assertEqual(b['counts']['queued'],1)

    def test_mixed_payload_evidence_ids(self):
        self.run_report('a',[self.a]); c=copy.deepcopy(self.b); c.update(alert_id='c',alert_name='ICMP-003'); c['evidence'][0].update(evidence_id='c:e0001',timestamp_epoch='1795643715.356258060'); r=self.run_report('mixed',[self.b,c]); raw=(self.state/'outbox'/(r['outbox_sha256']+'.json')).read_bytes(); self.assertEqual(digest(raw),r['outbox_sha256']); payload=json.loads(raw); self.assertEqual(payload['alerts'],[c]); self.assertEqual(payload['allowed_evidence_ids'],['c:e0001'])

    def test_ambiguous_same_batch_kept(self):
        self.run_report('a',[self.a]); c=copy.deepcopy(self.b); c.update(alert_id='c',alert_name='ICMP-003'); c['evidence'][0]['evidence_id']='c:e0001'; r=self.run_report('b',[self.b,c]); self.assertEqual(r['counts']['queued'],2)

    def test_ambiguous_history_kept(self):
        self.run_report('a',[self.a,self.b]); c=copy.deepcopy(self.b); c.update(alert_id='c',alert_name='ICMP-003'); c['evidence'][0]['evidence_id']='c:e0001'; r=self.run_report('b',[c]); self.assertEqual(r['counts']['queued'],1)

    def test_empty(self):
        r=self.run_report('empty',[]); self.assertIsNone(r['outbox_sha256']); self.assertEqual(r['counts']['queued'],0)

    def test_invalid_evidence_ids(self):
        p=self.report('a',[self.a]); d=json.loads(p.read_bytes()); d['allowed_evidence_ids']=[]; p.write_text(json.dumps(d));
        with self.assertRaises(ValueError): stage(p,self.state)
        self.assertFalse((self.state/'history.sqlite3').exists())

    def test_policy_change_rejected(self):
        self.run_report('a',[self.a]);
        with self.assertRaises(ValueError): self.run_report('b',[self.b],'keep')

    def test_source_unchanged(self):
        p=self.report('a',[self.a]); raw=p.read_bytes(); stage(p,self.state); self.assertEqual(p.read_bytes(),raw)
        with sqlite3.connect(self.state/'history.sqlite3') as db: self.assertEqual(db.execute('SELECT original FROM reports').fetchone()[0],raw)

    def test_recover_after_export_failure(self):
        p=self.report('a',[self.a]);
        with patch('alert_outbox.export_file',side_effect=OSError('simulated')):
            with self.assertRaises(OSError): stage(p,self.state)
        r=stage(p,self.state); self.assertTrue(r['replay']); self.assertTrue((self.state/'outbox'/(r['outbox_sha256']+'.json')).exists())

    def test_tampered_outbox_rejected(self):
        p=self.report('a',[self.a]); r=stage(p,self.state); f=self.state/'outbox'/(r['outbox_sha256']+'.json'); f.write_bytes(b'changed');
        with self.assertRaises(ValueError): stage(p,self.state)
        self.assertEqual(f.read_bytes(),b'changed')

    def test_conflicting_alert_id_rejected(self):
        self.run_report('a',[self.a]); b=copy.deepcopy(self.a); b['evidence'][0]['timestamp_epoch']='1795643715.356258060';
        with self.assertRaises(ValueError): self.run_report('b',[b])

if __name__=='__main__': unittest.main()
