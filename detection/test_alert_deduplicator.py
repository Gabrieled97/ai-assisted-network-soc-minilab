# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
import copy
import json
from pathlib import Path
import tempfile
import unittest
from alert_deduplicator import fingerprint, compare


def alert(rule='icmp_anomaly'):
    kind = {'icmp_anomaly':'packet', 'port_scan':'packet', 'service_discovery':'http_exchange',
            'http_suspicious':'http_exchange', 'ssh_failed':'ssh_log'}[rule]
    e = {'kind': kind, 'timestamp_epoch':'1795643714.356258060', 'source':'192.168.1.10',
         'destination':'192.168.1.20', 'source_port':None, 'destination_port':None,
         'capture':'a.pcapng', 'capture_sha256':'a'*64, 'frame':1, 'tcp_stream':0, 'evidence_id':'a:e0001'}
    if kind == 'http_exchange':
        e.update(request_timestamp_epoch='1795643714.356258060', response_timestamp_epoch='1795643714.456258060',
                 source_port=50000, destination_port=8000, method='GET', uri='/test', status=404, user_agent='test',
                 request_frame=1, response_frame=2)
    if kind == 'ssh_log':
        e.update(raw='example Failed password', host='lab', status='failed', user='test', source_port=50000,
                 file='auth.log', file_sha256='b'*64, line=2)
    return {'schema_version':'1.0', 'alert_id':'a', 'alert_name':'ICMP-001', 'rule_id':rule,
            'severity':'medium', 'source_ip':'192.168.1.10', 'destination_ip':'192.168.1.20',
            'destination_port':None, 'time':{'first_epoch':'1795643714.356258060','alert_epoch':'1795643714.456258060'},
            'window':{'seconds':'1','bounds':'(t-W,t]'}, 'thresholds':{'min_requests':6}, 'evidence':[e],
            'evidence_check':'references_and_values_match_loaded_inputs'}


class DedupTests(unittest.TestCase):
    def test_capture_changes(self):
        a=alert(); b=copy.deepcopy(a); b['alert_id']='b'; b['evidence'][0].update(capture='merged.pcapng',capture_sha256='c'*64,frame=42,tcp_stream=8,evidence_id='b:e0001')
        self.assertEqual(fingerprint(a),fingerprint(b))
    def test_time_changes(self):
        a=alert(); b=copy.deepcopy(a); b['evidence'][0]['timestamp_epoch']='1795643715.356258060'
        self.assertNotEqual(fingerprint(a),fingerprint(b))
    def test_exact_precision(self):
        a=alert(); b=copy.deepcopy(a); b['evidence'][0]['timestamp_epoch']='1795643714.356258061'
        self.assertNotEqual(fingerprint(a),fingerprint(b))
    def test_equivalent_decimal(self):
        a=alert(); b=copy.deepcopy(a); b['evidence'][0]['timestamp_epoch']='1795643714.35625806'
        self.assertEqual(fingerprint(a),fingerprint(b))
    def test_rule_changes(self):
        self.assertNotEqual(fingerprint(alert()),fingerprint(alert('port_scan')))
    def test_threshold_changes(self):
        a=alert(); b=copy.deepcopy(a); b['thresholds']['min_requests']=7
        self.assertNotEqual(fingerprint(a),fingerprint(b))
    def test_multiplicity(self):
        a=alert(); b=copy.deepcopy(a); b['evidence'].append(copy.deepcopy(b['evidence'][0]))
        self.assertNotEqual(fingerprint(a),fingerprint(b))
    def test_order(self):
        a=alert(); a['evidence'].append(dict(a['evidence'][0],timestamp_epoch='1795643714.456258060')); b=copy.deepcopy(a); b['evidence'].reverse()
        self.assertEqual(fingerprint(a),fingerprint(b))
    def test_http_frames_and_stream(self):
        a=alert('service_discovery'); b=copy.deepcopy(a); b['evidence'][0].update(request_frame=10,response_frame=11,tcp_stream=20,capture_sha256='c'*64)
        self.assertEqual(fingerprint(a),fingerprint(b)); b['evidence'][0]['uri']='/other'; self.assertNotEqual(fingerprint(a),fingerprint(b))
    def test_ssh_context_excluded(self):
        a=alert('ssh_failed'); b=copy.deepcopy(a); b['evidence'].append(dict(alert()['evidence'][0],role='matching_ssh_connection_context')); b['evidence'][0].update(file='chunk.log',line=42,file_sha256='d'*64)
        self.assertEqual(fingerprint(a),fingerprint(b))
    def test_unverified_rejected(self):
        a=alert(); a['evidence_check']='unknown'
        with self.assertRaises(ValueError): fingerprint(a)
    def test_missing_field_rejected(self):
        a=alert(); del a['evidence'][0]['timestamp_epoch']
        with self.assertRaises(KeyError): fingerprint(a)
    def test_compare_nonmutating(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'old.json'; q=Path(td)/'new.json'; a=alert(); b=copy.deepcopy(a); b['alert_id']='b'; b['evidence'][0]['frame']=50
            p.write_text(json.dumps({'schema_version':'1.0','alerts':[a]}),encoding='utf-8'); q.write_text(json.dumps({'schema_version':'1.0','alerts':[b]}),encoding='utf-8'); before=q.read_bytes()
            result=compare(q,[p]); self.assertEqual(result['counts'],{'new_candidate':0,'duplicate_candidate':1}); self.assertEqual(q.read_bytes(),before)
            self.assertEqual([m['alert_id'] for m in result['results'][0]['matches']],['a'])
            self.assertEqual(compare(q,[])['counts']['new_candidate'],1)
    def test_empty_report(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'empty.json'; p.write_text('{"schema_version":"1.0","alerts":[]}',encoding='utf-8')
            self.assertEqual(compare(p,[])['counts'],{'new_candidate':0,'duplicate_candidate':0})

if __name__=='__main__': unittest.main()
