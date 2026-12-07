# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the real SSH parser and batch provenance; packet merge is mocked."""
import hashlib
import json
from pathlib import Path
import unittest
import test_evidence_manager as fixture
from evidence_manager import prepare
from detection_scheduler import verify_batch
from src.ssh_logs import load_ssh_events
from src.detectors.ssh_failed import detect
from ssh_temporal_window import bounds

SETTINGS={'year':2026,'timezone':'UTC','timezone_confirmed':True}
START='2026-12-04T12:00:00+00:00'
END='2026-12-04T12:01:00+00:00'


def auth(stamp, port=40001):
    return f'{stamp} UbuntuSocLab sshd-session[123]: Failed password for soclab from 192.168.1.10 port {port} ssh2\n'.encode()


class TemporalTests(unittest.TestCase):
    setUp=fixture.EvidenceTests.setUp
    save=fixture.EvidenceTests.save
    fake_merge=fixture.EvidenceTests.fake_merge

    def set_log(self, data):
        (self.logs/self.log_name).unlink()
        self.log_data=data
        h=hashlib.sha256(data).hexdigest()
        self.log_name=f'auth_1_2_0_{len(data)}_{h}.log'
        (self.logs/self.log_name).write_bytes(data)
        self.ssh['chunks']=[{'file':self.log_name,'bytes':len(data),'lines':data.count(b'\n'),'sha256':h,
                            'source_device':1,'source_inode':2,'start_offset':0,'end_offset':len(data)}]
        self.ssh['cursor']['offset']=len(data)
        self.save()

    def batch(self):
        return prepare([self.session], self.logs, self.out, ssh_window=(START,END),ssh_settings=SETTINGS)

    def test_boundaries_offsets_and_provenance(self):
        old=auth('2026-12-04T11:59:59.999999Z')
        a=auth('2026-12-04T12:00:00.000000Z')
        b=auth('2026-12-04T13:00:59.999999+01:00',40002)
        future=auth('2026-12-04T12:01:00.000000Z')
        self.set_log(old+b'other log\n'+a+b+a+future)
        path,m=self.batch(); selection=m['ssh_temporal_selection']; record=selection['source_chunks'][0]
        self.assertEqual(selection['counts'],{'included_lines':3,'before_window_lines':1,'at_or_after_window_lines':1,'ignored_non_auth_lines':1})
        raw=path/'raw'/m['ssh_chunks'][0]['file']
        self.assertEqual(raw.read_bytes(),a+b+a)
        self.assertEqual([x['source_line'] for x in record['line_mapping']],[3,4,5])
        for mapping,line in zip(record['line_mapping'],[a,b,a]):
            self.assertEqual(self.log_data[mapping['source_start_offset']:mapping['source_end_offset']],line)
        self.assertEqual((self.logs/self.log_name).read_bytes(),self.log_data)
        self.assertFalse(m['temporal_alignment_validated'])
        verify_batch(path)
        ev,diag=load_ssh_events(raw,SETTINGS)
        self.assertEqual(len(ev),2); self.assertEqual(diag['duplicate_records'],1)
        findings=detect(ev, SETTINGS | {'destination_ip':'192.168.1.20','window_seconds':'60','min_failures':2})
        self.assertEqual(len(findings),1)

    def test_empty_selection(self):
        self.set_log(auth('2026-12-04T11:00:00.000000Z')+b'other\n')
        path,m=self.batch(); self.assertEqual(m['ssh_chunks'],[])
        self.assertEqual(m['ssh_temporal_selection']['counts']['before_window_lines'],1)
        verify_batch(path)

    def test_out_of_order_records(self):
        a=auth('2026-12-04T12:00:30.000000Z'); b=auth('2026-12-04T12:00:10.000000Z')
        self.set_log(a+b); path,m=self.batch()
        self.assertEqual((path/'raw'/m['ssh_chunks'][0]['file']).read_bytes(),a+b)

    def test_bad_auth_fails_closed(self):
        self.set_log(b'bad Failed password line\n')
        with self.assertRaises(ValueError): self.batch()
        self.assertFalse(any(self.out.iterdir()))

    def test_legacy_rejected(self):
        self.set_log(b'Dec  4 12:00:20 UbuntuSocLab sshd[123]: Failed password for soclab from 192.168.1.10 port 40001 ssh2\n')
        with self.assertRaisesRegex(ValueError,'explicit ISO'): self.batch()

    def test_tampered_source(self):
        (self.logs/self.log_name).write_bytes(b'tampered\n')
        with self.assertRaisesRegex(ValueError,'SHA-256 mismatch'): self.batch()

    def test_invalid_bounds(self):
        for lo,hi in [(END,START),(START,START),('2026-12-04T12:00:00',END)]:
            with self.assertRaises(ValueError): bounds(lo,hi)

if __name__=='__main__': unittest.main()
