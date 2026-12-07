# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import system_doctor as sd


def put(p, data):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data), encoding='utf-8')
    return p


class DoctorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.d = sd.Doctor()

    def status(self):
        return self.d.results[-1][0]

    def payload(self):
        p = put(self.root / 'inbox' / 'temp.json', {'schema_version': '1.0', 'alerts': []})
        return p.rename(p.with_name(sd.sha256(p) + '.json'))

    def case(self):
        p = self.payload()
        folder = self.root / 'cases' / 'case-example'
        batch = self.root / 'batches' / p.stem
        batch.mkdir(parents=True)
        (batch / 'triage_input.json').write_bytes(p.read_bytes())
        put(batch / 'ingested.json', {'cases': [folder.name]})
        for name in sd.CASE_FILES:
            if name.endswith('.json'):
                put(folder / name, {})
        (folder / 'system_prompt.txt').write_text('test', encoding='utf-8')
        put(folder / 'ready.json', {'prompt_sha256': sd.sha256(folder / 'system_prompt.txt'), 'batch_sha256': p.stem})
        put(folder / 'case_report.json', {'metadata': {'case_id': folder.name}, 'analysis_status': 'checks_passed', 'raw_ai_report': 'attempts/attempt-000001/ai_report.txt'})
        attempt = folder / 'attempts' / 'attempt-000001'
        put(attempt / 'evaluation.json', {})
        put(attempt / 'api_response.json', {})
        (attempt / 'ai_report.txt').write_text('test', encoding='utf-8')
        return folder

    def test_inbox_valid(self):
        self.payload()
        self.d.audit_inbox(self.root, 1)
        self.assertEqual(self.status(), 'PASS')

    def test_inbox_tampered(self):
        self.payload().write_text('{}')
        self.d.audit_inbox(self.root, 1)
        self.assertEqual(self.status(), 'FAIL')

    def test_inbox_count(self):
        self.payload()
        self.d.audit_inbox(self.root, 2)
        self.assertEqual(self.status(), 'FAIL')

    def test_missing_inbox_fresh(self):
        self.d.audit_inbox(self.root, None)
        self.assertEqual(self.status(), 'WARNING')

    def test_case_valid_and_readonly(self):
        self.case()
        before = {p: sd.sha256(p) for p in self.root.rglob('*') if p.is_file()}
        self.d.audit_cases(self.root, 1)
        self.assertEqual(self.status(), 'PASS')
        self.assertEqual(before, {p: sd.sha256(p) for p in self.root.rglob('*') if p.is_file()})

    def test_case_prompt_tampered(self):
        (self.case() / 'system_prompt.txt').write_text('changed')
        self.d.audit_cases(self.root, 1)
        self.assertEqual(self.status(), 'FAIL')

    def test_case_missing_attempt(self):
        (self.case() / 'attempts/attempt-000001/evaluation.json').unlink()
        self.d.audit_cases(self.root, 1)
        self.assertEqual(self.status(), 'FAIL')

    def test_case_pending(self):
        folder = self.case()
        put(folder / 'case_report.json', {'metadata': {'case_id': folder.name}, 'analysis_status': 'pending'})
        self.d.audit_cases(self.root, 1)
        self.assertEqual(self.status(), 'WARNING')

    def test_case_batch_tampered(self):
        folder = self.case()
        key = sd.load_json(folder / 'ready.json')['batch_sha256']
        (self.root / 'batches' / key / 'triage_input.json').write_text('{}')
        self.d.audit_cases(self.root, 1)
        self.assertEqual(self.status(), 'FAIL')

    @patch('system_doctor.api', return_value={'models': [{'name': sd.MODEL, 'digest': 'example'}]})
    def test_model_local(self, mock):
        self.assertEqual(sd.model_check(sd.MODEL)[0], 'PASS')

    @patch('system_doctor.api', return_value={'models': [{'name': sd.MODEL, 'remote_host': 'example'}]})
    def test_model_remote(self, mock):
        self.assertEqual(sd.model_check(sd.MODEL)[0], 'FAIL')

    @patch('system_doctor.command', return_value='127.0.0.1\n::1')
    def test_binding_loopback(self, mock):
        self.assertEqual(sd.binding_check()[0], 'PASS')

    @patch('system_doctor.command', return_value='127.0.0.1\n0.0.0.0')
    def test_binding_exposed(self, mock):
        self.assertEqual(sd.binding_check()[0], 'FAIL')

    @patch('system_doctor.command', return_value='{"filesystems":[{"target":"/media/share","fstype":"vboxsf","options":"rw,nodev"}]}')
    def test_mount(self, mock):
        self.assertEqual(sd.mount_check(Path('/media/share'))[0], 'PASS')

    @patch('system_doctor.command', return_value='{"filesystems":[{"target":"/media/share","fstype":"ext4","options":"rw"}]}')
    def test_wrong_mount(self, mock):
        self.assertEqual(sd.mount_check(Path('/media/share'))[0], 'FAIL')

    def test_missing_components(self):
        self.d.require_files(self.root, ['missing.py'], 'Test')
        self.assertEqual(self.status(), 'FAIL')


if __name__ == '__main__':
    unittest.main()
