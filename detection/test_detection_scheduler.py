# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline unit/integration tests; the subprocess is a simulated engine."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import subprocess

from detection_scheduler import digest, run_batch, verify_batch


class SchedulerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.batch = self.root / 'batch_fixture'
        self.raw = self.batch / 'raw'
        self.raw.mkdir(parents=True)
        self.capture = self.raw / 'traffic_merged.pcapng'
        self.capture.write_bytes(b'capture fixture')
        self.log = self.raw / 'auth_fixture.log'
        self.log.write_bytes(b'log fixture\n')
        self.manifest = {'schema_version': '1.0', 'status': 'ready', 'batch_id': self.batch.name,
                         'temporal_alignment_validated': False, 'merged_capture': self.entry(self.capture),
                         'ssh_chunks': [self.entry(self.log)]}
        self.write_manifest()
        (self.root / 'run.py').write_text('# simulated entry point\n')
        (self.root / 'config').mkdir()
        (self.root / 'config/lab.json').write_text('{}')

    def entry(self, path):
        return {'file': path.name, 'bytes': path.stat().st_size, 'sha256': digest(path)}

    def write_manifest(self):
        (self.batch / 'evidence_manifest.json').write_text(json.dumps(self.manifest))

    def fake_engine(self, command, **kwargs):
        out = Path(command[command.index('--output') + 1])
        out.mkdir()
        report = {'schema_version': '1.0', 'engine_version': '0.1.2', 'alerts': [],
                  'evidence_verification': {'status': 'passed'}, 'summary': {'packet_rows': 24},
                  'extraction_manifest': {'producer': 'tshark', 'captures': [
                      {'capture': self.capture.name, 'capture_sha256': digest(self.capture)}],
                      'logs': [{'file': self.log.name, 'sha256': digest(self.log)}]}}
        for name, obj in [('run_report.json', report), ('alerts.json', {'schema_version': '1.0', 'alerts': []}),
                          ('triage_input.json', {'schema_version': '1.0', 'alerts': []})]:
            (out / name).write_text(json.dumps(obj))
        (out / 'summary.txt').write_text('test report\n')
        return subprocess.CompletedProcess(command, 0)

    def execute(self, side_effect=None):
        with patch('detection_scheduler.subprocess.run', side_effect=side_effect or self.fake_engine):
            return run_batch(self.batch, self.root)

    def test_complete_run(self):
        run, state = self.execute()
        self.assertEqual(state['status'], 'complete')
        self.assertEqual(state['packet_rows'], 24)
        self.assertEqual(state['alert_count'], 0)
        self.assertFalse(state['publication_enabled'])
        self.assertFalse(state['inputs']['temporal_alignment_validated'])
        self.assertEqual(len(state['reports']), 4)
        self.assertEqual(json.loads((run / 'scheduler_manifest.json').read_text()), state)

    def test_tampered_capture(self):
        self.capture.write_bytes(b'altered fixture')
        with self.assertRaises(ValueError):
            self.execute()

    def test_tampered_ssh(self):
        self.log.write_bytes(b'bad log\n')
        with self.assertRaises(ValueError):
            self.execute()

    def test_unregistered_file(self):
        (self.raw / 'extra.log').write_text('unexpected')
        with self.assertRaises(ValueError):
            verify_batch(self.batch)

    def test_not_ready(self):
        self.manifest['status'] = 'pending'
        self.write_manifest()
        with self.assertRaises(ValueError):
            self.execute()

    def test_engine_failure(self):
        run, state = self.execute(lambda cmd, **kw: subprocess.CompletedProcess(cmd, 2))
        self.assertEqual(state['status'], 'failed')
        self.assertEqual(state['engine_exit_code'], 2)
        self.assertFalse(state['publication_enabled'])

    def test_engine_timeout(self):
        def timeout(cmd, **kwargs):
            raise subprocess.TimeoutExpired(cmd, 300)
        _, state = self.execute(timeout)
        self.assertEqual(state['status'], 'failed')
        self.assertIn('TimeoutExpired', state['error'])

    def test_missing_reports(self):
        _, state = self.execute(lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0))
        self.assertEqual(state['status'], 'failed')

    def test_inconsistent_reports(self):
        def bad(cmd, **kwargs):
            result = self.fake_engine(cmd, **kwargs)
            path = Path(cmd[cmd.index('--output') + 1]) / 'triage_input.json'
            path.write_text(json.dumps({'schema_version': '1.0', 'alerts': [{'invalid': True}]}))
            return result
        _, state = self.execute(bad)
        self.assertEqual(state['status'], 'failed')

    def test_input_changed_during_analysis(self):
        def changed(cmd, **kwargs):
            result = self.fake_engine(cmd, **kwargs)
            self.log.write_bytes(b'changed after start\n')
            return result
        _, state = self.execute(changed)
        self.assertEqual(state['status'], 'failed')

    def test_repeated_analysis_keeps_previous_runs(self):
        manual = self.batch / 'alerts'
        manual.mkdir()
        (manual / 'summary.txt').write_text('existing manual result')
        a, first = self.execute()
        b, second = self.execute()
        self.assertNotEqual(a, b)
        self.assertEqual(first['status'], 'complete')
        self.assertEqual(second['status'], 'complete')
        self.assertTrue((a / 'alerts/run_report.json').is_file())
        self.assertEqual((manual / 'summary.txt').read_text(), 'existing manual result')

    def test_extraction_hash_mismatch(self):
        def changed(cmd, **kwargs):
            result = self.fake_engine(cmd, **kwargs)
            path = Path(cmd[cmd.index('--output') + 1]) / 'run_report.json'
            report = json.loads(path.read_text())
            report['extraction_manifest']['captures'][0]['capture_sha256'] = '0' * 64
            path.write_text(json.dumps(report))
            return result
        _, state = self.execute(changed)
        self.assertEqual(state['status'], 'failed')


if __name__ == '__main__':
    unittest.main()
