# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline integration tests; no actual Ollama model is invoked."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import URLError

import publish_alerts as publisher
import triage_worker as worker

BASE = Path(__file__).resolve().parent


class HandoffTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.exchange = self.root / 'exchange'
        self.exchange.mkdir()
        self.state = self.root / 'state'
        self.calls = []

    def mock_api(self, path, payload=None, timeout=120):
        self.calls.append(path)
        if path == '/api/tags':
            return json.dumps({'models': [{'name': worker.OPTIONS.model}]}).encode()
        self.assertEqual(payload['system'], worker.PROMPT.read_text(encoding='utf-8-sig').rstrip())
        self.assertEqual(payload['options']['num_ctx'], 8192)
        return json.dumps({'done': True, 'done_reason': 'stop', 'model': worker.OPTIONS.model,
                           'response': '{"recommended_action":"Review related event logs."}'}).encode()

    def folders(self):
        return list((self.state / 'cases').glob('case-*'))

    def reports(self):
        return [worker.read_json(p / 'case_report.json') for p in self.folders()]

    def test_reference_handoff_and_replay(self):
        source = BASE / 'triage_input.json'
        snapshot = publisher.publish(source, self.exchange)
        self.assertEqual(snapshot.read_bytes(), source.read_bytes())
        self.assertIsNone(publisher.publish(source, self.exchange))
        self.assertEqual(worker.ingest(snapshot, self.state), 5)
        self.assertEqual(len(self.reports()), 5)
        self.assertTrue(all(r['analysis_status'] == 'pending' for r in self.reports()))
        with patch.object(worker.bench, 'http', side_effect=self.mock_api):
            worker.cycle(self.exchange, self.state)
            worker.cycle(self.exchange, self.state)
            # Same alerts with a different snapshot timestamp: do not call AI again.
            changed = json.loads(source.read_text(encoding='utf-8-sig'))
            changed['report_context']['generated_utc'] = '2026-12-03T22:00:00Z'
            other = self.root / 'changed.json'
            other.write_text(json.dumps(changed), encoding='utf-8')
            publisher.publish(other, self.exchange)
            worker.cycle(self.exchange, self.state)
        self.assertEqual(self.calls.count('/api/generate'), 5)
        self.assertEqual(len(self.reports()), 5)
        self.assertEqual(len(list((self.state / 'batches').glob('*/ingested.json'))), 2)
        self.assertTrue(all(r['analysis_status'] == 'checks_passed' and r['review_status'] == 'pending_human_review' for r in self.reports()))
        for p in self.folders():
            report = worker.read_json(p / 'case_report.json')
            self.assertTrue((p / report['raw_ai_report']).is_file())
            self.assertEqual(report['observed_facts'], worker.read_json(p / 'case_facts.json')['observed_facts'])
        original = json.loads(source.read_text(encoding='utf-8-sig'))['alerts']
        actual = [a for p in self.folders() for a in worker.read_json(p / 'case_original.json')['detections']]
        self.assertEqual(sorted(original, key=lambda a:a['alert_id']), sorted(actual, key=lambda a:a['alert_id']))

    def test_synthetic_rejected_before_api(self):
        publisher.publish(BASE / 'triage_validation_v1.json', self.exchange)
        with patch.object(worker.bench, 'http', side_effect=self.mock_api):
            worker.cycle(self.exchange, self.state)
        self.assertEqual(self.calls.count('/api/generate'), 4)
        rejected = [r for r in self.reports() if r['analysis_status'] == 'input_rejected']
        self.assertEqual(len(rejected), 1)
        self.assertIn('declared 8, evidence 7', rejected[0]['input_integrity_issues'][0])
        self.assertIsNone(rejected[0]['ai_recommended_action'])

    def test_unavailable_then_retry(self):
        publisher.publish(BASE / 'triage_input.json', self.exchange)
        with patch.object(worker.bench, 'http', side_effect=URLError('offline')) as api:
            worker.cycle(self.exchange, self.state)
            self.assertEqual(api.call_count, 5)
            worker.cycle(self.exchange, self.state)
            self.assertEqual(api.call_count, 5)
        self.assertTrue(all(r['analysis_status'] == 'technical_error' and r['ai_recommended_action'] is None for r in self.reports()))
        with patch.object(worker.bench, 'http', side_effect=self.mock_api):
            worker.cycle(self.exchange, self.state, retry_errors=True)
        self.assertTrue(all(r['analysis_status'] == 'checks_passed' for r in self.reports()))
        self.assertTrue(all(len(list((p/'attempts').glob('attempt-*'))) == 2 for p in self.folders()))

    def test_empty_snapshot(self):
        source = self.root / 'empty.json'
        source.write_text(json.dumps({'schema_version':'1.0','alerts':[],'allowed_evidence_ids':[]}), encoding='utf-8')
        publisher.publish(source, self.exchange)
        with patch.object(worker.bench, 'http') as api:
            worker.cycle(self.exchange, self.state)
            api.assert_not_called()
        self.assertEqual(len(self.folders()), 0)
        self.assertEqual(len(list((self.state/'batches').glob('*/ingested.json'))), 1)

    def test_tampered_snapshot(self):
        snapshot = publisher.publish(BASE / 'triage_input.json', self.exchange)
        snapshot.write_bytes(snapshot.read_bytes() + b' ')
        with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
            worker.ingest(snapshot, self.state)
        self.assertEqual(len(self.folders()), 0)

    def test_invalid_ai_output_retained(self):
        publisher.publish(BASE / 'triage_input.json', self.exchange)
        def invalid(path, payload=None, timeout=120):
            if path == '/api/tags':
                return self.mock_api(path, payload, timeout)
            return json.dumps({'done':True,'model':worker.OPTIONS.model,'response':'not JSON'}).encode()
        with patch.object(worker.bench, 'http', side_effect=invalid):
            worker.cycle(self.exchange, self.state)
        self.assertTrue(all(r['analysis_status'] == 'checks_failed' and r['ai_recommended_action'] is None for r in self.reports()))
        self.assertTrue(all((p/'attempts/attempt-000001/ai_report.txt').read_text(encoding='utf-8-sig') == 'not JSON' for p in self.folders()))


if __name__ == '__main__':
    unittest.main()
