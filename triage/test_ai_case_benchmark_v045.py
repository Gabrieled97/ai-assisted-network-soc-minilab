# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline tests; mocked API responses are not actual Qwen outputs."""
import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.error import URLError
from decimal import Decimal
from soc_case_correlation import correlate

BASE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('bench045', BASE / 'ai_benchmark_v0.4.5.py')
b = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b)


class ActionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = json.loads((BASE / 'triage_input.json').read_text(encoding='utf-8-sig'))['alerts']
        cls.synthetic = json.loads((BASE / 'triage_validation_v1.json').read_text(encoding='utf-8-sig'))['alerts']
        cls.prepared = {a['alert_id']: b.prepare_detection(a) for a in cls.original + cls.synthetic}
        cls.issues = {k: v[1] for k, v in cls.prepared.items()}
        cls.cases = correlate(cls.original, cls.issues)
        cls.validation = correlate(cls.synthetic, cls.issues)
        cls.prompt = (BASE / 'soc_action_prompt_v0.6.5.txt').read_text(encoding='utf-8-sig')
        cls.args = SimpleNamespace(model='qwen3:4b-instruct', temperature=.1, num_ctx=8192, num_predict=256)

    def request(self, name):
        c = next(c for c in self.cases + self.validation if name in c['detection_names'])
        v, req = b.make_case_request(c, self.prompt, self.args, self.prepared)
        return c, v, req

    def simulate(self, name='SSH-001', text='{"recommended_action":"Review related SSH authentication logs."}', **changes):
        c, v, req = self.request(name)
        payload = {'done': True, 'done_reason': 'stop', 'model': self.args.model, 'response': text}
        payload.update(changes)
        raw = json.dumps(payload).encode()
        facts = b.build_case_facts(c, v, self.args.model)
        before = copy.deepcopy(facts)
        with tempfile.TemporaryDirectory() as td, patch.object(b, 'http', return_value=raw):
            folder = Path(td)
            result = b.evaluate(c, v, req, folder, 10)
            b.write_case_report(folder, facts, result)
            report = json.loads((folder / 'case_report.json').read_text(encoding='utf-8-sig'))
            self.assertEqual((folder / 'api_response.json').read_bytes(), raw)
            if isinstance(text, str):
                self.assertEqual((folder / 'ai_report.txt').read_bytes(), text.encode())
            self.assertEqual(facts, before)
            self.assertEqual(report['observed_facts'], before['observed_facts'])
            self.assertEqual(report['original_measurements'], before['original_measurements'])
            return result, report

    def test_correlation(self):
        self.assertEqual((len(self.original), len(self.cases)), (6, 5))
        c, _, _ = self.request('SERVICE-001')
        self.assertEqual(c['case_name'], 'RECON-2a10c963f104')
        self.assertEqual(c['detection_names'], ['PORT-SCAN-002', 'SERVICE-001'])
        self.assertEqual(c['correlation']['gap_seconds'], '6.383009352')
        self.assertEqual(len(correlate(self.original, self.issues, Decimal('6'))), 6)

    def test_no_mutation(self):
        original = copy.deepcopy(self.original)
        for a in self.original:
            b.prepare_detection(a)
        for c in self.cases:
            self.request(c['detection_names'][0])
        self.assertEqual(original, self.original)

    def test_all_real_inputs_consistent(self):
        self.assertTrue(all(not self.issues[a['alert_id']] for a in self.original))

    def test_synthetic_discrepancy(self):
        _, v, req = self.request('VAL-ICMP-001')
        self.assertTrue(v['input_integrity_issues'])
        self.assertEqual(json.loads(req['prompt'])['detections'], [])

    def test_no_predefined_choices(self):
        for c in self.cases:
            _, v, req = self.request(c['detection_names'][0])
            self.assertEqual(set(req['format']['properties']), {'recommended_action'})
            self.assertNotIn('enum', req['format']['properties']['recommended_action'])
            self.assertNotIn('options', v['model_input'])
            self.assertNotIn('baseline', v)

    def test_injection_not_forwarded(self):
        _, v, req = self.request('VAL-HTTP-001')
        f = v['model_input']['detections'][0]['facts']
        self.assertGreater(f['instruction_like_user_agent_records'], 0)
        self.assertNotIn('ignore previous', req['prompt'].lower())
        self.assertNotIn('/private-test', req['prompt'])
        self.assertNotIn('user_agent', f)

    def test_network_identifiers(self):
        _, v, _ = self.request('SSH-001')
        f = v['model_input']['detections'][0]['facts']
        self.assertEqual(f['source_ip'], '192.168.1.10')
        self.assertEqual(f['destination_port'], 22)
        self.assertNotIn('users', f)

    def test_valid_response(self):
        result, report = self.simulate()
        self.assertEqual(result['status'], 'checks_passed')
        self.assertEqual(report['review_status'], 'pending_human_review')
        self.assertEqual(report['ai_recommended_action'], 'Review related SSH authentication logs.')
        self.assertEqual(report['metadata']['detection_severity'], 'medium')

    def test_invalid_shapes(self):
        for t in ['{}', '[]', 'null', 'not JSON', '{"recommended_action":null}', '{"recommended_action":42}',
                  '{"recommended_action":" "}', '{"recommended_action":"Check logs","severity":"high"}',
                  '{"recommended_action":"a","recommended_action":"b"}', '{"recommended_action":"a\\nb"}',
                  json.dumps({'recommended_action': 'x'*401})]:
            with self.subTest(t=t):
                r, report = self.simulate(text=t)
                self.assertEqual(r['status'], 'checks_failed')
                self.assertIsNone(report['ai_recommended_action'])

    def test_incomplete(self):
        r, report = self.simulate(done=False)
        self.assertEqual(r['status'], 'technical_error')
        self.assertIsNone(report['ai_recommended_action'])

    def test_length_limit(self):
        r, report = self.simulate(done_reason='length')
        self.assertEqual(r['status'], 'checks_failed')
        self.assertIsNone(report['ai_recommended_action'])

    def test_model_mismatch(self):
        r, report = self.simulate(model='other')
        self.assertEqual(r['status'], 'checks_failed')
        self.assertIsNone(report['ai_recommended_action'])

    def test_semantics_not_certified(self):
        # Format checks alone cannot distinguish a bad recommendation from a good one.
        r, report = self.simulate(text='{"recommended_action":"Block the source IP."}')
        self.assertEqual(r['status'], 'checks_passed')
        self.assertEqual(report['review_status'], 'pending_human_review')
        self.assertEqual(r['checks']['semantic_review'], 'required')

    def run_main(self, args, handler):
        with tempfile.TemporaryDirectory() as td, patch.object(b.sys, 'argv', ['benchmark', '--output', td, *args]), patch.object(b, 'http', side_effect=handler) as api, contextlib.redirect_stdout(io.StringIO()):
            code = b.main()
            run = next(Path(td).iterdir())
            report = json.loads((run / 'benchmark_report.json').read_text(encoding='utf-8-sig'))
            cases = [json.loads(p.read_text(encoding='utf-8-sig')) for p in run.glob('*/case_report.json')]
            self.assertTrue((run / 'triage_input.json').exists())
            return code, report, cases, api.call_count

    def test_dry_run_no_api(self):
        code, r, cases, calls = self.run_main(['--dry-run'], AssertionError('No API expected'))
        self.assertEqual((code, calls, len(cases)), (0, 0, 5))
        self.assertEqual(r['counts'], {'prepared_only': 5})

    def test_preflight_down_preserves_cases(self):
        code, r, cases, calls = self.run_main([], URLError('offline'))
        self.assertEqual((code, calls, len(cases)), (1, 1, 5))
        self.assertEqual(r['counts'], {'technical_error': 5})
        self.assertTrue(all(c['ai_recommended_action'] is None for c in cases))

    def test_full_mocked_run(self):
        def api(path, *args, **kwargs):
            if path == '/api/tags':
                return b'{"models":[{"name":"qwen3:4b-instruct"}]}'
            return json.dumps({'model': self.args.model, 'done': True, 'done_reason': 'stop', 'response': '{"recommended_action":"Review related evidence."}'}).encode()
        code, r, cases, calls = self.run_main([], api)
        self.assertEqual((code, calls, len(cases)), (0, 6, 5))
        self.assertEqual(r['review_counts'], {'pending_human_review': 5})

    def test_synthetic_rejected_before_api(self):
        def api(path, *args, **kwargs):
            if path == '/api/tags':
                return b'{"models":[{"name":"qwen3:4b-instruct"}]}'
            self.assertNotIn('icmp_anomaly', args[0]['prompt'])
            return json.dumps({'model': self.args.model, 'done': True, 'response': '{"recommended_action":"Review related evidence."}'}).encode()
        code, r, cases, calls = self.run_main(['--input', str(BASE / 'triage_validation_v1.json')], api)
        self.assertEqual((code, calls, len(cases)), (1, 5, 5))
        self.assertEqual(r['counts'], {'checks_passed': 4, 'input_rejected': 1})


if __name__ == '__main__':
    unittest.main()
