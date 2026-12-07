# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
import json
from pathlib import Path
import tempfile
import unittest
import publish_alerts as publisher
import triage_worker as worker


class MitreHandoffTests(unittest.TestCase):
    def test_metadata_preserved_without_changing_ai_request(self):
        base = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            data = json.loads((base / "triage_input.json").read_text(encoding="utf-8-sig"))
            original = root / "original.json"
            original.write_text(json.dumps(data), encoding="utf-8")
            for a in data["alerts"]:
                a["mitre_attack"] = {"status": "candidate", "techniques": [{"technique_id": "fixture"}]}
            enriched = root / "enriched.json"
            enriched.write_text(json.dumps(data), encoding="utf-8")
            for source, label in ((original, "old"), (enriched, "new")):
                exchange = root / (label + "-exchange")
                exchange.mkdir()
                worker.ingest(publisher.publish(source, exchange), root / label)
            for new in (root / "new" / "cases").glob("case-*"):
                old = root / "old" / "cases" / new.name
                new_report = worker.read_json(new / "case_report.json")
                old_report = worker.read_json(old / "case_report.json")
                self.assertTrue(all(x["status"] == "candidate" for x in new_report["mitre_attack_by_detection"].values()))
                self.assertTrue(all(x["status"] == "not_available" for x in old_report["mitre_attack_by_detection"].values()))
                self.assertEqual(worker.read_json(old / "request.json"), worker.read_json(new / "request.json"))
