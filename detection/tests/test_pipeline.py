# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Integration/provenance checks using synthetic CSVs and mocked failures.

The raw bytes below are hash fixtures, not real packet captures. These tests do
not run TShark and must not be described as end-to-end extraction validation.
"""
import copy
import csv
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from decimal import Decimal
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from src.common import InputError, sha256_file
from src.configuration import load_config
from src.ingestion import FIELDS, extract_capture, load_dataset, load_packets_csv
from src.main import analyze_packets, main
from src.models import Finding, packet_evidence
from src.reporting import (assign_alert_names, json_value, save_report,
                           serialize_finding, text_report, verify_evidence)


class TestPipeline(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.raw = self.root / "raw"
        self.processed = self.root / "processed"
        self.raw.mkdir()
        self.processed.mkdir()
        self.capture = self.raw / "fixture.pcapng"
        self.capture.write_bytes(b"Synthetic hash fixture; never parsed as PCAPNG.\n")
        self.csv = self.processed / "fixture.csv"
        self.rows = []
        for frame, port, timestamp in (
            (1, 22, "1700000000.123456789"),
            (2, 80, "1700000000.223456789"),
        ):
            row = dict.fromkeys(FIELDS, "")
            row.update({
                "frame.number": str(frame), "frame.time_epoch": timestamp,
                "frame.len": "60", "ip.src": "192.168.1.10", "ip.dst": "192.168.1.20",
                "tcp.srcport": "40000", "tcp.dstport": str(port),
                "tcp.flags.syn": "True", "tcp.flags.ack": "False",
                "tcp.flags.reset": "False", "tcp.stream": str(frame - 1), "tcp.len": "0",
            })
            self.rows.append(row)
        self.write_csv(FIELDS)
        self.log = self.raw / "auth.log"
        self.log.write_text(
            "Nov 19 22:09:08 UbuntuSocLab sshd[6010]: Accepted password for soclab from 192.168.1.10 port 48408 ssh2\n"
            "Nov 19 22:12:12 UbuntuSocLab sshd[6594]: Failed password for soclab from 192.168.1.10 port 51464 ssh2\n"
            "Nov 19 22:12:18 UbuntuSocLab sshd[6594]: Failed password for soclab from 192.168.1.10 port 51464 ssh2\n",
            encoding="utf-8",
        )
        self.manifest = {
            "schema_version": "1.0", "producer": "tshark",
            "tshark_version": "synthetic test fixture, no TShark invocation",
            "fields": list(FIELDS),
            "captures": [{
                "capture": self.capture.name, "capture_sha256": sha256_file(self.capture),
                "csv": self.csv.name, "csv_sha256": sha256_file(self.csv), "packet_rows": 2,
            }],
            "logs": [{"file": self.log.name, "sha256": sha256_file(self.log)}],
        }
        self.write_manifest()
        self.config = load_config()
        self.config["port_scan"]["min_ports"] = 2
        self.config_path = self.root / "config.json"
        self.config_path.write_text(json.dumps(self.config), encoding="utf-8")

    def write_csv(self, fields):
        with self.csv.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            writer.writerows({key: row[key] for key in fields} for row in self.rows)

    def write_manifest(self):
        (self.processed / "manifest.json").write_text(json.dumps(self.manifest), encoding="utf-8")

    def report(self):
        packets, manifest, diagnostics = load_dataset(self.raw, self.processed)
        return analyze_packets(packets, [self.log], self.config, manifest, diagnostics), packets

    def finding(self):
        packet = load_dataset(self.raw, self.processed)[0][0]
        return Finding(
            rule_id="port_scan", source=packet.src, destination=packet.dst,
            first_timestamp=packet.timestamp, alert_timestamp=packet.timestamp,
            window_seconds=Decimal("1"), severity="medium", summary="Synthetic fixture",
            observed={"duration_seconds": Decimal("0.000000001"), "packets": 1},
            thresholds={"min_ports": 1}, evidence=[packet_evidence(packet)],
        )

    def test_report_json_round_trip_keeps_exact_times_and_input_hashes(self):
        originals = {path: sha256_file(path) for path in (self.capture, self.csv, self.log)}
        report, _ = self.report()
        self.assertEqual(report["summary"]["packet_rows"], 2)
        self.assertEqual(report["summary"]["ssh_failed_records"], 2)
        self.assertEqual(report["summary"]["ssh_accepted_records"], 1)
        self.assertEqual(report["evidence_verification"]["status"], "passed")
        output = self.root / "reports"
        save_report(report, output)
        saved = json.loads((output / "alerts.json").read_text(encoding="utf-8"))
        alerts = {alert["rule_id"]: alert for alert in saved["alerts"]}
        self.assertEqual(set(alerts), {"port_scan", "ssh_failed"})
        timing = alerts["port_scan"]["time"]
        self.assertEqual(timing["first_epoch"], "1700000000.123456789")
        self.assertEqual(timing["alert_epoch"], "1700000000.223456789")
        self.assertEqual(timing["alert_utc"], "2023-11-14T22:13:20.223456789Z")
        self.assertFalse(alerts["ssh_failed"]["time"]["assumptions"]["timezone_confirmed"])
        self.assertTrue(any("non confermato" in warning for warning in report["warnings"]))
        triage = json.loads((output / "triage_input.json").read_text(encoding="utf-8"))
        self.assertEqual(triage["ai_status"], "not_integrated")
        self.assertEqual(set(triage["allowed_evidence_ids"]), {
            evidence["evidence_id"] for alert in saved["alerts"] for evidence in alert["evidence"]
        })
        self.assertEqual({path: sha256_file(path) for path in originals}, originals)

    def test_ids_are_repeatable_and_change_when_decision_inputs_change(self):
        finding = self.finding()
        first = serialize_finding(finding)
        second = serialize_finding(copy.deepcopy(finding))
        self.assertEqual(first["alert_id"], second["alert_id"])
        self.assertEqual(first["evidence"], second["evidence"])
        self.assertNotIn("evidence_id", finding.evidence[0])
        changed = copy.deepcopy(finding)
        changed.thresholds["min_ports"] = 2
        self.assertNotEqual(first["alert_id"], serialize_finding(changed)["alert_id"])
        changed = copy.deepcopy(finding)
        changed.evidence[0]["frame"] = 2
        self.assertNotEqual(first["alert_id"], serialize_finding(changed)["alert_id"])
        report, packets = self.report()
        reordered = analyze_packets(list(reversed(packets)), [self.log], self.config)
        self.assertEqual([a["alert_id"] for a in report["alerts"]],
                         [a["alert_id"] for a in reordered["alerts"]])

    def test_readable_names_are_numbered_per_rule_without_changing_ids(self):
        rules = ["port_scan", "port_scan", "service_discovery", "ssh_failed",
                 "icmp_anomaly", "http_suspicious"]
        alerts = [{"rule_id": rule, "alert_id": f"technical-{i}"}
                  for i, rule in enumerate(rules)]
        ids = [alert["alert_id"] for alert in alerts]
        assign_alert_names(alerts)
        self.assertEqual([a["alert_name"] for a in alerts], [
            "PORT-SCAN-001", "PORT-SCAN-002", "SERVICE-001", "SSH-001",
            "ICMP-001", "HTTP-001"])
        self.assertEqual([a["alert_id"] for a in alerts], ids)
        assign_alert_names(alerts)
        self.assertEqual(alerts[1]["alert_name"], "PORT-SCAN-002")

    def test_readable_names_are_saved_and_displayed(self):
        report, packets = self.report()
        repeated = analyze_packets(list(reversed(packets)), [self.log], self.config)
        names = {a["alert_id"]: a["alert_name"] for a in report["alerts"]}
        self.assertEqual(names, {a["alert_id"]: a["alert_name"] for a in repeated["alerts"]})
        self.assertEqual(set(names.values()), {"PORT-SCAN-001", "SSH-001"})
        output = self.root / "named_reports"
        save_report(report, output)
        for filename in ("alerts.json", "run_report.json", "triage_input.json"):
            saved = json.loads((output / filename).read_text(encoding="utf-8"))
            self.assertEqual(names, {a["alert_id"]: a["alert_name"] for a in saved["alerts"]})
        for technical_id, name in names.items():
            self.assertIn(f"[{name}]", text_report(report))
            self.assertNotIn(technical_id, text_report(report))

    def test_json_rejects_nonfinite_decimal_results(self):
        for value in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(value=value), self.assertRaises(InputError):
                json_value({"nested": [Decimal(value)]})

    def test_packet_evidence_rejects_modified_references_and_values(self):
        packets = load_dataset(self.raw, self.processed)[0]
        original = serialize_finding(self.finding())
        verify_evidence([copy.deepcopy(original)], packets, [])
        for key, value in (
            ("frame", 999), ("capture_sha256", "0" * 64), ("capture", "other.pcapng"),
            ("timestamp_epoch", "1700000000.123456788"),
            ("source", "192.0.2.99"), ("tcp_stream", 999),
        ):
            with self.subTest(key=key):
                modified = copy.deepcopy(original)
                modified["evidence"][0][key] = value
                with self.assertRaises(InputError):
                    verify_evidence([modified], packets, [])

    def test_ssh_evidence_rejects_modified_log_references_and_normalized_values(self):
        report, packets = self.report()
        original = next(alert for alert in report["alerts"] if alert["rule_id"] == "ssh_failed")
        for key, value in (
            ("line", 1), ("line", 999), ("file", "other.log"),
            ("file_sha256", "0" * 64), ("raw", "altered log line"),
            ("source", "192.0.2.99"), ("timestamp_epoch", "0"),
        ):
            with self.subTest(key=key, value=value):
                modified = copy.deepcopy(original)
                modified["evidence"][0][key] = value
                with self.assertRaises(InputError):
                    verify_evidence([modified], packets, [self.log])

    def test_evidence_requires_a_known_kind_and_nonempty_list(self):
        packets = load_dataset(self.raw, self.processed)[0]
        for evidence in ([], [{"kind": "unknown"}]):
            with self.subTest(evidence=evidence), self.assertRaises(InputError):
                verify_evidence([{"evidence": evidence}], packets, [])

    def test_manifest_rejects_modified_raw_csv_and_log_bytes(self):
        for path in (self.capture, self.csv, self.log):
            with self.subTest(path=path.name):
                original = path.read_bytes()
                path.write_bytes(original + b"changed\n")
                try:
                    with self.assertRaises(InputError):
                        load_dataset(self.raw, self.processed)
                finally:
                    path.write_bytes(original)
        self.assertEqual(len(load_dataset(self.raw, self.processed)[0]), 2)

    def test_manifest_requires_full_canonical_csv_even_if_hash_is_updated(self):
        self.write_csv([field for field in FIELDS if field != "http.request.method"])
        self.manifest["captures"][0]["csv_sha256"] = sha256_file(self.csv)
        self.write_manifest()
        with self.assertRaisesRegex(InputError, "colonne mancanti"):
            load_dataset(self.raw, self.processed)

    def test_manifest_rejects_invalid_shape_and_unsafe_paths(self):
        variants = [[], {"schema_version": "1.0", "producer": "tshark"}]
        for key, value in (("capture", "../outside.pcapng"), ("csv", "../outside.csv"),
                           ("packet_rows", -1), ("packet_rows", True), ("packet_rows", 1)):
            changed = copy.deepcopy(self.manifest)
            changed["captures"][0][key] = value
            variants.append(changed)
        for index, manifest in enumerate(variants):
            with self.subTest(case=index):
                (self.processed / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
                with self.assertRaises(InputError):
                    load_dataset(self.raw, self.processed)

    def test_identical_capture_copies_are_not_counted_twice(self):
        copied = self.raw / "duplicate.pcapng"
        copied.write_bytes(self.capture.read_bytes())
        entry = dict(self.manifest["captures"][0], capture=copied.name)
        self.manifest["captures"].append(entry)
        self.write_manifest()
        packets, _, diagnostics = load_dataset(self.raw, self.processed)
        self.assertEqual(len(packets), 2)
        self.assertEqual(diagnostics["identical_captures_skipped"], [copied.name])

    def test_standalone_csv_does_not_claim_unverified_raw_capture_identity(self):
        packets = load_packets_csv(self.csv)
        self.assertEqual(packets[0].capture, self.csv.name)
        self.assertEqual(packets[0].capture_sha256, sha256_file(self.csv))
        self.assertNotEqual(packets[0].capture_sha256, sha256_file(self.capture))

    def test_configuration_rejects_invalid_thresholds_time_and_unknown_keys(self):
        cases = [
            ("port_scan", "window_seconds", "0"),
            ("port_scan", "window_seconds", "NaN"),
            ("port_scan", "min_ports", True),
            ("service_discovery", "min_paths", "2.5"),
            ("icmp_anomaly", "min_requests", -1),
            ("http_suspicious", "min_404_ratio", "0"),
            ("http_suspicious", "min_404_ratio", "1.01"),
            ("ssh_failed", "year", 0),
            ("ssh_failed", "timezone", "Invalid/Zone"),
            ("ssh_failed", "timezone_confirmed", "false"),
            ("ssh_failed", "destination_ip", "invalid"),
            ("ssh_failed", "destination_port", 65536),
            ("extraction", "http_decode_ports", [0]),
            ("extraction", "tshark_timeout_seconds", 0),
            ("port_scan", "unknown_setting", 1),
        ]
        for section, key, value in cases:
            with self.subTest(section=section, key=key, value=value):
                config = copy.deepcopy(self.config)
                config[section][key] = value
                self.config_path.write_text(json.dumps(config), encoding="utf-8")
                with self.assertRaises(InputError):
                    load_config(self.config_path)

    def test_missing_tshark_returns_actionable_cli_error_without_traceback(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch("src.ingestion.shutil.which", return_value=None), \
                patch("src.ingestion.subprocess.run") as run, \
                redirect_stdout(stdout), redirect_stderr(stderr):
            result = main(["doctor", "--config", str(self.config_path), "--raw-dir", str(self.raw)])
        self.assertEqual(result, 2)
        self.assertIn("TShark non trovato", stderr.getvalue())
        self.assertIn("estrazione", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())
        run.assert_not_called()

    def test_failed_tshark_preserves_previous_csv_and_original_capture(self):
        before = {path: sha256_file(path) for path in (self.capture, self.csv)}
        result = subprocess.CompletedProcess([], 1, stderr=b"fixture extraction error")
        with patch("src.ingestion.subprocess.run", return_value=result):
            with self.assertRaisesRegex(InputError, "fixture extraction error"):
                extract_capture(self.capture, self.csv)
        self.assertEqual({path: sha256_file(path) for path in before}, before)
        self.assertEqual(list(self.processed.glob("*.tmp")), [])

    def test_success_exit_with_incomplete_csv_is_not_accepted(self):
        before = sha256_file(self.csv)

        def incomplete_export(command, **kwargs):
            kwargs["stdout"].write(b"frame.number,frame.time_epoch,ip.src,ip.dst\n")
            return subprocess.CompletedProcess(command, 0, stderr=b"")

        with patch("src.ingestion.subprocess.run", side_effect=incomplete_export):
            with self.assertRaisesRegex(InputError, "colonne mancanti"):
                extract_capture(self.capture, self.csv)
        self.assertEqual(sha256_file(self.csv), before)
        self.assertEqual(list(self.processed.glob("*.tmp")), [])

    def test_extraction_cannot_replace_the_original_capture(self):
        before = sha256_file(self.capture)
        with patch("src.ingestion.subprocess.run") as run:
            with self.assertRaises(InputError):
                extract_capture(self.capture, self.capture)
        run.assert_not_called()
        self.assertEqual(sha256_file(self.capture), before)


if __name__ == "__main__":
    unittest.main()
