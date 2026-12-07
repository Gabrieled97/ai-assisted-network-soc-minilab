# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Regressions for concrete provenance and numeric-boundary review findings."""
import csv
from dataclasses import replace
from decimal import Decimal
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from src import main
from src.common import InputError
from src.configuration import load_config
from src.detectors.service_discovery import detect
from src.ingestion import FIELDS, extract_capture, load_packets_csv
from src.models import Finding, Packet, packet_evidence
from src.reporting import serialize_finding, verify_evidence


PROJECT = Path(__file__).resolve().parents[1]


class TestReviewRegressions(unittest.TestCase):
    def recorded_http_alert(self):
        packets = load_packets_csv(
            PROJECT / "data/processed/service_discovery_nmap_sv_http.csv")
        return packets, serialize_finding(detect(packets, {})[0])

    def test_http_verifier_rejects_invented_user_agent(self):
        packets, alert = self.recorded_http_alert()
        self.assertEqual(verify_evidence([alert], packets, [])["status"], "passed")
        alert["evidence"][0]["user_agent"] = "invented-agent-not-present-in-input"
        with self.assertRaises(InputError):
            verify_evidence([alert], packets, [])

    def test_http_verifier_rechecks_response_relationships(self):
        packets, alert = self.recorded_http_alert()
        evidence = alert["evidence"][0]
        request_frame = evidence["request_frame"]
        response_frame = evidence["response_frame"]
        changes = [
            (response_frame, {"tcp_stream": 9999}),
            (response_frame, {"src": "203.0.113.250"}),
            (response_frame, {"dst": "203.0.113.251"}),
            (response_frame, {"src_port": 65530}),
            (response_frame, {"dst_port": 65531}),
            (response_frame, {"capture": "different.pcapng"}),
            (request_frame, {"response_in": 9999}),
        ]
        for frame, replacement in changes:
            with self.subTest(frame=frame, replacement=replacement):
                changed = [replace(packet, **replacement) if packet.frame == frame
                           else packet for packet in packets]
                with self.assertRaises(InputError):
                    verify_evidence([alert], changed, [])

    def test_accepted_string_timeout_reaches_subprocess_as_integer(self):
        with TemporaryDirectory() as directory:
            directory = Path(directory)
            config = load_config()
            config["extraction"]["tshark_timeout_seconds"] = "120"
            config_path = directory / "config.json"
            config_path.write_text(json.dumps(config), encoding="utf-8")
            config = load_config(config_path)
            source = directory / "synthetic.pcapng"
            source.write_bytes(b"mock subprocess input; not a real packet capture")

            def fake_tshark(command, **kwargs):
                self.assertIs(type(kwargs["timeout"]), int)
                self.assertEqual(kwargs["timeout"], 120)
                exported = StringIO(newline="")
                writer = csv.DictWriter(exported, fieldnames=FIELDS)
                writer.writeheader()
                writer.writerow({"frame.number": "1", "frame.time_epoch": "100",
                                 "ip.src": "192.0.2.10", "ip.dst": "192.0.2.20"})
                kwargs["stdout"].write(exported.getvalue().encode("utf-8"))
                return SimpleNamespace(returncode=0, stderr=b"")

            with patch("src.ingestion.subprocess.run", side_effect=fake_tshark) as process:
                result = extract_capture(
                    source, directory / "packets.csv",
                    timeout=config["extraction"]["tshark_timeout_seconds"])
            process.assert_called_once()
            self.assertEqual(result["packet_rows"], 1)

    def test_analyze_correlates_exact_json_float_boundary(self):
        config = load_config()
        config["correlation_seconds"] = json.loads("0.3")
        packets = [
            Packet("synthetic.pcapng", "a" * 64, frame, Decimal(timestamp),
                   src="192.0.2.10", dst="192.0.2.20")
            for frame, timestamp in [(1, "100"), (2, "100.3")]
        ]

        def finding(rule, packet):
            return Finding(
                rule_id=rule, source=packet.src, destination=packet.dst,
                first_timestamp=packet.timestamp, alert_timestamp=packet.timestamp,
                window_seconds=Decimal("1"), severity="medium", summary="test fixture",
                observed={}, thresholds={}, evidence=[packet_evidence(packet)])

        with patch.object(main.port_scan, "detect", return_value=[finding("port_scan", packets[0])]), \
                patch.object(main.service_discovery, "detect", return_value=[finding("service_discovery", packets[1])]):
            report = main.analyze_packets(packets, [], config)
        self.assertEqual(report["evidence_verification"]["status"], "passed")
        self.assertEqual(len(report["related_alerts"]), 1)
        self.assertEqual(report["related_alerts"][0]["time_difference_seconds"], "0.3")


if __name__ == "__main__":
    unittest.main()
