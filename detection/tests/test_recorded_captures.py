# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Independent checks on original lab PCAPNGs using a test-only decoder.

These checks do not replace final TShark execution on the user's Ubuntu VM.
CSV comparisons ground the limited decoder against existing TShark evidence.
"""
from decimal import Decimal
from pathlib import Path
import unittest

from src.detectors import http_suspicious, icmp_anomaly, service_discovery
from src.configuration import load_config
from src.http_events import build_http_exchanges
from src.ingestion import load_packets_csv
from src.main import analyze_packets
from tests.pcap_fixture_reader import read_fixture_packets


PROJECT = Path(__file__).resolve().parents[1]
RAW = PROJECT / "data/raw"
PROCESSED = PROJECT / "data/processed"


class TestRecordedCaptures(unittest.TestCase):
    def test_full_pipeline_on_all_original_captures_and_ssh_log(self):
        http_captures = {
            "service_discovery_nmap_sv", "http_normal_traffic", "http_suspicious_traffic",
        }
        captures = sorted(RAW.glob("*.pcapng"))
        self.assertEqual(len(captures), 10)
        packets = [
            packet for path in captures
            for packet in read_fixture_packets(path, decode_http=path.stem in http_captures)
        ]
        report = analyze_packets(
            packets, [RAW / "ssh_authentication_logs.txt"],
            load_config(PROJECT / "config/lab.json"),
            ingestion_diagnostics={"decoder": "restricted_test_fixture_reader",
                                   "not_a_tshark_extraction": True},
        )
        self.assertIsNone(report["extraction_manifest"])
        self.assertEqual(report["summary"]["packet_rows"], 4715)
        self.assertEqual(report["summary"]["captures_with_packets"], 10)
        self.assertEqual(len(report["alerts"]), 6)
        self.assertEqual(report["summary"]["alerts_by_rule"], {
            "port_scan": 2, "service_discovery": 1, "ssh_failed": 1,
            "icmp_anomaly": 1, "http_suspicious": 1,
        })
        self.assertEqual(report["evidence_verification"]["status"], "passed")
        self.assertGreater(report["evidence_verification"]["evidence_items_checked"], 0)
        # The two overlapping SSH captures do not create extra log failures.
        self.assertEqual(report["summary"]["ssh_records"], 3)
        self.assertEqual(report["summary"]["ssh_failed_records"], 2)
        self.assertEqual(report["summary"]["ssh_accepted_records"], 1)

    def test_packet_decoding_matches_existing_tshark_csvs(self):
        fields = ("frame", "timestamp", "src", "dst", "src_port", "dst_port",
                  "tcp_stream", "syn", "ack", "rst")
        for stem in ("tcp_portscan_closed_ports", "tcp_portscan_open_port_8000",
                     "http_normal_traffic"):
            with self.subTest(capture=stem):
                actual = read_fixture_packets(RAW / (stem + ".pcapng"))
                expected = load_packets_csv(PROCESSED / (stem + ".csv"))
                self.assertEqual(len(actual), len(expected))
                for decoded, reference in zip(actual, expected):
                    self.assertEqual(
                        tuple(getattr(decoded, key) for key in fields),
                        tuple(getattr(reference, key) for key in fields),
                        f"{stem}, frame {decoded.frame}",
                    )

    def test_http_completion_frames_match_existing_tshark_csvs(self):
        fields = ("frame", "timestamp", "src", "dst", "src_port", "dst_port",
                  "tcp_stream", "http_method", "http_uri", "http_status",
                  "user_agent", "request_in", "response_in")
        for stem in ("service_discovery_nmap_sv", "http_normal_traffic"):
            with self.subTest(capture=stem):
                decoded = read_fixture_packets(RAW / (stem + ".pcapng"), decode_http=True)
                actual = [packet for packet in decoded
                          if packet.http_method or packet.http_status is not None]
                expected = load_packets_csv(PROCESSED / (stem + "_http.csv"))
                self.assertEqual(len(actual), len(expected))
                for packet, reference in zip(actual, expected):
                    self.assertEqual(
                        tuple(getattr(packet, key) for key in fields),
                        tuple(getattr(reference, key) for key in fields),
                        f"{stem}, frame {packet.frame}",
                    )

    def test_recorded_normal_icmp_requests(self):
        packets = read_fixture_packets(RAW / "icmp_normal_traffic.pcapng")
        requests = [packet for packet in packets
                    if packet.icmp_type == 8 and packet.icmp_code == 0]
        replies = [packet for packet in packets if packet.icmp_type == 0]
        self.assertEqual(len(requests), 30)
        self.assertEqual(len(replies), 30)
        self.assertEqual(icmp_anomaly.detect(
            packets, {"window_seconds": "1", "min_requests": 6}), [])

    def test_recorded_anomalous_icmp_requests(self):
        packets = read_fixture_packets(RAW / "icmp_anomalous_traffic.pcapng")
        requests = [packet for packet in packets
                    if packet.icmp_type == 8 and packet.icmp_code == 0]
        self.assertEqual(len(requests), 100)
        findings = icmp_anomaly.detect(packets, {"window_seconds": "1", "min_requests": 6})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].observed["echo_request_count"], 6)
        self.assertEqual(findings[0].observed["window_pps"], Decimal("6"))
        actual_frames = {packet.frame for packet in requests}
        self.assertTrue(all(item["frame"] in actual_frames for item in findings[0].evidence))

    def test_recorded_suspicious_http_five_paths(self):
        packets = read_fixture_packets(RAW / "http_suspicious_traffic.pcapng",
                                       decode_http=True)
        exchanges, diagnostics = build_http_exchanges(packets)
        self.assertEqual(diagnostics["complete_exchanges"], 5)
        self.assertEqual(diagnostics["warnings"], [])
        self.assertEqual([item["uri"] for item in exchanges],
                         ["/admin", "/login", "/backup", "/config", "/test"])
        self.assertTrue(all(item["status"] == 404 for item in exchanges))
        findings = http_suspicious.detect(
            packets, {"window_seconds": "180", "min_404_paths": 5, "min_404_ratio": "0.8"})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].observed["unique_404_paths"], 5)
        self.assertEqual(findings[0].observed["response_404_ratio"], Decimal("1"))
        self.assertLess(findings[0].alert_timestamp - findings[0].first_timestamp,
                        Decimal("180"))
        self.assertEqual([item["response_frame"] for item in findings[0].evidence],
                         [7, 17, 27, 37, 48])

    def test_recorded_normal_http_has_no_alert(self):
        packets = read_fixture_packets(RAW / "http_normal_traffic.pcapng", decode_http=True)
        exchanges, diagnostics = build_http_exchanges(packets)
        self.assertEqual(len(exchanges), 6)
        self.assertEqual(diagnostics["warnings"], [])
        self.assertTrue(all(item["status"] == 200 for item in exchanges))
        self.assertEqual(http_suspicious.detect(packets, {}), [])

    def test_recorded_service_discovery_retains_verified_evidence(self):
        packets = read_fixture_packets(RAW / "service_discovery_nmap_sv.pcapng",
                                       decode_http=True)
        findings = service_discovery.detect(packets, {})
        self.assertEqual(len(findings), 1)
        self.assertEqual([item["request_frame"] for item in findings[0].evidence],
                         [2013, 2029, 2032, 2037, 2057])
        self.assertEqual([item["response_frame"] for item in findings[0].evidence],
                         [2016, 2033, 2040, 2044, 2061])
        self.assertEqual(findings[0].alert_timestamp, Decimal("1795123064.897049764"))


if __name__ == "__main__":
    unittest.main()
