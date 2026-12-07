# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Controlled rule tests; fixtures below are synthetic, not packet captures."""
from dataclasses import replace
from decimal import Decimal
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from src.common import InputError
from src.detectors import icmp_anomaly, port_scan
from src.models import Packet


def tcp(frame, timestamp, port=22, **changes):
    values = {
        "capture": "synthetic-network.pcapng",
        "capture_sha256": "a" * 64,
        "frame": frame,
        "timestamp": Decimal(str(timestamp)),
        "src": "192.0.2.10",
        "dst": "192.0.2.20",
        "src_port": 50000,
        "dst_port": port,
        "syn": True,
        "ack": False,
        "rst": False,
    }
    values.update(changes)
    return Packet(**values)


def echo(frame, timestamp, **changes):
    return replace(tcp(frame, timestamp), src_port=None, dst_port=None,
                   syn=None, ack=None, rst=None, icmp_type=8,
                   icmp_code=0, **changes)


def scans(packets, minimum=3, window="1"):
    return port_scan.detect(packets, {"min_ports": minimum, "window_seconds": window})


def echoes(packets, minimum=3, window="1"):
    return icmp_anomaly.detect(packets, {"min_requests": minimum,
                                       "window_seconds": window})


class TestPortScanWindows(unittest.TestCase):
    def test_separates_source_and_destination(self):
        packets = [
            tcp(1, "0", 22),
            tcp(2, ".1", 80, src="192.0.2.11"),
            tcp(3, ".2", 443, dst="192.0.2.21"),
            tcp(4, ".3", 53),
        ]
        findings = scans(packets, minimum=2)
        self.assertEqual(len(findings), 1)
        self.assertEqual((findings[0].source, findings[0].destination),
                         ("192.0.2.10", "192.0.2.20"))
        self.assertEqual([item["frame"] for item in findings[0].evidence], [1, 4])

    def test_separates_capture_identity(self):
        packets = [tcp(1, "0", 22),
                   tcp(1, ".1", 80, capture_sha256="b" * 64)]
        self.assertEqual(scans(packets, minimum=2), [])

    def test_expiring_one_duplicate_keeps_recent_port(self):
        packets = [tcp(1, "0", 22), tcp(2, ".4", 22),
                   tcp(3, ".5", 80), tcp(4, "1.1", 443)]
        findings = scans(packets)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].observed["destination_ports"], [22, 80, 443])
        self.assertEqual([item["frame"] for item in findings[0].evidence], [2, 3, 4])

    def test_exact_left_boundary_expires(self):
        self.assertEqual(scans([tcp(1, "0", 22), tcp(2, "1", 80)], 2), [])
        self.assertEqual(len(scans([tcp(1, "0", 22),
                                   tcp(2, ".999999999", 80)], 2)), 1)

    def test_equal_timestamps_and_shuffled_order(self):
        packets = [tcp(1, "7.0", 22), tcp(2, "7.0", 80), tcp(3, "7.0", 443)]
        expected = scans(packets)
        self.assertEqual(scans(list(reversed(packets))), expected)
        self.assertEqual(expected[0].observed["duration_seconds"], Decimal("0"))
        self.assertEqual(expected[0].observed["window_pps"], Decimal("3"))
        self.assertEqual([item["frame"] for item in expected[0].evidence], [1, 2, 3])

    def test_suppresses_continuously_true_windows(self):
        packets = [tcp(1, "0", 22), tcp(2, ".2", 80),
                   tcp(3, "1.1", 443), tcp(4, "1.3", 53)]
        self.assertEqual(len(scans(packets, minimum=2)), 1)

    def test_rearms_after_false_predicate(self):
        packets = [tcp(1, "0", 22), tcp(2, ".1", 53), tcp(3, ".2", 80),
                   tcp(4, "1.1", 443), tcp(5, "1.2", 8080), tcp(6, "1.3", 8443)]
        findings = scans(packets)
        self.assertEqual(len(findings), 2)
        self.assertEqual([item["frame"] for item in findings[1].evidence], [4, 5, 6])

    def test_idle_gap_rearms_threshold_one(self):
        findings = scans([tcp(1, "0"), tcp(2, ".5"), tcp(3, "1.5")], 1)
        self.assertEqual([item.alert_timestamp for item in findings],
                         [Decimal("0"), Decimal("1.5")])

    def test_pps_uses_window_and_counts_repeated_syn(self):
        packets = [tcp(1, "0", 22), tcp(2, ".1", 80),
                   tcp(3, ".15", 22), tcp(4, ".2", 443)]
        finding = scans(packets, window="2")[0]
        self.assertEqual(finding.observed["syn_count"], 4)
        self.assertEqual(finding.observed["unique_ports"], 3)
        self.assertEqual(finding.observed["duration_seconds"], Decimal(".2"))
        self.assertEqual(finding.observed["window_pps"], Decimal("2"))

    def test_only_initial_syns_with_required_fields_count(self):
        packets = [tcp(1, "0", 22), tcp(2, ".1", 80, ack=True),
                   tcp(3, ".2", 443, rst=True), tcp(4, ".3", 53, syn=False),
                   tcp(5, ".4", 25, src=""), tcp(6, ".5", None)]
        self.assertEqual(scans(packets, minimum=2), [])


class TestIcmpWindows(unittest.TestCase):
    def test_normal_rate_and_request_burst(self):
        normal = [echo(index + 1, Decimal(index) / 2) for index in range(8)]
        burst = [echo(index + 1, Decimal(index) / 10) for index in range(8)]
        self.assertEqual(echoes(normal, minimum=6), [])
        findings = echoes(burst, minimum=6)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].observed["echo_request_count"], 6)
        self.assertEqual(findings[0].observed["window_pps"], Decimal("6"))

    def test_replies_other_types_and_nonzero_codes_do_not_count(self):
        packets = [echo(1, "0"), echo(2, ".1"),
                   replace(echo(3, ".2"), icmp_type=0),
                   replace(echo(4, ".3"), icmp_type=3),
                   replace(echo(5, ".4"), icmp_code=1)]
        self.assertEqual(echoes(packets), [])
        findings = echoes(packets + [echo(6, ".5")])
        self.assertEqual([item["frame"] for item in findings[0].evidence], [1, 2, 6])

    def test_source_destination_and_capture_are_separate(self):
        packets = [echo(1, "0"), echo(2, ".1", src="192.0.2.11"),
                   echo(3, ".2", dst="192.0.2.21"),
                   echo(1, ".3", capture_sha256="b" * 64)]
        self.assertEqual(echoes(packets, minimum=2), [])

    def test_exact_cutoff_is_excluded(self):
        packets = [echo(1, "0"), echo(2, ".5"), echo(3, "1")]
        self.assertEqual(echoes(packets), [])
        packets[-1] = echo(3, ".999999999")
        self.assertEqual(len(echoes(packets)), 1)

    def test_same_timestamps_and_shuffled_input(self):
        packets = [echo(1, "4"), echo(2, "4"), echo(3, "4")]
        findings = echoes(packets)
        self.assertEqual(echoes([packets[2], packets[0], packets[1]]), findings)
        self.assertEqual(findings[0].observed["duration_seconds"], Decimal("0"))

    def test_rearms_after_idle_and_suppresses_continuous_activity(self):
        packets = [echo(1, "0"), echo(2, ".5"), echo(3, "1.5")]
        self.assertEqual(len(echoes(packets, minimum=1)), 2)
        packets = [echo(1, "0"), echo(2, ".2"), echo(3, "1.1"), echo(4, "1.3")]
        self.assertEqual(len(echoes(packets, minimum=2)), 1)

    def test_rate_is_normalized_by_configured_window(self):
        finding = echoes([echo(1, "0"), echo(2, ".1"), echo(3, ".2")],
                         window="2")[0]
        self.assertEqual(finding.observed["echo_request_count"], 3)
        self.assertEqual(finding.observed["window_pps"], Decimal("1.5"))
        self.assertEqual(finding.observed["duration_seconds"], Decimal(".2"))


class TestNetworkRuleConfiguration(unittest.TestCase):
    def test_legacy_adapter_rejects_csv_without_tcp_flags(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "missing_flags.csv"
            path.write_text(
                "frame.number,frame.time_epoch,ip.src,ip.dst,tcp.srcport,tcp.dstport\n"
                "1,0,192.0.2.10,192.0.2.20,50000,22\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(InputError, r"tcp\.flags\.syn"):
                port_scan.detect_port_scan(path, 1, Decimal("1"))

    def test_invalid_windows_are_rejected_at_function_boundary(self):
        for detector in (port_scan.detect, icmp_anomaly.detect):
            for value in ("0", "-1", "NaN", "Infinity", "bad", True, None):
                with self.subTest(detector=detector.__module__, value=value):
                    with self.assertRaises(InputError):
                        detector([], {"window_seconds": value})

    def test_invalid_thresholds_and_nonobject_settings_are_rejected(self):
        for detector, key in ((port_scan.detect, "min_ports"),
                              (icmp_anomaly.detect, "min_requests")):
            for value in (0, -1, 1.5, True, None, "three"):
                with self.subTest(detector=detector.__module__, value=value):
                    with self.assertRaises(InputError):
                        detector([], {key: value})
            for settings in (None, [], "settings"):
                with self.assertRaises(InputError):
                    detector([], settings)


if __name__ == "__main__":
    unittest.main()
