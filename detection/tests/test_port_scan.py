# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from pathlib import Path
from decimal import Decimal
from src.detectors.port_scan import detect_port_scan

PROJECT = Path(__file__).resolve().parents[1]


class TestPortScan(unittest.TestCase):

    def get_alerts(self, file, threshold):
        results = detect_port_scan(
            PROJECT / file, threshold, Decimal("1")
        )

        self.assertTrue(results)

        alerts = []

        for pair_alerts in results.values():
            alerts.extend(pair_alerts)

        return alerts

    def test_massive_scan(self):
        alerts = self.get_alerts(
            "data/processed/tcp_portscan_closed_ports.csv", 50
        )
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["unique_ports"], 50)

    def test_single_port(self):
        alerts = self.get_alerts(
            "data/processed/tcp_portscan_open_port_8000.csv", 50
        )
        self.assertEqual(len(alerts), 0)

    def test_normal_http(self):
        alerts = self.get_alerts(
            "data/processed/http_normal_traffic.csv", 50
        )
        self.assertEqual(len(alerts), 0)

    def test_sliding_window(self):
        alerts = self.get_alerts(
            "tests/port_scan_boundary.csv", 3
        )
        self.assertEqual(len(alerts), 1)

    def test_duplicate_ports(self):
        alerts = self.get_alerts(
            "tests/port_scan_duplicates.csv", 3
        )
        self.assertEqual(len(alerts), 0)

    def test_slow_scan(self):
        alerts = self.get_alerts(
            "tests/port_scan_slow.csv", 3
        )
        self.assertEqual(len(alerts), 0)

    def test_alert_evidence(self):
        alerts = self.get_alerts(
            "tests/port_scan_boundary.csv", 3
        )
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["frame_numbers"], [2, 3, 4])
        self.assertEqual(alerts[0]["first_timestamp"], Decimal("0.9"))
        self.assertEqual(alerts[0]["alert_timestamp"], Decimal("1.2"))
        self.assertEqual(alerts[0]["duration"], Decimal("0.3"))


if __name__ == "__main__":
    unittest.main()
