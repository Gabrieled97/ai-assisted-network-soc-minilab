# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
from copy import deepcopy
from decimal import Decimal
import unittest
from unittest.mock import patch
from src.attack_mapping import attack_mapping
from src.models import Finding
from src.reporting import serialize_finding


class AttackMappingTests(unittest.TestCase):
    def test_candidates_and_unmapped(self):
        expected = {"port_scan": "T1046", "service_discovery": "T1046",
                    "ssh_failed": "T1110.001", "http_suspicious": "T1595.003"}
        for rule, technique in expected.items():
            mapping = attack_mapping(rule)
            self.assertEqual(mapping["status"], "candidate")
            self.assertEqual(mapping["techniques"][0]["technique_id"], technique)
        self.assertEqual(attack_mapping("icmp_anomaly")["techniques"], [])
        self.assertEqual(attack_mapping("unknown")["status"], "not_mapped")

    def test_mapping_does_not_change_alert_identity(self):
        finding = Finding("port_scan", "192.168.1.10", "192.168.1.20", Decimal("1"),
                          Decimal("2"), Decimal("1"), "medium", "fixture", {}, {}, [])
        record = serialize_finding(finding)
        with patch("src.reporting.attack_mapping", return_value={"status": "changed"}):
            other = serialize_finding(finding)
        self.assertEqual(record.pop("mitre_attack")["status"], "candidate")
        other.pop("mitre_attack")
        self.assertEqual(record, other)
