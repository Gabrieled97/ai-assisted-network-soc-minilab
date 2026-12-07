# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Descriptive PPS must not be confused with alert-time counts or burst rates."""
from decimal import Decimal
import unittest

from src.configuration import load_config
from src.metrics import window_metrics
from src.models import Packet


class TestWindowMetrics(unittest.TestCase):
    def packet(self, frame, time, **kwargs):
        return Packet("test.pcapng", "a" * 64, frame, Decimal(time),
                      "192.0.2.10", "192.0.2.20", **kwargs)

    def test_window_duration_and_exact_left_boundary(self):
        config = load_config()
        config["icmp_anomaly"]["window_seconds"] = "0.5"
        packets = [self.packet(1, "0", icmp_type=8, icmp_code=0),
                   self.packet(2, "0.5", icmp_type=8, icmp_code=0),
                   self.packet(3, "0.6", icmp_type=8, icmp_code=0),
                   self.packet(4, "0.6", icmp_type=0, icmp_code=0)]
        metric = window_metrics(packets, config)[0]
        self.assertEqual(metric["eligible_packets"], 3)
        self.assertEqual(metric["peak_window_count"], 2)
        self.assertEqual(metric["peak_window_pps"], Decimal("4"))
        self.assertEqual(metric["peak_window_end_frame"], 3)

    def test_syn_repeats_are_packets_not_distinct_ports(self):
        packets = [self.packet(n, "10.1", src_port=40000, dst_port=22,
                               syn=True, ack=False, rst=False) for n in (1, 2)]
        packets.append(self.packet(3, "10.1", syn=True, ack=True, rst=False))
        metric = window_metrics(packets, load_config())[0]
        self.assertEqual(metric["eligible_packets"], 2)
        self.assertEqual(metric["peak_window_count"], 2)
        self.assertEqual(metric["peak_window_pps"], Decimal("2"))
        self.assertEqual(metric["observed_span_seconds"], Decimal("0"))

    def test_empty_eligible_traffic(self):
        self.assertEqual(window_metrics([], load_config()), [])


if __name__ == "__main__":
    unittest.main()
