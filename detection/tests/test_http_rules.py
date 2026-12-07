# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Controlled tests: each fixture isolates a detection or evidence risk."""
from dataclasses import replace
from decimal import Decimal
from pathlib import Path
import unittest

from src.common import InputError
from src.http_events import build_http_exchanges
from src.models import Packet
from src.detectors.service_discovery import detect as detect_service
from src.detectors.http_suspicious import detect as detect_http

PROJECT = Path(__file__).resolve().parents[1]
SERVICE = {"window_seconds": "1", "min_paths": 4, "min_errors": 3}
HTTP = {"window_seconds": "180", "min_404_paths": 5, "min_404_ratio": "0.8"}


def exchange(index, uri, status=404, time=None, delay="0.01",
             source="192.0.2.10", destination="192.0.2.20", port=8000,
             capture_hash="a" * 64, user_agent=""):
    now = Decimal(str(time if time is not None else (index - 1)))
    request_frame, response_frame = index * 2 - 1, index * 2
    common = {"capture": "synthetic.pcapng", "capture_sha256": capture_hash,
              "tcp_stream": index}
    request = Packet(**common, frame=request_frame, timestamp=now,
                     src=source, dst=destination, src_port=40000 + index,
                     dst_port=port, http_method="GET", http_uri=uri,
                     user_agent=user_agent, response_in=response_frame)
    response = Packet(**common, frame=response_frame,
                      timestamp=now + Decimal(delay), src=destination,
                      dst=source, src_port=port, dst_port=40000 + index,
                      http_status=status, request_in=request_frame)
    return [request, response]


def four_targets(statuses=(200, 501, 404, 404), **options):
    packets = []
    for index, (uri, status) in enumerate(zip(
            ["/", "/sdk", "/probe", "/HNAP1"], statuses), 1):
        packets.extend(exchange(index, uri, status, time=str(Decimal(index) / 10),
                                **options))
    return packets


class TestHttpPairing(unittest.TestCase):
    def test_complete_exchange_keeps_exact_evidence(self):
        packets = exchange(1, "/admin", time="1795123064.123456789")
        events, diagnostics = build_http_exchanges(packets)
        self.assertEqual(diagnostics["complete_exchanges"], 1)
        self.assertEqual(diagnostics["incomplete_requests"], 0)
        self.assertEqual(events[0]["request_time"], Decimal("1795123064.123456789"))
        self.assertEqual((events[0]["request_frame"], events[0]["response_frame"]), (1, 2))

    def test_missing_request_is_reported(self):
        events, info = build_http_exchanges(exchange(1, "/admin")[1:])
        self.assertEqual(events, [])
        self.assertEqual(info["unmatched_responses"], 1)
        self.assertTrue(info["warnings"])

    def test_missing_response_is_reported(self):
        events, info = build_http_exchanges(exchange(1, "/admin")[:1])
        self.assertEqual(events, [])
        self.assertEqual(info["incomplete_requests"], 1)
        self.assertTrue(info["warnings"])

    def test_tcp_stream_mismatch_is_not_paired(self):
        request, response = exchange(1, "/admin")
        events, info = build_http_exchanges([request, replace(response, tcp_stream=99)])
        self.assertEqual(events, [])
        self.assertEqual(info["mismatched_responses"], 1)

    def test_reversed_tuple_is_required(self):
        request, response = exchange(1, "/admin")
        for changes in [{"dst": "192.0.2.99"}, {"dst_port": 55555},
                        {"src": "192.0.2.30"}, {"src_port": 8080}]:
            with self.subTest(changes=changes):
                events, info = build_http_exchanges([request, replace(response, **changes)])
                self.assertEqual(events, [])
                self.assertEqual(info["mismatched_responses"], 1)

    def test_cross_capture_frame_number_does_not_match(self):
        request, response = exchange(1, "/admin")
        events, info = build_http_exchanges([
            request, replace(response, capture_sha256="b" * 64)])
        self.assertEqual(events, [])
        self.assertEqual(info["unmatched_responses"], 1)

    def test_conflicting_reciprocal_frame_link_is_reported(self):
        request, response = exchange(1, "/admin")
        events, info = build_http_exchanges([replace(request, response_in=99), response])
        self.assertEqual(events, [])
        self.assertEqual(info["mismatched_responses"], 1)

    def test_optional_response_link_can_be_absent(self):
        request, response = exchange(1, "/admin")
        events, info = build_http_exchanges([replace(request, response_in=None), response])
        self.assertEqual(len(events), 1)
        self.assertEqual(info["complete_exchanges"], 1)

    def test_response_preceding_request_is_rejected(self):
        request, response = exchange(1, "/admin", time="1")
        events, info = build_http_exchanges([
            request, replace(response, timestamp=Decimal("0.9"))])
        self.assertEqual(events, [])
        self.assertEqual(info["invalid_timing"], 1)

    def test_identical_input_rows_are_not_double_counted(self):
        pair = exchange(1, "/admin")
        events, info = build_http_exchanges(pair + pair)
        self.assertEqual(len(events), 1)
        self.assertEqual(info["duplicate_packet_rows"], 2)

    def test_conflicting_rows_at_same_frame_are_ambiguous(self):
        request, response = exchange(1, "/admin")
        events, info = build_http_exchanges([
            request, replace(request, http_uri="/different"), response])
        self.assertEqual(events, [])
        self.assertEqual(info["ambiguous_http_frames"], 1)

    def test_two_final_responses_do_not_double_count_request(self):
        request, response = exchange(1, "/admin")
        events, info = build_http_exchanges([
            replace(request, response_in=None), response,
            replace(response, frame=3, timestamp=Decimal("0.02"))])
        self.assertEqual(len(events), 1)
        self.assertEqual(info["duplicate_responses"], 1)

    def test_informational_response_does_not_hide_final_response(self):
        request, response = exchange(1, "/admin")
        events, info = build_http_exchanges([
            replace(request, response_in=3),
            replace(response, http_status=100),
            replace(response, frame=3, timestamp=Decimal("0.02"))])
        self.assertEqual(info["informational_responses"], 1)
        self.assertEqual(events[0]["response_frame"], 3)

    def test_missing_stream_metadata_is_reported(self):
        request, response = exchange(1, "/admin")
        events, info = build_http_exchanges([replace(request, tcp_stream=None), response])
        self.assertEqual(events, [])
        self.assertEqual(info["missing_http_metadata"], 1)


class TestHttpDetectors(unittest.TestCase):
    def test_all_successful_resources_do_not_trigger_service_probe(self):
        self.assertEqual(detect_service(four_targets((200, 200, 200, 200)), SERVICE), [])

    def test_service_probe_requires_both_thresholds(self):
        self.assertEqual(detect_service(four_targets((200, 200, 404, 404)), SERVICE), [])
        alerts = detect_service(four_targets(), SERVICE)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].observed["unique_paths"], 4)
        self.assertEqual(alerts[0].observed["error_paths"], 3)
        self.assertEqual(len(alerts[0].evidence), 4)

    def test_user_agent_is_evidence_not_a_requirement(self):
        plain = detect_service(four_targets(user_agent=""), SERVICE)
        named = detect_service(four_targets(user_agent="Nmap Scripting Engine"), SERVICE)
        self.assertEqual(len(plain), len(named))
        self.assertEqual(plain[0].observed, named[0].observed)

    def test_repeated_failed_target_does_not_meet_distinct_threshold(self):
        packets = []
        for i in range(1, 7):
            packets.extend(exchange(i, "/same", time=Decimal(i) / 10))
        self.assertEqual(detect_service(packets, SERVICE), [])
        self.assertEqual(detect_http(packets, HTTP), [])

    def test_independent_sources_destinations_ports_and_captures(self):
        for field, value in [("source", "192.0.2.11"),
                             ("destination", "192.0.2.21"),
                             ("port", 8080), ("capture_hash", "b" * 64)]:
            with self.subTest(field=field):
                packets = []
                for i in range(1, 5):
                    options = {field: value} if i > 2 else {}
                    packets.extend(exchange(i, f"/p{i}", time=Decimal(i) / 10, **options))
                self.assertEqual(detect_service(packets, SERVICE), [])

    def test_slow_response_exceeds_window_even_with_fast_request(self):
        packets = exchange(1, "/admin", time="0", delay="1")
        settings = {"window_seconds": "1", "min_paths": 1, "min_errors": 1}
        self.assertEqual(detect_service(packets, settings), [])

    def test_lower_time_boundary_is_exclusive(self):
        packets = exchange(1, "/one", time="0", delay="0.01")
        packets += exchange(2, "/two", time="0.5", delay="0.01")
        packets += exchange(3, "/three", time="0.9", delay="0.1")
        settings = {"window_seconds": "1", "min_paths": 3, "min_errors": 3}
        self.assertEqual(detect_service(packets, settings), [])
        packets[0] = replace(packets[0], timestamp=Decimal("0.000000001"))
        self.assertEqual(len(detect_service(packets, settings)), 1)

    def test_same_timestamps_have_deterministic_frame_order(self):
        packets = []
        for i in range(1, 5):
            packets.extend(exchange(i, f"/p{i}", time="1", delay="0"))
        alerts = detect_service(packets, SERVICE)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].observed["observed_span_seconds"], Decimal("0"))
        self.assertEqual([e["response_frame"] for e in alerts[0].evidence], [2, 4, 6, 8])
        self.assertEqual(alerts, detect_service(list(reversed(packets)), SERVICE))

    def test_alert_rearms_after_below_threshold_event(self):
        packets = []
        for i, (uri, when) in enumerate([
            ("/a", "0"), ("/b", "0.1"), ("/a", "0.9"),
            ("/a", "1.2"), ("/b", "1.3"),
        ], 1):
            packets.extend(exchange(i, uri, time=when))
        settings = {"window_seconds": "1", "min_paths": 2, "min_errors": 2}
        alerts = detect_service(packets, settings)
        self.assertEqual(len(alerts), 2)
        self.assertEqual([a.alert_timestamp for a in alerts], [Decimal("0.11"), Decimal("1.31")])

    def test_sustained_above_threshold_traffic_emits_once(self):
        packets = []
        for i in range(1, 12):
            packets.extend(exchange(i, f"/p{i}", time=Decimal(i) / 100))
        self.assertEqual(len(detect_service(packets, SERVICE)), 1)

    def test_http_404_enumeration_has_evidence_for_every_denominator_item(self):
        packets = []
        for i in range(1, 6):
            packets.extend(exchange(i, f"/p{i}"))
        alerts = detect_http(packets, HTTP)
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert.observed["unique_404_paths"], 5)
        self.assertEqual(alert.observed["response_404_ratio"], Decimal("1"))
        self.assertEqual(len(alert.evidence), alert.observed["completed_exchanges"])

    def test_successful_requests_reduce_404_ratio(self):
        packets = exchange(1, "/ok1", 200) + exchange(2, "/ok2", 200)
        for i in range(3, 8):
            packets.extend(exchange(i, f"/p{i}"))
        self.assertEqual(detect_http(packets, HTTP), [])

    def test_404_ratio_equality_triggers(self):
        packets = exchange(1, "/ok", 200)
        for i in range(2, 6):
            packets.extend(exchange(i, f"/p{i}"))
        settings = dict(HTTP, min_404_paths=4)
        alerts = detect_http(packets, settings)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].observed["response_404_ratio"], Decimal("0.8"))

    def test_other_error_statuses_are_not_404(self):
        packets = []
        for i in range(1, 6):
            packets.extend(exchange(i, f"/p{i}", 500))
        self.assertEqual(detect_http(packets, HTTP), [])

    def test_excluded_slow_response_cannot_trigger_or_latch_ratio_alert(self):
        packets = exchange(1, "/ok", 200, time="10")
        packets += exchange(2, "/a", time="10.5")
        packets += exchange(3, "/b", time="10.6")
        packets += exchange(4, "/slow", time="8", delay="3.05")
        packets += exchange(5, "/c", time="11.1")
        settings = {"window_seconds": "1", "min_404_paths": 2, "min_404_ratio": "1"}
        alerts = detect_http(packets, settings)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].alert_timestamp, Decimal("11.11"))
        self.assertEqual([e["response_frame"] for e in alerts[0].evidence], [4, 6, 10])

    def test_http_enumeration_rearms_after_idle_gap(self):
        packets = []
        for i in range(1, 11):
            when = i if i <= 5 else 200 + i
            packets.extend(exchange(i, f"/p{i}", time=when))
        self.assertEqual(len(detect_http(packets, HTTP)), 2)

    def test_invalid_configuration_is_rejected(self):
        for value in ["NaN", "Infinity", "0", "-1", "oops"]:
            with self.subTest(window=value):
                with self.assertRaises(InputError):
                    detect_service([], dict(SERVICE, window_seconds=value))
        for value in ["NaN", "Infinity", "0", "-0.1", "1.01"]:
            with self.subTest(ratio=value):
                with self.assertRaises(InputError):
                    detect_http([], dict(HTTP, min_404_ratio=value))
        with self.assertRaises(InputError):
            detect_service([], dict(SERVICE, min_paths=0))
        with self.assertRaises(InputError):
            detect_http([], dict(HTTP, min_404_paths=True))


class TestRecordedHttp(unittest.TestCase):
    def load(self, filename):
        from src.ingestion import load_packets_csv
        return load_packets_csv(PROJECT / "data/processed" / filename)

    def test_recorded_nmap_exchange_frames_match_observed_alert(self):
        packets = self.load("service_discovery_nmap_sv_http.csv")
        events, diagnostics = build_http_exchanges(packets)
        self.assertEqual(len(events), 8)
        self.assertEqual(diagnostics["incomplete_requests"], 0)
        alerts = detect_service(packets, SERVICE)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].alert_timestamp, Decimal("1795123064.897049764"))
        self.assertEqual([e["request_frame"] for e in alerts[0].evidence],
                         [2013, 2029, 2032, 2037, 2057])
        self.assertEqual([e["response_frame"] for e in alerts[0].evidence],
                         [2016, 2033, 2040, 2044, 2061])
        self.assertEqual(detect_http(packets, HTTP), [])

    def test_recorded_normal_http_has_complete_exchanges_and_no_alerts(self):
        packets = self.load("http_normal_traffic_http.csv")
        events, diagnostics = build_http_exchanges(packets)
        self.assertEqual(len(events), 6)
        self.assertEqual(diagnostics["warnings"], [])
        self.assertEqual(detect_service(packets, SERVICE), [])
        self.assertEqual(detect_http(packets, HTTP), [])

    def test_legacy_wrapper_rejects_tcp_only_csv_schema(self):
        from src.detectors.service_discovery import detect_service_discovery
        with self.assertRaisesRegex(InputError, "colonne mancanti:.*http"):
            detect_service_discovery(
                PROJECT / "data/processed/tcp_portscan_closed_ports.csv",
                Decimal("1"), 4, 3)


if __name__ == "__main__":
    unittest.main()
