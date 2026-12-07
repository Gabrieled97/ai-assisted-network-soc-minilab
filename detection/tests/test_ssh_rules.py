# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
import tempfile
import unittest
from decimal import Decimal
from pathlib import Path

from src.common import InputError
from src.detectors.ssh_failed import detect
from src.models import Packet
from src.ssh_logs import load_ssh_events


PROJECT = Path(__file__).resolve().parents[1]
SETTINGS = {
    "window_seconds": "60", "min_failures": 2, "year": 2026,
    "timezone": "UTC", "timezone_confirmed": False,
    "destination_ip": "192.168.1.20", "destination_port": 22,
}


def line(clock="22:12:12", action="Failed", source="192.168.1.10", port=51464,
         user="soclab", pid=6594, date="Nov 19"):
    return f"{date} {clock} UbuntuSocLab sshd-session[{pid}]: {action} password for {user} from {source} port {port} ssh2"


class TestSshRules(unittest.TestCase):
    def load(self, lines, **changes):
        settings = dict(SETTINGS, **changes)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "auth.log"
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            events, diagnostics = load_ssh_events(path, settings)
        return events, diagnostics, settings

    def test_real_log_counts_and_evidence(self):
        events, diagnostics = load_ssh_events(PROJECT / "data/raw/ssh_authentication_logs.txt", SETTINGS)
        self.assertEqual((diagnostics["accepted_records"], diagnostics["failed_records"]), (1, 2))
        findings = detect(events, SETTINGS)
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.observed["failed_authentications"], 2)
        self.assertEqual(finding.observed["duration_seconds"], Decimal("6"))
        self.assertEqual([item["line"] for item in finding.evidence], [2, 3])
        self.assertFalse(finding.assumptions["timezone_confirmed"])
        self.assertIn("non confermato", " ".join(finding.limitations))
        self.assertEqual(len(finding.evidence[0]["file_sha256"]), 64)

    def test_three_failure_threshold_not_met(self):
        events, _ = load_ssh_events(PROJECT / "data/raw/ssh_authentication_logs.txt", SETTINGS)
        self.assertEqual(detect(events, dict(SETTINGS, min_failures=3)), [])

    def test_success_does_not_erase_failures(self):
        events, diagnostics, settings = self.load([
            line("22:12:10"), line("22:12:11", "Accepted"), line("22:12:12")
        ])
        self.assertEqual(diagnostics["accepted_records"], 1)
        self.assertEqual(len(detect(events, settings)), 1)

    def test_invalid_user_is_a_failed_authentication(self):
        events, _, settings = self.load([
            line(user="invalid user nonexistent"), line("22:12:18", user="anotheruser")
        ])
        self.assertTrue(events[0]["invalid_user"])
        self.assertEqual(events[0]["user"], "nonexistent")
        self.assertEqual(detect(events, settings)[0].observed["distinct_users"], 2)

    def test_identical_lines_not_counted_twice(self):
        events, diagnostics, settings = self.load([line(), line()])
        self.assertEqual(diagnostics["duplicate_records"], 1)
        self.assertEqual(len(events), 1)
        self.assertEqual(detect(events, settings), [])

    def test_duplicate_records_across_copies(self):
        events, _, settings = self.load([line(), line("22:12:18")])
        copy = dict(events[-1], file="another-copy.log", file_sha256="b" * 64, line=99)
        self.assertEqual(detect(events + [copy], dict(settings, min_failures=3)), [])

    def test_sources_are_not_combined(self):
        events, _, settings = self.load([line(), line("22:12:18", source="192.168.1.11")])
        self.assertEqual(detect(events, settings), [])

    def test_exact_lower_bound_excluded(self):
        events, _, settings = self.load([line("22:12:12"), line("22:13:12")])
        self.assertEqual(detect(events, settings), [])
        events, _, settings = self.load([line("22:12:12"), line("22:13:11")])
        self.assertEqual(len(detect(events, settings)), 1)

    def test_shuffled_records_and_episode_rearm(self):
        events, diagnostics, settings = self.load([
            line("22:15:18"), line("22:12:12"), line("22:15:12"), line("22:12:18")
        ])
        self.assertGreater(diagnostics["out_of_order_records"], 0)
        findings = detect(events, settings)
        self.assertEqual(len(findings), 2)
        self.assertLess(findings[0].alert_timestamp, findings[1].alert_timestamp)

    def test_invalid_authentication_line_fails(self):
        with self.assertRaises(InputError):
            self.load([line(source="not-an-IP")])
        with self.assertRaises(InputError):
            self.load(["Nov 19 22:12:12 UbuntuSocLab sshd[4]: Failed password bad fields"])

    def test_ignored_lines_and_empty_input_are_explicit(self):
        events, diagnostics, _ = self.load(["unrelated service startup", ""])
        self.assertEqual(events, [])
        self.assertEqual(diagnostics["authentication_records"], 0)
        self.assertTrue(diagnostics["warnings"])

    def test_year_and_zone_must_be_valid(self):
        with self.assertRaises(InputError):
            self.load([line()], year=0)
        with self.assertRaises(InputError):
            self.load([line()], timezone="Not/A_Timezone")
        with self.assertRaises(InputError):
            self.load([line()], timezone_confirmed="yes")

    def test_dst_ambiguity_and_nonexistent_time_rejected(self):
        with self.assertRaisesRegex(InputError, "ambiguo"):
            self.load([line("02:30:00", date="Oct 25")], timezone="Europe/Rome")
        with self.assertRaisesRegex(InputError, "inesistente"):
            self.load([line("02:30:00", date="Mar 29")], timezone="Europe/Rome")

    def test_year_rollover_requires_separate_year_configuration(self):
        with self.assertRaisesRegex(InputError, "dicembre-gennaio"):
            self.load([line("23:59:59", date="Dec 31"), line("00:00:01", date="Jan 01")])

    def test_same_second_distinct_sessions_are_not_duplicates(self):
        events, diagnostics, settings = self.load([line(pid=123), line(pid=124, port=51465)])
        self.assertEqual(diagnostics["duplicate_records"], 0)
        self.assertEqual(detect(events, settings)[0].observed["failed_authentications"], 2)

    def test_pcap_context_does_not_add_authentication_attempts(self):
        events, _, settings = self.load([line(), line("22:12:18")])
        start = events[0]["timestamp"] - 1
        packets = []
        for name, digest, stream in [("full.pcapng", "a" * 64, 10), ("subset.pcapng", "b" * 64, 0)]:
            packets.extend([
                Packet(name, digest, 1, start, src="192.168.1.10", dst="192.168.1.20",
                       src_port=51464, dst_port=22, tcp_stream=stream),
                Packet(name, digest, 2, start + 8, src="192.168.1.20", dst="192.168.1.10",
                       src_port=22, dst_port=51464, tcp_stream=stream),
            ])
        finding = detect(events, settings, packets)[0]
        self.assertEqual(finding.observed["failed_authentications"], 2)
        self.assertEqual(len([item for item in finding.evidence if item["kind"] == "ssh_log"]), 2)
        context = [item for item in finding.evidence if item["kind"] == "packet"]
        self.assertEqual(len(context), 4)
        self.assertTrue(all(not item["authentication_result_visible"] for item in context))
        self.assertTrue(all(item["correlation_status"] == "provisional_time_zone" for item in context))

    def test_wrong_source_port_is_not_correlated(self):
        events, _, settings = self.load([line(), line("22:12:18")])
        packet = Packet("capture.pcapng", "a" * 64, 1, events[0]["timestamp"],
                        src="192.168.1.10", dst="192.168.1.20", src_port=1, dst_port=22, tcp_stream=0)
        finding = detect(events, settings, [packet])[0]
        self.assertEqual(finding.observed["connection_context_frames"], 0)


if __name__ == "__main__":
    unittest.main()
