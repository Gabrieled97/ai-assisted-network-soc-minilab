# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Regression tests for Ubuntu's microsecond ISO 8601 authentication records."""
from decimal import Decimal
from pathlib import Path
import tempfile
import unittest

from src.common import InputError
from src.configuration import load_config
from src.main import analyze_packets
from src.ssh_logs import load_ssh_events
from src.detectors.ssh_failed import detect


def record(stamp, action="Failed", source="192.168.1.10", user="soclab"):
    return (f"{stamp} UbuntuSocLab sshd-session[1594]: {action} password for "
            f"{user} from {source} port 64697 ssh2")


class TestIsoSsh(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "auth.log"
        self.config = load_config()
        self.settings = self.config["ssh_failed"]
        self.settings["timezone_confirmed"] = False

    def load(self, *lines):
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return load_ssh_events(self.path, self.settings)

    def test_observed_ubuntu_format_accepted(self):
        raw = record("2026-12-04T11:26:50.503746+00:00", "Accepted", "192.168.56.1", "ubuntu")
        events, diag = self.load(raw, "2026-12-04T11:26:50.507583+00:00 UbuntuSocLab sshd-session[1594]: pam_unix(sshd:session): session opened for user ubuntu(uid=1000) by ubuntu(uid=0)")
        self.assertEqual(events[0]["raw"], raw)
        self.assertEqual(events[0]["timestamp"], Decimal("1796383610.503746"))
        self.assertEqual(diag["accepted_records"], 1)
        self.assertEqual(diag["ignored_lines"], 1)
        self.assertEqual(detect(events, self.settings), [])

    def test_subsecond_distinct_events_and_duplicates(self):
        a = record("2026-12-04T11:26:50.000001+00:00")
        b = record("2026-12-04T11:26:50.000002+00:00")
        events, diag = self.load(a, a, b)
        self.assertEqual(diag["duplicate_records"], 1)
        finding = detect(events, self.settings)[0]
        self.assertEqual(finding.observed["duration_seconds"], Decimal("0.000001"))
        self.assertEqual(finding.time_basis, "ssh_log_explicit_offset")
        self.assertTrue(finding.assumptions["source_includes_timezone"])

    def test_explicit_offset_ignores_legacy_zone_and_year(self):
        self.settings.update(year=2025, timezone="Europe/Rome")
        events, _ = self.load(record("2026-12-04T12:26:50.503746+01:00"))
        self.assertEqual(events[0]["timestamp"], Decimal("1796383610.503746"))
        self.assertEqual(events[0]["normalization"]["year_source"], "timestamp")

    def test_new_year_and_z_suffix(self):
        events, _ = self.load(record("2026-12-31T23:59:59.999999Z"), record("2027-01-01T00:00:00.000001Z"))
        self.assertEqual(detect(events, self.settings)[0].observed["duration_seconds"], Decimal("0.000002"))

    def test_window_boundary_unchanged(self):
        events, _ = self.load(record("2026-12-04T11:00:00.000001Z"), record("2026-12-04T11:01:00.000001Z"))
        self.assertEqual(detect(events, self.settings), [])
        events, _ = self.load(record("2026-12-04T11:00:00.000001Z"), record("2026-12-04T11:01:00.000000Z"))
        self.assertEqual(len(detect(events, self.settings)), 1)

    def test_invalid_or_missing_offset_rejected(self):
        for stamp in ("2026-12-04T11:26:50.503746", "2026-12-04T11:26:50.503746+00:99", "2026-02-31T11:26:50.503746Z"):
            with self.subTest(stamp=stamp), self.assertRaises(InputError):
                self.load(record(stamp))

    def test_mixed_formats_keep_per_record_assumptions(self):
        self.settings["year"] = 2026
        events, _ = self.load("Dec  4 11:26:50 UbuntuSocLab sshd-session[1594]: Failed password for soclab from 192.168.1.10 port 64697 ssh2", record("2026-12-04T11:26:50.503746Z"))
        finding = detect(events, self.settings)[0]
        self.assertEqual(finding.time_basis, "mixed_ssh_log_time_sources")
        self.assertFalse(finding.evidence[0]["normalization"]["source_includes_year"])
        self.assertTrue(finding.evidence[1]["normalization"]["source_includes_year"])

    def test_report_verifies_original_lines_and_exact_timestamps(self):
        a = record("2026-12-04T11:26:50.503746Z")
        b = record("2026-12-04T11:26:51.123456Z")
        self.load(a,b)
        report = analyze_packets([], [self.path], self.config)
        self.assertEqual(report["evidence_verification"]["status"], "passed")
        self.assertEqual(report["engine_version"], "0.1.2")
        self.assertEqual(report["alerts"][0]["time"]["alert_utc"], "2026-12-04T11:26:51.123456Z")
        self.assertEqual(report["alerts"][0]["evidence"][0]["raw"], a)

if __name__ == "__main__":
    unittest.main()
