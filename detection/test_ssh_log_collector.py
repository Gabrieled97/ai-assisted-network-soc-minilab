# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Unit tests using temporary files; no system log or root access required."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import ssh_log_collector as collector


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.source = self.base / "auth.log"
        self.source.write_bytes(b"historical\n")
        self.root = self.base / "out"

    def poll(self, from_start=False):
        return collector.poll(self.root, self.source, from_start)

    def append(self, data, path=None):
        with (path or self.source).open("ab") as stream:
            stream.write(data)

    def state(self):
        return json.loads((self.root / "ssh_manifest.json").read_text())

    def data(self):
        return b"".join((self.root / x["file"]).read_bytes() for x in self.state()["chunks"])

    def test_default_skips_existing(self):
        result = self.poll()
        self.assertEqual(result["cursor"]["offset"], len(b"historical\n"))
        self.assertEqual(result["chunks"], [])

    def test_from_start_and_restart(self):
        self.poll(True)
        self.poll(True)
        self.assertEqual(self.data(), b"historical\n")
        self.assertEqual(len(self.state()["chunks"]), 1)

    def test_append_exact_bytes_hash_and_offsets(self):
        self.poll()
        payload = "event à\nsecond\n".encode()
        self.append(payload)
        self.poll()
        entry = self.state()["chunks"][0]
        self.assertEqual(self.data(), payload)
        self.assertEqual(entry["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(entry["lines"], 2)
        self.assertEqual(entry["start_offset"], 11)
        self.assertEqual(entry["end_offset"], 11 + len(payload))

    def test_partial_line_not_committed(self):
        self.poll()
        self.append(b"first\npar")
        self.poll()
        self.assertEqual(self.data(), b"first\n")
        self.poll()
        self.append(b"tial\n")
        self.poll()
        self.assertEqual(self.data(), b"first\npartial\n")

    def test_initial_partial_line(self):
        self.append(b"unfinished")
        self.poll()
        self.append(b" line\n")
        self.poll()
        self.assertEqual(self.data(), b"unfinished line\n")

    def test_rename_rotation_drains_old_first(self):
        self.poll()
        self.append(b"old tail\n")
        self.source.rename(self.base / "auth.log.1")
        self.source.write_bytes(b"new line\n")
        self.poll()
        self.poll()
        self.poll()
        self.assertEqual(self.data(), b"old tail\nnew line\n")
        self.assertEqual(len(self.state()["rotations"]), 1)

    def test_missing_old_inode_fails_without_advancing(self):
        before = self.poll()
        self.source.rename(self.base / "auth.log.2")
        self.source.write_bytes(b"new\n")
        with self.assertRaises(RuntimeError):
            self.poll()
        self.assertEqual(self.state(), before)

    def test_truncation_detected(self):
        before = self.poll()
        self.source.write_bytes(b"x\n")
        with self.assertRaises(RuntimeError):
            self.poll()
        self.assertEqual(self.state(), before)

    def test_truncate_and_regrow_detected(self):
        before = self.poll()
        self.source.write_bytes(b"different prefix and more\n")
        with self.assertRaises(RuntimeError):
            self.poll()
        self.assertEqual(self.state(), before)

    def test_uncommitted_evidence_reused_after_failure(self):
        before = self.poll()
        self.append(b"new\n")
        with patch.object(collector, "save", side_effect=OSError("simulated failure")):
            with self.assertRaises(OSError):
                self.poll()
        self.assertEqual(self.state(), before)
        self.poll()
        self.assertEqual(self.data(), b"new\n")
        self.assertEqual(len(list(self.root.glob("*.log"))), 1)

    def test_rotation_with_partial_tail_fails(self):
        before = self.poll()
        self.append(b"partial")
        self.source.rename(self.base / "auth.log.1")
        self.source.write_bytes(b"new\n")
        with self.assertRaises(RuntimeError):
            self.poll()
        self.assertEqual(self.state(), before)

    def test_bounded_read(self):
        self.poll()
        self.append(b"abc\ndef\nghi\n")
        with patch.object(collector, "MAX_READ", 6):
            for _ in range(4):
                self.poll()
        self.assertEqual(self.data(), b"abc\ndef\nghi\n")


if __name__ == "__main__":
    unittest.main()
