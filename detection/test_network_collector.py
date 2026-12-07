# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from network_collector import add_closed_file, collect, command_for, digest


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def test_command(self):
        command = command_for('dumpcap', 'enp0s3', 30, 10000, 3, self.root)
        self.assertIn('printname:stdout', command)
        self.assertIn('files:3', command)
        self.assertNotIn('files:0', command)
        self.assertEqual(command[-1], str(self.root / 'traffic.pcapng'))

    def test_closed_file_and_duplicate(self):
        path = self.root / 'traffic_001.pcapng'
        path.write_bytes(b'capture fixture')
        manifest = {'captures': []}
        self.assertTrue(add_closed_file(self.root, str(path), manifest))
        self.assertFalse(add_closed_file(self.root, str(path), manifest))
        self.assertEqual(manifest['captures'][0]['sha256'], digest(path))
        self.assertEqual(json.loads((self.root / 'capture_manifest.json').read_text()), manifest)

    def test_outside_path_rejected(self):
        with self.assertRaises(ValueError):
            add_closed_file(self.root, '/tmp/outside.pcapng', {'captures': []})

    def test_missing_file_rejected(self):
        with self.assertRaises(ValueError):
            add_closed_file(self.root, 'missing.pcapng', {'captures': []})

    def fake(self, body):
        path = self.root / 'fake_dumpcap'
        path.write_text('#!/usr/bin/env python3\nimport sys\nfrom pathlib import Path\nroot = Path(sys.argv[-1]).parent\n' + body, encoding='utf-8')
        path.chmod(0o700)
        return str(path)

    def test_process_completion(self):
        exe = self.fake('for i in range(3):\n p = root / f"traffic_{i}.pcapng"\n p.write_bytes(b"fixture")\n print(p, flush=True)\n')
        directory, manifest = collect(self.root, 'enp0s3', 30, 10000, 3, exe)
        self.assertEqual(manifest['status'], 'complete')
        self.assertEqual(len(manifest['captures']), 3)
        self.assertTrue((directory / 'capture_manifest.json').exists())

    def test_unannounced_capture_preserved(self):
        exe = self.fake('(root / "partial.pcapng").write_bytes(b"partial")\n')
        directory, manifest = collect(self.root, 'enp0s3', 30, 10000, 3, exe)
        self.assertEqual(manifest['status'], 'incomplete')
        self.assertEqual(manifest['captures'], [])
        self.assertEqual(manifest['unregistered_files'], ['partial.pcapng'])
        self.assertTrue((directory / 'partial.pcapng').exists())

    def test_process_failure(self):
        exe = self.fake('sys.exit(1)\n')
        _, manifest = collect(self.root, 'enp0s3', 30, 10000, 3, exe)
        self.assertEqual(manifest['status'], 'incomplete')
        self.assertEqual(manifest['dumpcap_exit_code'], 1)

    def test_low_disk_space(self):
        with patch('network_collector.shutil.disk_usage', return_value=type('Disk', (), {'free': 0})()):
            with self.assertRaisesRegex(RuntimeError, 'Insufficient'):
                collect(self.root, 'enp0s3', 30, 10000, 3, self.fake(''))


if __name__ == '__main__':
    unittest.main()
