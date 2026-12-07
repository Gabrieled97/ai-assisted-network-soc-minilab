# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from evidence_manager import prepare, digest


def sha(data):
    return hashlib.sha256(data).hexdigest()


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.session = self.root / 'session'
        self.session.mkdir()
        self.logs = self.root / 'ssh'
        self.logs.mkdir()
        self.out = self.root / 'out'
        self.cap = {'schema_version':'1.0', 'status':'complete', 'dumpcap_exit_code':0,
                    'unregistered_files':[], 'max_files':2, 'interface':'enp0s3',
                    'started_utc':'2026-12-04T12:00:00+00:00', 'finished_utc':'2026-12-04T12:01:00+00:00',
                    'captures':[]}
        for i, data in enumerate((b'fixture-one', b'fixture-two')):
            name = f'traffic_{i}.pcapng'
            (self.session / name).write_bytes(data)
            self.cap['captures'].append({'file':name, 'bytes':len(data), 'sha256':sha(data)})
        self.log_data = b'first\nsecond\n'
        h = sha(self.log_data)
        self.log_name = f'auth_1_2_0_{len(self.log_data)}_{h}.log'
        (self.logs / self.log_name).write_bytes(self.log_data)
        self.ssh = {'schema_version':'1.0', 'source':'/var/log/auth.log', 'cursor':{'offset':len(self.log_data)},
                    'chunks':[{'file':self.log_name,'bytes':len(self.log_data),'lines':2,'sha256':h,
                               'source_device':1,'source_inode':2,'start_offset':0,'end_offset':len(self.log_data)}]}
        self.save()
        self.merge = patch('evidence_manager.merge', side_effect=self.fake_merge).start()
        self.addCleanup(patch.stopall)

    def save(self):
        (self.session / 'capture_manifest.json').write_text(json.dumps(self.cap))
        (self.logs / 'ssh_manifest.json').write_text(json.dumps(self.ssh))

    def fake_merge(self, paths, target, executable):
        target.write_bytes(b''.join(p.read_bytes() for p in paths))
        return ''

    def run_batch(self, ssh=True):
        return prepare([self.session], self.logs if ssh else None, self.out)

    def assert_no_batch(self):
        self.assertFalse(self.out.exists() and any(self.out.iterdir()))

    def test_batch_and_provenance(self):
        path, m = self.run_batch()
        raw = path / 'raw'
        self.assertEqual(set(p.name for p in raw.iterdir()), {'traffic_merged.pcapng', self.log_name})
        self.assertEqual((raw / self.log_name).read_bytes(), self.log_data)
        self.assertEqual(digest(raw / 'traffic_merged.pcapng'), m['merged_capture']['sha256'])
        self.assertEqual(len(m['captures']), 2)
        self.assertEqual(len(m['ssh_chunks']), 1)
        self.assertFalse(m['temporal_alignment_validated'])
        self.assertEqual(json.loads((path / 'evidence_manifest.json').read_text()), m)
        self.assertEqual((self.session / 'traffic_0.pcapng').read_bytes(), b'fixture-one')

    def test_optional_ssh(self):
        path, m = self.run_batch(False)
        self.assertEqual(m['ssh_chunks'], [])
        self.assertEqual(len(list((path / 'raw').iterdir())), 1)

    def test_tampered_capture(self):
        (self.session / 'traffic_0.pcapng').write_bytes(b'changed-one')
        with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
            self.run_batch()
        self.assert_no_batch()
        self.merge.assert_not_called()

    def test_tampered_log(self):
        (self.logs / self.log_name).write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
            self.run_batch()
        self.assert_no_batch()

    def test_running_session_rejected(self):
        self.cap['status'] = 'running'
        self.save()
        with self.assertRaisesRegex(ValueError, 'not complete'):
            self.run_batch()
        self.assert_no_batch()

    def test_unregistered_capture(self):
        (self.session / 'extra.pcapng').write_bytes(b'extra')
        with self.assertRaisesRegex(ValueError, 'Unregistered'):
            self.run_batch()

    def test_path_traversal(self):
        self.cap['captures'][0]['file'] = '../other.pcapng'
        self.save()
        with self.assertRaisesRegex(ValueError, 'Unsafe'):
            self.run_batch()

    def test_duplicate_session(self):
        with self.assertRaisesRegex(ValueError, 'Duplicate session'):
            prepare([self.session, self.session], self.logs, self.out)

    def test_invalid_log_line_count(self):
        self.ssh['chunks'][0]['lines'] = 3
        self.save()
        with self.assertRaisesRegex(ValueError, 'line count'):
            self.run_batch()
        self.assert_no_batch()

    def test_merge_failure_not_published(self):
        self.merge.side_effect = RuntimeError('simulated merge failure')
        with self.assertRaisesRegex(RuntimeError, 'merge failure'):
            self.run_batch()
        self.assert_no_batch()

    def test_batches_do_not_overwrite(self):
        first, _ = self.run_batch()
        second, _ = self.run_batch()
        self.assertNotEqual(first, second)
        self.assertTrue(first.exists())


if __name__ == '__main__':
    unittest.main()
