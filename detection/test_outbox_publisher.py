# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from alert_outbox import stage
from outbox_publisher import publish_queue
from test_alert_deduplicator import alert


class PublisherTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = self.root / 'state'
        self.exchange = self.root / 'exchange'
        self.exchange.mkdir()
        a = alert()
        self.source = self.root / 'triage.json'
        self.source.write_text(json.dumps({'schema_version':'1.0','alerts':[a],
            'allowed_evidence_ids':[e['evidence_id'] for e in a['evidence']]}),encoding='utf-8')
        result = stage(self.source, self.state)
        self.name = result['outbox_sha256'] + '.json'
        self.queued = self.state / 'outbox' / self.name
        self.destination = self.exchange / 'inbox' / self.name

    def run_queue(self):
        return publish_queue(self.state,self.exchange)

    def test_publish_exact_bytes_and_replay(self):
        self.assertEqual(self.run_queue()['counts']['published'],1)
        self.assertEqual(self.destination.read_bytes(),self.queued.read_bytes())
        self.assertEqual(self.run_queue()['counts']['already_present'],1)
        self.assertEqual(len(list(self.destination.parent.glob('*.json'))),1)

    def test_missing_export(self):
        self.queued.unlink()
        with self.assertRaises(ValueError): self.run_queue()
        self.assertFalse(self.destination.exists())

    def test_tampered_export(self):
        self.queued.write_bytes(b'changed')
        with self.assertRaises(ValueError): self.run_queue()
        self.assertFalse(self.destination.exists())

    def test_uncommitted_file(self):
        (self.queued.parent / ('a'*64+'.json')).write_bytes(self.queued.read_bytes())
        with self.assertRaises(ValueError): self.run_queue()
        self.assertFalse(self.destination.exists())

    def test_corrupt_database_payload(self):
        with sqlite3.connect(self.state/'history.sqlite3') as db:
            db.execute('UPDATE outbox SET payload=?',(b'changed',))
        with self.assertRaises(ValueError): self.run_queue()
        self.assertFalse(self.destination.exists())

    def test_existing_destination_mismatch(self):
        self.destination.parent.mkdir()
        self.destination.write_bytes(b'changed')
        with self.assertRaises(ValueError): self.run_queue()
        self.assertEqual(self.destination.read_bytes(),b'changed')

    def test_missing_exchange(self):
        self.exchange.rmdir()
        with self.assertRaises(OSError): self.run_queue()
        self.assertFalse(self.exchange.exists())

    def test_retry_after_write_failure(self):
        with patch('outbox_publisher.atomic_bytes', side_effect=OSError('simulated')):
            with self.assertRaises(OSError): self.run_queue()
        self.assertEqual(self.run_queue()['counts']['published'],1)

    def test_empty_queue(self):
        other = self.root / 'empty'
        self.source.write_text(json.dumps({'schema_version':'1.0','alerts':[],'allowed_evidence_ids':[]}),encoding='utf-8')
        stage(self.source, other)
        self.assertEqual(publish_queue(other,self.exchange)['counts']['queued_payloads'],0)

    def test_symlink_export(self):
        raw = self.queued.read_bytes()
        self.queued.unlink()
        alternate = self.root / 'alternate'
        alternate.write_bytes(raw)
        self.queued.symlink_to(alternate)
        with self.assertRaises(ValueError): self.run_queue()
        self.assertFalse(self.destination.exists())

if __name__ == '__main__': unittest.main()
