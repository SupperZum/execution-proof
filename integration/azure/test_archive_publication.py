"""Recovery starts at a complete Azure submission, without a new execution."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import base64
from importlib import import_module
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import archive_delivery as delivery
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from collector import DOMAIN, digest, encode

sender = import_module("archive-sender")


class Publication(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.folder = self.root / "example.outbox"
        self.folder.mkdir(mode=0o700)
        self.attempt = "attempt-1"
        self.trust = encode({"hardware": {"vm": {"vm_id": "vm-1"}}})
        self.scope = dict(job="example", uid="uid-1", manifest_sha256="e"*64,
                          trust_sha384=digest(self.trust))
        self.signer = Ed25519PrivateKey.generate()
        key = self.root / "collector.pem"
        key.write_bytes(self.signer.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        self.cfg = dict(outbox=str(self.folder), publication=self.scope, public_key=str(key))
        self.intent = {"statement": {"attempt_id": self.attempt, "selected_manifest_sha256": "e"*64}}
        self.pack = encode(dict(profile=delivery.PROFILE, signed_intent=self.intent,
                                execution={"record": {"event_id": "2"*64}})) + b"\n"
        self.challenge = encode(dict(profile=delivery.PROFILE, attempt_id=self.attempt,
                                     signed_intent=self.intent, expected={}, record_sha384="1"*96))
        self.queue = delivery.Outbox(self.folder)

    def publish(self, pack=None):
        return delivery.publish(self.cfg, pack or self.pack, self.trust, self.challenge)

    def rows(self):
        with closing(self.queue.connect()) as db:
            return db.execute("SELECT attempt,pack,trust,challenge,ack FROM deliveries").fetchall()

    def receipt(self, **changes):
        statement = dict(version=1, purpose="execution-proof.collector.receipt", attempt_id=self.attempt,
                         event_id="2"*64, record_sha384="1"*96, pack_sha384=digest(self.pack),
                         trust_sha384=digest(self.trust), challenge_sha384=digest(self.challenge),
                         verdict_sha384="3"*96)
        statement.update(changes)
        return dict(statement=statement, signature=base64.b64encode(
            self.signer.sign(DOMAIN + encode(statement))).decode())

    def test_restart_before_enqueue_and_after_commit(self):
        self.publish()
        self.assertEqual(self.rows(), [])
        self.assertFalse(sender.drained(self.cfg))
        with ThreadPoolExecutor(4) as workers:
            jobs = [workers.submit(delivery.recover, self.cfg, delivery.Outbox(self.folder)) for _ in range(4)]
            self.assertEqual([job.result() for job in jobs], [self.attempt]*4)
        self.assertEqual(self.rows(), [(self.attempt, self.pack, self.trust, self.challenge, None)])
        receipt = self.receipt()
        with patch("outbox.submit", return_value=receipt) as send:
            self.assertEqual(self.queue.flush(None, None), 0)
            self.publish()
            self.assertTrue(sender.drained(self.cfg))
            self.assertEqual(self.queue.flush(None, None), 0)
            self.assertEqual(send.call_count, 1)
        self.assertEqual(self.rows(), [(self.attempt, None, None, None, encode(receipt))])
        with self.assertRaises(ValueError):
            self.publish(self.pack + b" ")

    def test_export_does_not_publish_without_verified_context(self):
        root = self.root / "example"
        root.mkdir(mode=0o700)
        self.cfg["origin"] = str(root)
        delivery.write_once(root, "pack.json", self.pack)
        self.assertIsNone(delivery.recover(self.cfg, self.queue))
        self.assertFalse(sender.drained(self.cfg))
        with self.assertRaises(ValueError):
            delivery.write_once(root, "pack.json", self.pack+b" ")
        delivery.checkpoint(self.cfg, root, self.pack, self.trust, self.challenge)
        with self.assertRaises(ValueError):
            delivery.recover(dict(self.cfg,origin=str(self.root)), self.queue)
        (root/"pack.json").write_bytes(self.pack+b" ")
        with self.assertRaises(ValueError):
            delivery.recover(self.cfg, self.queue)
        self.assertEqual(self.rows(),[])
        (root/"pack.json").write_bytes(self.pack)
        self.assertEqual(delivery.recover(self.cfg, self.queue),self.attempt)
        self.assertEqual(self.rows(),[(self.attempt,self.pack,self.trust,self.challenge,None)])

    def test_restart_rechecks_persisted_ack_before_drain_or_relay(self):
        self.publish()
        delivery.recover(self.cfg, self.queue)
        with patch("outbox.submit", return_value=self.receipt()):
            self.assertEqual(self.queue.flush(None, None), 0)
        self.assertTrue(sender.drained(self.cfg))
        invalid = dict(self.receipt(), signature="A"*86+"==")
        for bad in (invalid, self.receipt(attempt_id="attempt-2"), self.receipt(pack_sha384="0"*96),
                    self.receipt(event_id="0"*64), self.receipt(trust_sha384="0"*96),
                    self.receipt(record_sha384="0"*96), self.receipt(challenge_sha384="0"*96)):
            with closing(self.queue.connect()) as db, db:
                db.execute("UPDATE deliveries SET ack=?", (encode(bad),))
            with self.subTest(receipt=bad["statement"]), self.assertRaises((ValueError, InvalidSignature)):
                sender.drained(self.cfg)
            with self.assertRaises((ValueError, InvalidSignature)):
                delivery.recover(self.cfg, delivery.Outbox(self.folder))

    def test_orphan_ack_is_not_an_empty_outbox(self):
        self.assertTrue(sender.drained(self.cfg))
        with closing(self.queue.connect()) as db, db:
            db.execute("INSERT INTO deliveries VALUES (?,NULL,NULL,NULL,?,?,?,?)",
                       (self.attempt, digest(self.pack), digest(self.trust), digest(self.challenge),
                        encode(self.receipt())))
        self.assertFalse(sender.drained(self.cfg))

    def test_partial_write_does_not_reach_queue(self):
        with patch("archive_delivery.os.fsync", side_effect=OSError("no space")):
            with self.assertRaises(OSError):
                self.publish()
        partial = self.folder / ".publishing-crashed"
        partial.mkdir(mode=0o700)
        (partial / "pack.json").write_bytes(self.pack)
        self.assertIsNone(delivery.recover(self.cfg, self.queue))
        self.assertFalse(sender.drained(self.cfg))
        self.assertEqual(self.rows(), [])

    def test_damaged_bundle_is_never_enqueued(self):
        self.publish()
        root = self.folder / "published"
        for name in ("pack", "trust", "challenge", "manifest"):
            path = root / (name + ".json")
            raw = path.read_bytes()
            with self.subTest(name=name):
                path.write_bytes(raw + b" ")
                with self.assertRaises(ValueError):
                    delivery.recover(self.cfg, self.queue)
                path.unlink()
                with self.assertRaises(ValueError):
                    delivery.recover(self.cfg, self.queue)
                other = self.root / name
                other.write_bytes(raw)
                path.symlink_to(other)
                with self.assertRaises(ValueError):
                    delivery.recover(self.cfg, self.queue)
                path.unlink()
                path.write_bytes(raw)
        self.assertEqual(self.rows(), [])

    def test_foreign_inputs(self):
        self.publish()
        for key in self.scope:
            with self.subTest(scope=key):
                cfg = dict(self.cfg, publication={**self.scope, key: "other"})
                with self.assertRaises(ValueError):
                    delivery.recover(cfg, self.queue)
        with self.assertRaises(ValueError):
            self.publish(self.pack.replace(b"attempt-1", b"attempt-2"))
        self.assertEqual(self.rows(), [])

    def test_different_pending_queue_and_publication(self):
        self.publish()
        delivery.recover(self.cfg, self.queue)
        with closing(self.queue.connect()) as db, db:
            db.execute("UPDATE deliveries SET pack=?", (b"unrelated",))
        with self.assertRaisesRegex(ValueError, "damaged"):
            delivery.recover(self.cfg, self.queue)
        self.assertFalse(sender.drained(self.cfg))
        with closing(self.queue.connect()) as db, db:
            db.execute("INSERT INTO deliveries SELECT 'other',pack,trust,challenge,pack_hash,trust_hash,"
                       "challenge_hash,ack FROM deliveries")
        with self.assertRaisesRegex(ValueError, "foreign"):
            delivery.recover(self.cfg, self.queue)
