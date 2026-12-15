"""A definitive loss and an archive must compete for one immutable decision."""

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
from threading import Barrier
import unittest
from unittest.mock import Mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from journal_collector import Conflict, JournalStore, PROFILE, digest, encode
from test_authority_service import ImmutableObjects


class Outcomes(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.key = Ed25519PrivateKey.generate()
        self.objects = ImmutableObjects()
        self.attempt = "az-" + "b" * 32
        self.prefix = digest(self.attempt.encode()) + "/"
        intent = {"statement": {"attempt_id": self.attempt}}
        self.pack = encode(
            dict(profile=PROFILE, signed_intent=intent, execution={"record": {"event_id": "e" * 64}})
        )
        self.trust = encode(dict(hardware={"vm": {"vm_id": "vm"}}))
        self.challenge = encode(
            dict(
                profile=PROFILE,
                attempt_id=self.attempt,
                signed_intent=intent,
                expected={},
                record_sha384="f" * 96,
            )
        )
        self.verify = Mock(
            return_value=dict(
                profile=PROFILE,
                attempt_id=self.attempt,
                status="verified_exec",
                version=2,
                identity_scope="authorized_workload_attempt",
                event_id="e" * 64,
                record_sha384="f" * 96,
                claim="exec_committed",
            )
        )
        self.store().bind_signer(self.key)
        self.store().register(self.trust, self.challenge)

    def store(self):
        return JournalStore(self.objects, self.root)

    def status(self):
        return json.loads(self.store().fetch(self.attempt, None))

    def lose(self):
        self.store().mark_missing(self.attempt, "export_lost")

    def archive(self):
        return self.store().submit(self.attempt, self.pack, self.verify, self.key)

    def test_only_a_definitive_loss_is_terminal(self):
        for reason in (None, "timeout", "sender_offline", "unknown"):
            with self.assertRaises(ValueError):
                self.store().mark_missing(self.attempt, reason)
            self.assertEqual(self.status()["delivery"], "pending")
        self.lose()
        self.lose()
        self.assertEqual(
            self.status(), dict(attempt_id=self.attempt, delivery="unproven", reason="export_lost")
        )
        with self.assertRaises(Conflict):
            self.archive()
        self.verify.assert_not_called()
        for key in ("pack", "verdict", "receipt"):
            self.assertIsNone(self.store().fetch(self.attempt, key))

    def test_confirmed_archive_cannot_be_marked_lost(self):
        original = self.archive()
        with self.assertRaises(Conflict):
            self.lose()
        self.assertEqual(self.archive(), original)
        self.assertEqual(self.status()["delivery"], "archived")
        self.assertEqual(self.verify.call_count, 1)

    def test_old_definitive_loss_is_honored_on_restart(self):
        self.objects.request(self.prefix + "loss", encode("export_lost"))
        with self.assertRaises(Conflict):
            self.archive()
        self.assertEqual(self.status()["reason"], "export_lost")

    def test_racing_decisions_have_one_winner(self):
        barrier = Barrier(2, timeout=10)
        put = self.objects.request

        def compete(slot, data=None):
            if data is not None and slot.endswith(("/archive", "/loss")):
                barrier.wait()
            return put(slot, data)

        self.objects.request = compete

        def decide(operation):
            try:
                operation()
                return True
            except Conflict:
                return False

        with ThreadPoolExecutor(2) as workers:
            archived, lost = workers.map(decide, (self.archive, self.lose))
        self.assertNotEqual(archived, lost)
        self.objects.request = put
        self.assertEqual(self.status()["delivery"], "archived" if archived else "unproven")
        self.assertEqual(self.store().fetch(self.attempt, "receipt") is not None, archived)
        self.assertEqual(self.store().fetch(self.attempt, "pack") is not None, archived)
        self.assertEqual(len(self.objects.slots), 3)
