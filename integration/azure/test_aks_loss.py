from contextlib import closing
from copy import deepcopy
import fcntl
import json
from pathlib import Path
import tempfile
from threading import Thread
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from aks_loss import client, decide, observation
from aks_queue import checksum, encode
from archive_delivery import Outbox, digest
from caa_binding import _attempt_id
from journal_collector import JournalStore, PROFILE
from pod_session import connect, identity
from test_aks_lifecycle import retirement
from test_aks_scheduler import fixture, observed_vm, uid
from test_authority_service import ImmutableObjects
from test_tls_api import issue
from tls_api import service


class Loss(unittest.TestCase):
    def setUp(self):
        base = self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        policy, _ = fixture(1000)
        p = dict(name="app", uid=uid(), sandbox_id="a" * 64, manifest_sha256="b" * 64, namespace="jobs")
        ticket = dict(request=p, expires=1300)
        arm = observed_vm(policy, ticket, p["sandbox_id"], 1002)["arm"]
        job = "aks-" + "f" * 28
        binding = dict(pod=p, job_id=job, caa={k: arm[k] for k in ("vm_id", "resource_id", "sandbox")})
        binding["caa"]["sandbox_id"] = binding["caa"].pop("sandbox")
        attempt = self.attempt = _attempt_id(b"qlad.azure-snp.pod-attempt.v1", binding)
        binding["attempt_id"] = attempt
        intent = {"statement": {"attempt_id": attempt, "selected_manifest_sha256": p["manifest_sha256"]}}
        trust = encode(dict(hardware=dict(vm=dict(vm_id=arm["vm_id"], resource_id=arm["resource_id"]))))
        challenge = encode(
            dict(profile=PROFILE, attempt_id=attempt, signed_intent=intent, expected={}, record_sha384="c" * 96)
        )
        out = self.out = base / job
        queue = self.queue = base / (job + ".outbox")
        out.mkdir(mode=0o700)
        queue.mkdir(mode=0o700)
        self.box = Outbox(queue)
        (out / "pod-binding.json").write_bytes(encode(binding))
        (out / "intent.json").write_bytes(encode(intent))
        session = self.session = base / (job + ".session.sqlite")
        self.lock = base / (session.name + ".lock")
        self.lock.touch()
        ctrl = self.ctrl = dict(
            archive=dict(origin=str(out), outbox=str(queue), publication=dict(job=job)),
            pod=dict(initial_observation=arm, selection=p, session_database=str(session), job_id=job),
        )
        owner = identity(ctrl, out)
        with closing(connect(session)) as db, db:
            db.execute("INSERT INTO session VALUES(1,?,'lost',NULL)", (owner,))
        self.evidence = dict(
            binding=binding,
            arm=arm,
            session_sha384=owner,
            scope=policy["scope"],
            intent=intent,
            trust_sha384=digest(trust),
            challenge_sha384=digest(challenge),
            retirement=retirement(p["uid"], arm["resource_id"], arm["vm_id"], 1010),
        )
        self.evidence["controller"] = observation(ctrl, self.evidence, 1015)
        self.store = JournalStore(ImmutableObjects(), base)
        self.key = Ed25519PrivateKey.generate()
        self.store.bind_signer(self.key)
        self.store.register(trust, challenge)
        ca = issue(base, "ca")
        issue(base, "server", ca)
        roles = {}
        for role in ("reader", "recovery", "sender"):
            cert, _ = issue(base, role, ca)
            roles[cert.fingerprint(hashes.SHA256()).hex()] = {"roles": [role], "attempts": [attempt]}
        tls = base / "tls.json"
        tls.write_bytes(
            encode(
                dict(
                    host="127.0.0.1",
                    port=0,
                    cert=str(base / "server.crt"),
                    key=str(base / "server.key"),
                    client_ca=str(base / "ca.crt"),
                    clients=roles,
                )
            )
        )
        server = service(tls, self.store, self.key, None)
        self.addCleanup(server.server_close)
        thread = Thread(target=server.serve_forever, args=(0.02,))
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)
        for role in ("reader", "recovery", "sender"):
            config = base / (role + ".json")
            config.write_bytes(
                encode(
                    dict(
                        url="https://127.0.0.1:" + str(server.server_port),
                        ca=str(base / "ca.crt"),
                        cert=str(base / (role + ".crt")),
                        key=str(base / (role + ".key")),
                    )
                )
            )
            self.evidence[role + "_spki"] = client(config)[1]

    def apply(self, other=None, role="recovery", pin=None):
        ctx = other or self.evidence
        return decide(ctx, pin or checksum(ctx), self.base / "reader.json", self.base / (role + ".json"), 1020)

    def test_only_retired_empty_case_can_become_unproven(self):
        for k, v in (("vm_get", [403, "Forbidden"]), ("vm_id", uid()), ("exact_events", [])):
            other = deepcopy(self.evidence)
            other["retirement"][k] = v
            with self.assertRaises(ValueError):
                self.apply(other)
        for k, v in (
            ("state", "running"),
            ("checked_at", 1000),
            ("session_sha384", "1" * 96),
            ("empty", False),
        ):
            other = deepcopy(self.evidence)
            other["controller"][k] = v
            with self.assertRaises(ValueError):
                self.apply(other)
        for key in ("trust_sha384", "challenge_sha384"):
            with self.assertRaises(ValueError):
                self.apply(dict(self.evidence, **{key: "a" * 96}))
        with self.assertRaises(ValueError):
            self.apply(pin="1" * 96)
        with self.assertRaises(ValueError):
            self.apply(role="reader")
        with self.assertRaises(ValueError):
            self.apply(dict(self.evidence, recovery_spki=self.evidence["sender_spki"]), role="sender")
        self.assertEqual(json.loads(self.store.fetch(self.attempt, None))["delivery"], "pending")
        self.assertEqual(self.apply(), dict(attempt_id=self.attempt, delivery="unproven", reason="export_lost"))
        self.assertEqual(self.apply()["delivery"], "unproven")

    def test_unknown_registration_is_not_a_terminal_loss(self):
        self.store.journal = ImmutableObjects()
        with self.assertRaisesRegex(ValueError, "unconfirmed collector"):
            self.apply()
        self.assertIsNone(self.store.fetch(self.attempt, None))

    def test_unfinished_publication_or_session_forbids_loss(self):
        def probe():
            return observation(self.ctrl, self.evidence, 1015)

        with self.lock.open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                probe()
        for path in (
            self.out / "pack.json",
            self.out / "archive-ack.json",
            self.out / "archive-ready.json",
            self.queue / "published",
            self.queue / ".publishing-original",
        ):
            path.touch()
            with self.assertRaises(ValueError):
                probe()
            path.unlink()
        with closing(connect(self.session)) as db, db:
            db.execute("UPDATE session SET state='running'")
        with self.assertRaises(ValueError):
            probe()
        with closing(connect(self.session)) as db, db:
            db.execute("UPDATE session SET state='failed'")
        self.assertEqual(probe()["state"], "failed")
        with closing(self.box.connect()) as db, db:
            db.execute(
                "INSERT INTO deliveries VALUES (?,?,?,?,?,?,?,NULL)",
                (self.attempt, b"x", b"y", b"z", "x", "y", "z"),
            )
        with self.assertRaises(ValueError):
            probe()
