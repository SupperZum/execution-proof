from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
from threading import Lock
import unittest

from authority_service import Authority, Conflict, encode


class ImmutableObjects:
    def __init__(self):
        self.slots = {}
        self.lock = Lock()

    def request(self, slot, data=None):
        with self.lock:
            if data is not None:
                self.slots.setdefault(slot, data)
            return self.slots.get(slot)


class FixtureAuthority(Authority):
    def transition(self, operation, inputs, parent):
        from uuid import uuid4
        return {"challenge":str(uuid4())}, encode(inputs)


class FencingTest(unittest.TestCase):
    def test_concurrent_signers_restart_and_old_local_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            intent={"statement":{"authority":"a","tenant":"t","attempt_id":"x"}}
            for name, value in (("intent",intent),("policy",{"revision":1})):
                (root/name).write_bytes(encode(value))
            config={"intent":root/"intent","policy":root/"policy"}
            journal=ImmutableObjects()
            def open_service():
                return FixtureAuthority(config,journal)
            old=open_service()
            with ThreadPoolExecutor(max_workers=4) as workers:
                results=list(workers.map(lambda _:open_service().execute("begin",[intent]),range(8)))
            self.assertTrue(all(r==results[0] for r in results))
            with self.assertRaises(Conflict):
                old.execute("accept-encrypted",["x",{},{}])
            open_service().execute("issue-launch", [])
            auth=open_service().execute("authorize-key-release",["x",{"bound":1}])
            self.assertEqual(old.execute("authorize-key-release",["x",{"bound":1}]),auth)
            with self.assertRaises(Conflict):
                old.execute("authorize-key-release",["x",{"bound":2}])
            open_service().execute("admit", ["0" * 64])
            open_service().execute("accept-encrypted",["x",{},{}])
            self.assertEqual(len(journal.slots),5)
            (root/"policy").write_bytes(encode({"revision":2}))
            with self.assertRaises(Conflict):
                open_service().execute("begin",[intent])

    def test_verifier_scope_is_recovered_from_authority_decisions(self):
        import json
        from hashlib import sha384
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            intent = {"statement": {"authority": "a", "tenant": "t", "attempt_id": "x"}}
            (root / "intent").write_bytes(encode(intent))
            (root / "policy").write_bytes(encode({"revision": 1}))
            cfg = {"policy": root / "policy", "intent": root / "intent"}
            journal = ImmutableObjects()
            service = Authority(cfg, journal)
            with self.assertRaises(Conflict):
                service.execution_expectations("x")
            window = {"not_before": 3, "expires": 12}
            admission = {"statement": {"grant_sha384": "grant", "context_sha384": "context"}}
            responses = {"issue-launch": {"launch": {"container_id": "cid", "challenge": {"statement": {"validity": window}}}},
                         "admit": {"signed_authorization": list(encode(admission))},
                         "accept-encrypted": {"statement": {"appraised_at": 5}}}
            for action, result in responses.items():
                journal.request(action, encode({"response": result, "intent": intent,
                                                "policy": sha384(service.policy).hexdigest()}))
            with patch("authority_service.time.time", return_value=12), self.assertRaises(Conflict):
                service.execution_expectations("x")
            with patch("authority_service.time.time", return_value=8):
                expected = service.execution_expectations("x")
            self.assertEqual(expected, {"appraisal_at": 8, "container_id": "cid",
                                        "grant_sha384": "grant", "admission_context_sha384": "context"})
            self.assertEqual(Authority(cfg, journal).execution_expectations("x"), expected)
            with self.assertRaises(Conflict):
                service.execution_expectations("another")
