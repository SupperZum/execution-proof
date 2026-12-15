"""A remote stateless scheduler has no persistent state or authority over the lease."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
from pathlib import Path
import tempfile
from threading import Thread
import unittest
from cryptography.hazmat.primitives.serialization import Encoding

from aks_queue import LaunchQueue, checksum, encode
from aks_scheduler import Scheduler, reservation
from aks_submission import RemoteQueue, issue, listener
from aks_worker import Worker
from test_aks_scheduler import Api, fixture, uid
from test_tls_api import issue as cert


class IssueOnce(unittest.TestCase):
    def setUp(self):
        self.root = root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.policy, _ = fixture(1000)
        self.api = Api(self.policy, 1000)
        self.uid = self.api.pod["metadata"]["uid"]
        self.request = reservation(self.policy, "app", self.uid, 1000)
        self.now = 1003
        self.queue = LaunchQueue(root, checksum(self.policy))
        self.worker = Worker(self.api, self.policy, self.queue, None, lambda: self.now)

    def test_worker_independently_checks_the_uid_time_admission_and_lease(self):
        for changed in (
            dict(uid=uid()),
            dict(created=1001),
            dict(image="foreign"),
            dict(node={}),
            dict(expires=2000),
        ):
            with self.assertRaises(ValueError):
                issue(self.worker, dict(self.request, **changed))
        self.api.pod["spec"]["hostNetwork"] = True
        with self.assertRaises(ValueError):
            issue(self.worker, self.request)
        self.assertIsNone(self.queue.get(self.uid))
        self.api.pod["spec"].pop("hostNetwork")
        with ThreadPoolExecutor(3) as pool:
            calls = list(pool.map(lambda _: issue(self.worker, self.request), range(6)))
        self.assertTrue(all(value == calls[0] for value in calls))
        self.assertEqual(calls[0]["issued"], 1003)
        self.now = 1299
        self.assertEqual(issue(self.worker, self.request), calls[0])
        self.now = 1300
        with self.assertRaises(ValueError):
            issue(self.worker, self.request)
        self.assertEqual(self.queue.get(self.uid)["ticket"], calls[0])

    def test_authenticated_replay_after_lost_submission_response(self):
        root = self.root
        ca = cert(root, "ca")

        def fingerprint(name):
            return sha256(cert(root, name, ca)[0].public_bytes(Encoding.DER)).hexdigest()

        owner = fingerprint("server")
        watcher = fingerprint("scheduler")
        fingerprint("foreign")
        srv = listener(
            self.worker,
            dict(
                cert=str(root / "server.crt"),
                key=str(root / "server.key"),
                ca=str(root / "ca.crt"),
                host="127.0.0.1",
                port=0,
                peer_der_sha256=watcher,
            ),
        )
        self.addCleanup(srv.server_close)
        thread = Thread(target=srv.serve_forever, args=(0.02,))
        thread.start()
        self.addCleanup(thread.join, 3)
        self.addCleanup(srv.shutdown)

        def remote(name, pin=owner):
            data = dict(
                url="https://127.0.0.1:" + str(srv.server_port),
                ca=str(root / "ca.crt"),
                cert=str(root / (name + ".crt")),
                key=str(root / (name + ".key")),
            )
            path = root / "endpoint.json"
            path.write_bytes(encode(data))
            return RemoteQueue(
                self.policy,
                dict(endpoint=str(path), endpoint_sha384=checksum(data), peer_der_sha256=pin),
                clock=lambda: self.now,
            )

        for wrong in (remote("foreign"), remote("scheduler", "d" * 64)):
            with self.assertRaises(ValueError):
                wrong.issue_once(self.request, 1000, 1300)
        self.assertIsNone(self.queue.get(self.uid))
        with closing(remote("scheduler").endpoint.connection()) as conn:
            conn.request("POST", "/v1/azure/reservations", encode(self.request))
            self.assertEqual(conn.getresponse().status, 200)
            # The submitting process terminates without durably saving the reply.
        self.now = 1100
        scheduler = Scheduler(self.api, self.policy, remote("scheduler"), clock=lambda: self.now)
        retried = scheduler.enqueue(self.api.pod)
        self.assertEqual(retried["issued"], 1003)
        self.assertEqual(retried, self.queue.get(self.uid)["ticket"])
        self.assertEqual(self.api.writes, [])
