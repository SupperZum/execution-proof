"""Exercise reconciliation across real client and transport-owner process deaths."""
from contextlib import closing
import multiprocessing
import os
import socket
from unittest.mock import patch
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest

from pod_session import reconcile, serve


def observe(config, out, result):
    result.put(reconcile(config, out, verify=lambda _: None))


def transport(config, out):
    def execute(_, destination):
        destination.mkdir()
        with (destination / "starts").open("a") as log:
            log.write("started\n")
        while not (destination / "release").is_file():
            time.sleep(0.02)
        return {"status": "exec_committed", "private_control_closed": True, "attempt_id": "fixture"}
    serve(config, out, execute)


class PodSessionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.out = root / "attempt"
        self.db = root / "session.sqlite"
        self.config = {"pod": {"session_database": str(self.db), "selection": {"uid": "uid-a"}}}
        self.ctx = multiprocessing.get_context("fork")
        self.queue = self.ctx.Queue()
        self.addCleanup(self.queue.close)
        # systemd starts the session worker first and waits for Type=notify.
        endpoint = str(root / "notify")
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as listener:
            listener.settimeout(5)
            listener.bind(endpoint)
            with patch.dict(os.environ, NOTIFY_SOCKET=endpoint):
                self.worker = self.start(transport, self.config, self.out)
                self.assertEqual(listener.recv(128), b"READY=1")
                with self.assertRaises(BlockingIOError):
                    serve(self.config, self.out, lambda *_: self.fail("second worker"))
                self.client = self.start(observe, self.config, self.out, self.queue)
                self.assertEqual(listener.recv(128), b"READY=1")
                with closing(sqlite3.connect(self.db)) as db:
                    self.assertIn(db.execute("SELECT state FROM session").fetchone()[0],
                                  ("requested", "running"))
        deadline = time.monotonic() + 5
        while not (self.out / "starts").exists():
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.02)

    def start(self, fn, *args):
        p = self.ctx.Process(target=fn, args=args)
        p.start()
        def finish():
            if p.is_alive():
                p.kill()
            p.join(3)
            p.close()
        self.addCleanup(finish)
        return p

    def test_controller_rejoins_the_same_live_worker(self):
        self.client.kill()
        self.client.join(3)
        foreign = {"pod": {**self.config["pod"], "selection": {"uid": "uid-b"}}}
        with self.assertRaisesRegex(RuntimeError, "another job"):
            reconcile(foreign, self.out, verify=lambda _: None)
        replacement = self.start(observe, self.config, self.out, self.queue)
        (self.out / "release").touch()
        result = self.queue.get(timeout=5)
        replacement.join(3)
        self.worker.join(3)
        self.assertEqual((self.worker.exitcode, replacement.exitcode), (0, 0))
        self.assertEqual(result["attempt_id"], "fixture")
        self.assertEqual(result, reconcile(self.config, self.out, verify=lambda _: None))
        self.assertEqual((self.out / "starts").read_text(), "started\n")

    def test_transport_loss_requires_another_attempt(self):
        self.client.kill()
        self.client.join(3)
        self.worker.kill()
        self.worker.join(3)
        with self.assertRaisesRegex(RuntimeError, "cannot be reopened"):
            serve(self.config, self.out, lambda *_: self.fail("started twice"))
        with self.assertRaisesRegex(RuntimeError, "lost or failed"):
            reconcile(self.config, self.out, verify=lambda _: None)
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT state,result FROM session").fetchone(), ("lost", None))
