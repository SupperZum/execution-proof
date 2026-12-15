import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from aks_agent import RoleAgent
from aks_programs import immutable
from aks_queue import checksum, encode
from aks_retirement import confirmed_stop
from aks_scheduler import reservation
import archive_delivery
from test_aks_scheduler import fixture, observed_vm, uid
from test_aks_lifecycle import iso
import test_archive_publication


class Agent(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.policy, _ = fixture(1000)
        request = reservation(self.policy, "app", uid(), 1000)
        self.ticket = dict(request=request, issued=1000, expires=1300, job="aks-" + checksum(request)[:28])
        self.initial = observed_vm(self.policy, self.ticket, "a" * 64, 1003)["arm"]
        self.current = dict(self.initial, observed_at=iso(1003))
        self.programs = Mock()
        self.programs.session.return_value = {"state": "lost"}
        self.now = 1004

    def call(self, action, arm, **extra):
        agent = RoleAgent(
            "controller", self.policy, checksum(self.policy), self.root, self.programs, lambda: self.now
        )
        return agent(action, self.ticket, arm=arm, **extra)

    def test_role_restart_after_ambiguous_start(self):
        for _ in range(2):
            self.assertEqual(self.call("prepare-controller", self.initial)["job"], self.ticket["job"])
        self.programs.prepare.assert_called_once()
        self.programs.activate.side_effect = ConnectionResetError
        with self.assertRaises(ConnectionResetError):
            self.call("activate", self.current)
        self.assertEqual(self.call("activate", self.current), {"state": "lost"})
        self.assertEqual(self.call("session", self.initial), {"state": "lost"})
        with self.assertRaises(ValueError):
            self.call("activate", dict(self.current, observed_at=iso(1004)))
        self.programs.activate.assert_called_once()
        self.now = 1301
        self.programs.finish.side_effect = [False, True]
        for closed in (False, True, True):
            self.assertEqual(
                bool(self.call("finish-controller", self.initial, retirement_sha384="e" * 96)), closed
            )
        self.assertEqual(self.programs.finish.call_count, 2)
        with self.assertRaises(ValueError):
            self.call("finish-controller", self.initial, retirement_sha384="c" * 96)
        self.now = 1005
        with self.assertRaises(ValueError):
            self.call("prepare-controller", self.initial)

    def test_recovery_only_before_guest_session(self):
        self.call("prepare-controller", self.initial)
        self.assertEqual(self.call("session", self.initial), {"state": "prepared"})
        self.programs.activate.side_effect = OSError("unit request interrupted")
        with self.assertRaises(OSError):
            self.call("activate", self.current)
        self.programs.session.return_value = None
        self.assertEqual(self.call("session", self.initial), {"state": "dispatching"})
        with self.assertRaises(ValueError):
            self.call("activate", dict(self.current, observed_at=iso(1004)))
        self.programs.session.side_effect = [None, {"state": "running"}]
        self.assertEqual(self.call("activate", self.current), {"state": "running"})
        self.programs.resume.assert_called_once_with(self.ticket, self.current)
        self.programs.activate.assert_called_once()
        self.programs.session.side_effect = None
        for state in ("running", "complete", "lost", "failed"):
            self.programs.session.return_value = {"state": state}
            self.assertEqual(self.call("activate", self.current), {"state": state})
        self.programs.session.return_value = {"state": "requested"}
        self.now = 1124
        with self.assertRaises(ValueError):
            self.call("activate", self.current)
        self.programs.resume.assert_called_once()

    def test_no_activation_without_reservation_or_renewed_incarnation(self):
        with self.assertRaises(ValueError):
            self.call("activate", self.current)
        self.call("prepare-controller", self.initial)
        for bad in (self.initial, dict(self.current, vm_id=uid()), dict(self.current, private_ip="10.0.0.8")):
            with self.assertRaises(ValueError):
                self.call("activate", bad)
        self.programs.confirm.side_effect = OSError("ARM not available")
        with self.assertRaises(OSError):
            self.call("activate", self.current)
        self.programs.activate.assert_not_called()

    def test_retirement_can_seal_unreached_role(self):
        self.call("finish-controller", self.initial, retirement_sha384="d" * 96)
        with self.assertRaises(ValueError):
            self.call("prepare-controller", self.initial)
        self.programs.prepare.assert_not_called()
        self.programs.finish.assert_not_called()

    def test_installation_is_create_only(self):
        path = Path("controller/config.json")
        immutable(self.root, path, b"one")
        immutable(self.root, path, b"one")
        with self.assertRaises(ValueError):
            immutable(self.root, path, b"two")
        (self.root / "alias").symlink_to(self.root / "controller")
        for bad in (Path("alias/config.json"), Path("../other"), Path("/absolute")):
            with self.assertRaises(ValueError):
                immutable(self.root, bad, b"one")
        self.assertEqual((self.root / path).read_bytes(), b"one")


class ConfirmedStop(unittest.TestCase):
    def test_signed_publication_and_guest_confirm_before_stop(self):
        f = test_archive_publication.Publication()
        f.setUp()
        self.addCleanup(f.doCleanups)
        original = json.loads(f.pack)
        original["execution"]["record"]["task"] = dict(container_id="cid")
        f.pack = encode(original)
        f.publish()
        archive_delivery.recover(f.cfg, f.queue)
        receipt = f.receipt()
        with patch("outbox.submit", return_value=receipt):
            self.assertEqual(f.queue.flush(None, None), 0)
        vm = dict(resource_id="id", vm_id="vm-1")
        selection = dict(uid=f.scope["uid"], manifest_sha256=f.scope["manifest_sha256"])
        cfg = dict(archive=f.cfg, pod=dict(job_id=f.scope["job"], selection=selection, initial_observation=vm))
        binding = dict(
            job_id=f.scope["job"], attempt_id=f.attempt, pod=selection, caa=dict(vm, container_id="cid")
        )
        result = dict(
            attempt_id=f.attempt, status="exec_committed", liveness="PASS", private_control_closed=True
        )
        ack = dict(
            receipt=receipt, guest=dict(attempt_id=f.attempt, pack_sha384=archive_delivery.digest(f.pack))
        )
        live = dict(
            pod_uid=selection["uid"], container_id="cid", event_id="2" * 64, status="PASS", reply="echo"
        )
        events = [
            dict(stage=s, at_unix=1000 + n)
            for n, s in enumerate(
                ("exec_committed", "cri_pod_verified", "guest_acknowledged", "same_task_replied", "stop_sent")
            )
        ]
        docs = {
            "pod-binding": binding,
            "timeline": events,
            "archive-ack": ack,
            "result": result,
            "liveness": live,
        }
        (f.root / "pack.json").write_bytes(f.pack)

        def check(data):
            for name, value in data.items():
                (f.root / (name + ".json")).write_bytes(encode(value))
            return confirmed_stop(cfg, f.root, result)

        self.assertEqual(check(docs)["attempt_id"], f.attempt)
        for field, change in (
            ("timeline", events[:-1]),
            ("timeline", [events[-1], *events[:-1]]),
            ("archive-ack", dict(ack, guest=dict(ack["guest"], attempt_id="other"))),
            ("liveness", dict(live, container_id="another")),
            ("result", dict(result, private_control_closed=False)),
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                check({**docs, field: change})
