"""Restart the actual role renderer and databases. Only systemd and ARM are modeled."""

import json
import sqlite3
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from aks_agent import RoleAgent
from aks_programs import Programs, local_unit
from aks_queue import checksum
import test_aks_config


class Bootstrap(unittest.TestCase):
    def setUp(self):
        fixture = test_aks_config.LocalConfiguration()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture = fixture
        self.now = fixture.now
        self.ticket = fixture.request["ticket"]
        self.arm = fixture.request["arm"]
        self.job = self.ticket["job"]
        self.live = set()
        self.actions = []
        self.enterContext(patch("aks_programs.unit", side_effect=self.unit))

    def unit(self, verb, name):
        if verb == "is-active":
            return "active" if name in self.live else "inactive"
        self.actions.append((verb, name))
        if verb == "start":
            self.live.add(name)
        elif verb == "stop":
            self.live.discard(name)
        else:
            self.fail("unrecognized systemd action")

    def open(self, role):
        fixture = self.fixture
        base = fixture.root / role
        for name in ("installed", "persistent", "state", "runtime"):
            (base / name).mkdir(mode=0o700, exist_ok=True)
        programs = Programs(
            role,
            fixture.policy,
            base,
            base / "tls",
            fixture.pin,
            fixture.root / (role + ".package"),
            config=base / "installed",
            persistent=base / "persistent",
            activation=base / "runtime",
        )
        return RoleAgent(
            role, fixture.policy, checksum(fixture.policy), base / "state", programs, lambda: self.now
        )

    def test_controller_preflight_precedes_first_pod(self):
        agent = self.open("controller")
        agent.restore()
        self.open("controller").restore()
        cfg = agent.programs.config / "acceptance/tls/archive-sender-to-collector.json"
        self.assertTrue(cfg.is_file())
        self.assertEqual([p.stem for p in cfg.parent.glob("*.key")], ["archive-sender"])
        self.assertEqual(self.actions, [])

    def test_reboot_resumes_only_bound_services(self):
        for role in ("authority", "pod-issuer", "verifier", "collector"):
            agent = self.open(role)
            agent.restore()
            agent("prepare-" + role, self.ticket, arm=self.arm)
            self.actions.clear()
            self.live.clear()
            self.open(role).restore()
            self.open(role).restore()
            name = local_unit(role, self.ticket)
            self.assertEqual(self.actions, [("start", name)])
            self.assertEqual(self.live, {name})
            self.assertTrue(agent("finish-" + role, self.ticket, arm=self.arm, retirement_sha384="1" * 96))
            self.live.clear()
            self.actions.clear()
            self.open(role).restore()
            self.assertNotIn(name, self.live)

    def test_restore_revalidates_every_generated_input(self):
        agent = self.open("pod-issuer")
        agent("prepare-pod-issuer", self.ticket, arm=self.arm)
        path = agent.programs.config / "acceptance" / self.job / "statement.json"
        path.write_bytes(b"{}")
        self.actions.clear()
        self.live.clear()
        with self.assertRaisesRegex(ValueError, "different installed service inputs"):
            self.open("pod-issuer").restore()
        self.assertEqual(self.actions, [])

    def test_consumed_expiry_requires_both_deadline_and_exact_allocation(self):
        from aks_worker import arm_data
        from test_aks_scheduler import uid

        agent = self.open("controller")
        policy, req = agent.policy, self.ticket["request"]
        agent("prepare-controller", self.ticket, arm=self.arm)
        api = agent.programs.retirement = Mock()
        api.request.return_value = dict(
            metadata=dict(
                namespace=req["namespace"], name="alloc-" + req["name"], uid=policy["slot_uids"][req["name"]]
            ),
            data=dict(arm_data(self.ticket, policy["scope"]), sandbox=self.arm["sandbox"]),
        )
        with patch("aks_retirement.release") as release:
            with self.assertRaises(ValueError):
                agent("expire", self.ticket, arm=self.arm)
            self.now = self.ticket["expires"]
            with self.assertRaises(ValueError):
                agent("expire", self.ticket, arm=dict(self.arm, vm_id=uid()))
            api.request.return_value["data"]["sandbox"] = "b" * 64
            with self.assertRaises(ValueError):
                agent("expire", self.ticket, arm=self.arm)
            release.assert_not_called()
            api.request.return_value["data"]["sandbox"] = self.arm["sandbox"]
            self.assertEqual(agent("expire", self.ticket, arm=self.arm), {"expired": req["uid"]})
            release.assert_called_once_with(api, policy, self.ticket)
        self.assertFalse(self.actions)
        self.assertEqual(agent.readback(self.ticket), {"state": "not-dispatched"})

    def test_recovery_preserves_failed_guest_and_does_not_request_new_transport(self):
        from pod_session import connect, identity
        from contextlib import closing
        from aks_queue import encode
        import fcntl

        p = self.open("controller").programs
        out = p.persistent / "onb17-controller" / self.job
        out.parent.mkdir(mode=0o700)
        path = out.with_suffix(".session.sqlite")
        cfg = {"pod": {"session_database": str(path), "scenario": "stock"}}
        self.enterContext(patch.object(p, "controller", return_value=cfg))
        self.assertFalse(self.live)
        with closing(connect(path)) as db:
            with db:
                db.execute("INSERT INTO session VALUES(1,?,'running',NULL)", (identity(cfg, out),))
            with Path(str(path) + ".lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                with self.assertRaises(BlockingIOError):
                    p.seal_transport(self.ticket)
                self.assertEqual(p.session(self.ticket), {"state": "running"})
            p.seal_transport(self.ticket)
            self.assertEqual(p.session(self.ticket), {"state": "lost"})
            self.assertEqual(p.readback(self.ticket), {"state": "lost"})
            with db:
                db.execute(
                    "UPDATE session SET state='complete',result=?",
                    (encode(dict(status="unproven", private_control_closed=True)),),
                )
            self.assertEqual(p.session(self.ticket), {"state": "failed"})
            self.assertEqual(p.readback(self.ticket), {"state": "failed"})
            self.assertNotIn("start", [action[0] for action in self.actions])

    def test_reboot_never_relaunches_guest(self):
        from test_aks_lifecycle import iso

        agent = self.open("controller")
        agent.restore()
        agent("prepare-controller", self.ticket, arm=self.arm)
        self.now += 1
        current = dict(self.arm, observed_at=iso(self.now))
        with (
            patch.object(agent.programs, "confirm"),
            patch.object(agent.programs, "session", return_value=None),
        ):
            agent("activate", self.ticket, arm=current)
        self.live.clear()
        self.actions.clear()
        self.now = self.ticket["expires"] + 1
        self.open("controller").restore()
        self.open("controller").restore()
        self.assertEqual(self.actions, [("start", local_unit("outbox", self.ticket))])
        with sqlite3.connect(agent.state / "roles.sqlite") as db:
            bad = json.dumps(dict(self.arm, vm_id="invalid"))
            db.execute("UPDATE jobs SET arm=?", (bad,))
        self.live.clear()
        self.actions.clear()
        with self.assertRaises(ValueError):
            self.open("controller").restore()
        self.assertEqual(self.actions, [])
