"""A qualification fault reaches the auditor over the existing read-back channel."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from aks_capture import Capture
from aks_programs import Programs
from aks_queue import encode
from qualification.fault_export import objects
import test_aks_fault


class FaultChannel(unittest.TestCase):
    def setUp(self):
        f = self.f = test_aks_fault.Fault()
        f.setUp()
        self.addCleanup(f.doCleanups)

    def attempt(self):
        """The controller's own attempt folder and the relay log, as on the service VM."""
        f = self.f
        root = f.root / "var"
        out = root / "onb17-controller" / "job"
        out.mkdir(parents=True)
        docs = dict(f.docs)
        launch = dict(docs.pop("launch"))
        launch["expected_grant"] = {"binding": {"attempt_id": launch.pop("grant_attempt_id")}}
        docs["capsule"] = dict(launch=launch, private_marker="never-copy")
        for name, value in docs.items():
            (out / (name + ".json")).write_bytes(encode(value))
        log = root / "onb17-registry" / "service.jsonl"
        log.parent.mkdir()
        log.write_bytes(b"".join(encode(row) + b"\n" for row in f.rows))
        return root, out, log

    def ticket(self, scenario=None):
        pins = self.f.pins
        scenario = scenario or pins["scenario"]
        return dict(
            job="job",
            issued=pins["not_before"],
            expires=pins["expires"],
            request=dict(
                scenario=scenario,
                profile="stock" if scenario == "kbs-denial" else "fault",
                node=pins["node"],
                manifest_sha256=pins["manifest_sha256"],
            ),
        )

    def controller(self, root):
        programs = Programs.__new__(Programs)
        programs.role, programs.persistent = "controller", root
        return programs

    def capture(self):
        pins = self.f.pins
        cap = Capture.__new__(Capture)
        cap.scheduler = dict(
            scope=pins["resource_group"],
            node=pins["node"],
            gallery=dict(stock="stock-version", fault=pins["image_version_id"]),
        )
        cap.profiles = {p: encode(dict(hardware={}, profile=p)) for p in ("stock", "fault")}
        cap.registry = dict(signature=pins["signature_artifact_sha256"], objects=pins["registry_objects"])
        cap.pin = "9" * 96
        binding = self.f.docs["pod-binding"]
        vm = {k: pins["allocation"][k].lower() for k in ("resource_id", "vm_id")}
        scope = {k: v for k, v in binding["pod"].items() if k != "node"}
        self.enterContext(patch.object(Capture, "selection", return_value=(scope, vm)))
        cap.reader = Mock()

        def call(action, ticket):
            # As in the cloud: a fault ends before registration, so the verifier has no challenge.
            if action == "read-verifier":
                raise ValueError("job service unavailable")
            return dict(binding=binding)

        cap.reader.call.side_effect = call
        return cap

    def test_issuer_readback_before_and_after_exec(self):
        binding, intent = dict(attempt_id="az-1"), dict(statement="s")
        journal = {}
        issuer = Mock(policy="p")
        issuer.log.request.side_effect = lambda key: journal.get(key)
        issuer.registered.side_effect = lambda: dict(binding=binding, intent=intent, policy="p")
        programs = Programs.__new__(Programs)
        programs.role = "pod-issuer"
        programs.config = Path(tempfile.mkdtemp(dir=self.f.root))
        (programs.config / "pod-issuer").mkdir()
        (programs.config / "pod-issuer" / "job.json").write_text("{}")
        with patch("pod_issuer.Issuer", return_value=issuer):
            read = lambda: programs.readback(dict(job="job"))
            self.assertIsNone(read())
            journal["signed-intent"] = b"{}"
            self.assertEqual(read(), dict(binding=binding, intent=intent, readback=None))
            journal["confirmed-binding"] = encode(dict(binding=binding, policy="p", readback={"r": 1}))
            self.assertEqual(read(), dict(binding=binding, intent=intent, readback={"r": 1}))
            journal["confirmed-binding"] = encode(dict(binding=dict(attempt_id="az-2"), policy="p", readback={}))
            with self.assertRaises(ValueError):
                read()

    def test_fault_audit_needs_no_verifier_challenge(self):
        root, out, _ = self.attempt()
        reply = self.controller(root).fault(dict(pod=dict(scenario="post-pull-eperm")), out, self.ticket())
        cap = self.capture()
        _, saved, _, result = self.run_capture(cap, reply)
        self.assertEqual(result["status"], "FAULT")
        self.assertEqual([c.args[0] for c in cap.reader.call.call_args_list], ["read-pod-issuer"])
        Capture.selection.assert_called_once_with(saved, dict(binding=self.f.docs["pod-binding"]))

    def run_capture(self, cap, reply, scenario=None):
        pins = self.f.pins
        directory = self.f.root / "audit" / "job"
        if directory.parent.exists():
            directory = Path(tempfile.mkdtemp(dir=self.f.root)) / "job"
        directory.mkdir(parents=True)
        saved = dict(ticket=self.ticket(scenario), arm=dict(pins["allocation"], stop_epoch=pins["expires"] + 10))
        identity = dict(job="job", witness_sha384="1" * 96, retirement_sha384="2" * 96)
        return directory, saved, identity, cap.fault(directory, saved, pins["retirement"], identity, reply)

    def test_controller_exports_only_the_public_projection(self):
        root, out, log = self.attempt()
        programs = self.controller(root)
        stock = dict(pod=dict(scenario="stock"))
        self.assertEqual(programs.fault(stock, out, self.ticket("stock")), {"state": "failed"})
        cfg = dict(pod=dict(scenario="post-pull-eperm"))
        reply = programs.fault(cfg, out, self.ticket())
        self.assertEqual(reply["state"], "fault")
        self.assertEqual(reply["scenario"], "post-pull-eperm")
        self.assertEqual(reply["objects"], {k: v.decode() for k, v in objects(out, log, "post-pull-eperm").items()})
        self.assertNotIn("never-copy", encode(reply).decode())
        with self.assertRaises(ValueError):
            programs.fault(cfg, out, self.ticket("kbs-denial"))
        log.unlink()
        with self.assertRaises(OSError):
            programs.fault(cfg, out, self.ticket())

    def test_auditor_pins_come_from_its_own_inputs(self):
        root, out, _ = self.attempt()
        reply = self.controller(root).fault(dict(pod=dict(scenario="post-pull-eperm")), out, self.ticket())
        cap = self.capture()
        directory, saved, identity, result = self.run_capture(cap, reply)
        self.assertEqual(result["status"], "FAULT")
        self.assertEqual(result["checkpoint"], "delivery")
        self.assertEqual(result["signed_release"], "offline")
        self.assertEqual(result, cap.fault_review(directory, saved, self.f.pins["retirement"], identity))
        self.assertEqual({p.name for p in (directory / "fault").iterdir()}, set(reply["objects"]))
        changed = directory / "fault" / "timeline.json"
        changed.chmod(0o600)
        changed.write_bytes(b"[]")
        with self.assertRaises(ValueError):
            cap.fault_review(directory, saved, self.f.pins["retirement"], identity)

    def test_controller_cannot_choose_pins_or_objects(self):
        root, out, _ = self.attempt()
        reply = self.controller(root).fault(dict(pod=dict(scenario="post-pull-eperm")), out, self.ticket())
        forged = dict(reply, objects=dict(reply["objects"], **{"result.json": encode(dict(status="proven")).decode()}))
        missing = dict(reply, objects={k: v for k, v in reply["objects"].items() if k != "guest-errno.json"})
        for bad in (forged, missing, dict(reply, scenario="kbs-denial")):
            with self.subTest(bad=sorted(bad["objects"])), self.assertRaises(ValueError):
                self.run_capture(self.capture(), bad)
        cap = self.capture()
        cap.registry = dict(cap.registry, objects=cap.registry["objects"] + ["e" * 64])
        with self.assertRaises(ValueError):
            self.run_capture(cap, reply)
        cap = self.capture()
        del cap.profiles["fault"]
        with self.assertRaises(ValueError):
            self.run_capture(cap, reply)

    def test_denial_uses_the_stock_profile(self):
        self.f.denial()
        root, out, _ = self.attempt()
        reply = self.controller(root).fault(dict(pod=dict(scenario="kbs-denial")), out, self.ticket())
        cap = self.capture()
        cap.scheduler["gallery"] = dict(stock=self.f.pins["image_version_id"], fault="fault-version")
        directory, _, _, result = self.run_capture(cap, reply)
        self.assertEqual((result["status"], result["checkpoint"]), ("FAULT", "authorization"))
        self.assertEqual(
            {p.name for p in (directory / "fault").iterdir()},
            {"intent.json", "challenge.json", "preparation.json", "key-release.json", "timeline.json",
             "result.json", "pod-binding.json", "launch.json", "guest-rejection.json", "service.jsonl"},
        )


if __name__ == "__main__":
    unittest.main()


class RelayLogAccess(unittest.TestCase):
    def test_only_the_controller_joins_the_read_only_registry_group(self):
        from aks_hosts import host_units, registry_units

        unit = registry_units("10.0.0.4")["etc/systemd/system/onb17-registry.service"][0].decode()
        self.assertIn("User=onb17-registry\n", unit)
        self.assertIn("StateDirectoryMode=0750\n", unit)
        # The later UMask wins over the hardened default.
        self.assertLess(unit.index("UMask=0077"), unit.index("UMask=0027"))
        # The service must not narrow it again: a 0600 log is unreadable to the controller.
        import re
        source = (Path(__file__).parent / "aks_registry.py").read_text()
        self.assertEqual(re.findall(r"os\.umask\((0o[0-7]+)\)", source), ["0o027"])
        for role in ("controller", "pod-issuer", "authority"):
            launch = host_units(role, "1" * 96, None if role == "controller" else "2" * 96)
            supervisor = launch["onb17-" + role + "-launch.service"]
            self.assertEqual("SupplementaryGroups=onb17-registry\n" in supervisor, role == "controller")
