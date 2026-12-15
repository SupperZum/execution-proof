"""Exercise controller ordering with synthetic guest and service responses."""
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

import pod_issuer


class SessionFlow(unittest.TestCase):
    """Only test orchestration. Crypto, VM, guest and kubectl responses are simulated."""

    def drive(self, fault=False, delivery_failure=False):
        import base64
        from contextlib import ExitStack
        import importlib
        import subprocess
        from tempfile import TemporaryDirectory
        import archive_delivery
        import test_pod_binding
        runner = importlib.import_module("compute-attempt")
        f = test_pod_binding.PodEnrollmentTest()
        f.setUp()
        self.addCleanup(f.doCleanups)
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "keys").mkdir()
        (root / "keys/server.key").write_text("fixture")
        runner.save(root / "policy", {"trust": {"key_release": {}, "hardware": {}}})
        runner.save(root / "arm-readback.json", f.arm)
        cid = "b" * 64
        attempt = "az-" + "c" * 32
        config = {
            "work": root, "authority_config": root / "policy", "verifier_config": root / "policy",
            "authority_tls": "fixture", "verifier": "fixture", "archive": {"outbox": str(root / "pending")},
            "azure": dict.fromkeys(("image_id", "sku", "client_id", "location"), "fixture"),
            "caa": {"already_booting": True}, "qualification_exec_errno": fault,
            "pod": {"state": f.db, "job_id": "job", "selection": f.selection, "tenant_issuer_tls": "fixture",
                    "echo_probe": not fault, "kubeconfig": "fixture"},
        }
        intent = {"statement": {"attempt_id": attempt}}
        challenge = {"statement": {"challenge_id": "test"}}
        record = {"event_id": "event", "task": {"container_id": cid}}
        expectations = {"grant_sha384": "a", "admission_context_sha384": "b", "container_id": cid}
        capsule = {"launch": {"signed_intent": intent, "challenge": challenge, "container_id": cid,
                              "effective_spec": [], "expected_grant": {"binding": {"attempt_id": attempt}}}}
        import time
        now = int(time.time())
        config["pod"]["initial_observation"] = {"stop_epoch":now+90}
        for part in (intent["statement"],challenge["statement"],capsule["launch"]["expected_grant"]):
            part["validity"] = {"not_before":now-1,"expires":now+90}
        admission = {"signed_authorization": list(json.dumps({"statement": {
            "grant_sha384": "a", "context_sha384": "b"}}).encode())}
        proof = {"authorization": {"statement":{"appraised_at":now,"validity":intent["statement"]["validity"]}}}
        pack = {"execution": {"record": record}, "challenge": challenge, "signed_intent": intent,
                "bootstrap": {}, "receipt": {"statement":{"appraised_at":now}}, "key_release": {"preparation": {}, "proof": proof}}
        errno = {"attempt_id": attempt, "container_id": cid, "syscall": "execveat",
                 "errno": 1, "frame_hex": "4558455201000000"}
        exported = ("unproven", {"guest_errno": errno}) if fault else (
            "azure-snp-export", {"export_json_base64": base64.b64encode(json.dumps(pack).encode()).decode()})
        serial = Mock()
        serial.receive.side_effect = [{}, {}, {"container_id": cid}, {}, ("azure-snp-key-release", {}),
            ("admission_request", {"guest_nonce": "x"}), {}, {"capture": {}, "proof": proof}, exported]
        binding = {"attempt_id": attempt, "pod": dict(f.selection, node="node-a"), "caa": {"container_id": cid}}
        with ExitStack() as stack:
            def stub(obj, attr, **kw):
                return stack.enter_context(patch.object(obj, attr, **kw))
            stub(runner.time, "sleep")
            stub(runner, "readback", return_value=f.arm)
            task = dict(id=cid, metadata={"name": "app", "attempt": 0}, state="CONTAINER_RUNNING",
                        labels={"io.kubernetes.pod.uid": f.selection["uid"]},
                        image={"image": f.selection["image"]}, imageRef=f.selection["image"])
            pod = dict(f.pod, status={"phase": "Running", "containerStatuses": [
                dict(name="app", restartCount=0, state={"running": {}}, containerID="containerd://" + cid)]})
            stub(runner.pod_binding, "observe", return_value=(pod, {"caa": f.caa, "sandbox": f.sandbox,
                "container": {"status": task}, "listed": {"containers": [dict(task, podSandboxId="sandbox-a")]}}))
            stub(runner.pod_binding, "check")
            stub(runner.pod_binding, "confirm")
            stub(runner.pod_binding, "enroll", return_value=binding)
            stub(runner.pod_binding, "capsule_inputs", return_value=("{}", "{}"))
            stub(pod_issuer, "remote", return_value={"intent": intent, "binding": binding})
            stub(archive_delivery, "authority_call", side_effect=[challenge, proof, *[{"statement":{"appraised_at":now}}]*2])
            stub(archive_delivery, "authority_values", side_effect=[capsule, admission, expectations])
            from azure_verifier import PROFILE
            verified = dict(attempt_id=attempt, profile=PROFILE, claim="exec_committed",
                            status="verified_exec", record_sha384="e"*96)
            stub(runner, "run_json", side_effect=[{}, record, verified, pod, pod])
            delivery = stub(archive_delivery, "deliver_archive", return_value={"guest": {"attempt_id": attempt}})
            attach = stub(runner, "child", side_effect=subprocess.TimeoutExpired("kubectl attach", 45))
            def run():
                return runner.run_attempt(config, root, serial, None, "10.0.0.5")
            if fault:
                self.assertEqual(run(), "unproven")
                self.assertEqual(runner.read(root / "guest-errno.json"), errno)
                unproven = runner.read(root / "guest-unproven.json")
                self.assertEqual((unproven["after"], unproven["appraised_at"], unproven["reported"]),
                                 ("receipt", now, ["guest_errno"]))
                self.assertLessEqual(unproven["receipt_sent_unix"], unproven["controller_unix"])
                self.assertIn("container_created", [r["stage"] for r in runner.read(root / "timeline.json")])
                delivery.assert_not_called()
            elif delivery_failure:
                delivery.side_effect = TimeoutError()
                with self.assertRaises(TimeoutError):
                    run()
                attach.assert_not_called()
                self.assertFalse(any(c.args == ({"stop": True},) for c in serial.send.call_args_list))
            else:
                self.assertEqual(run(), "exec_committed")
                self.assertEqual(runner.read(root / "verdict.json"), record)
                self.assertEqual(runner.read(root / "liveness.json")["status"], "FAIL")
                self.assertTrue((root / "archive-ack.json").exists())
                self.assertEqual([r["stage"] for r in runner.read(root / "timeline.json")][-4:],
                                 ["cri_pod_verified", "guest_acknowledged", "echo_failed", "stop_sent"])
                serial.send.assert_called_with({"stop": True})
                delivery.assert_called_once()
                attach.assert_called_once()

    def test_delivery_timeout_blocks_stop(self):
        self.drive(delivery_failure=True)

    def test_attach_timeout_preserves_ack_and_stops(self):
        self.drive()

    def test_isolated_guest_errno(self):
        self.drive(fault=True)

    def test_fault_evidence_isolated(self):
        from importlib import import_module
        from tempfile import TemporaryDirectory
        check = import_module("check-fault").check
        root = Path(self.enterContext(TemporaryDirectory()))
        log = root / "log"
        def write(name, obj):
            (root / (name + ".json")).write_text(json.dumps(obj))
        intent = dict(attempt_id="az-test", selected_manifest_sha256="a"*64)
        write("intent", dict(statement=intent))
        write("result", dict(status="unproven", attempt_id="az-test"))
        write("timeline", [dict(stage="preparation_verified")])
        write("guest-rejection", dict(stage="kbs_key_release"))
        log.write_text(json.dumps(dict(kind="kbs", status=403, response_bytes=0)))
        self.assertEqual(check("kbs-denial", root, log)["status"], "PASS")
        log.write_text("\n".join(map(json.dumps, [dict(kind="kbs", status=200, response_bytes=100),
            dict(kind="registry", namespace="manifests", sha256="a"*64), dict(kind="registry", namespace="blobs")])))
        with self.assertRaises(ValueError):
            check("kbs-denial", root, log)
        write("timeline", [dict(stage=s) for s in ("preparation_verified", "custody_ready",
                                                   "bootstrap_verified_and_replayed", "container_created")])
        write("capsule", dict(launch=dict(container_id="cid", signed_intent=dict(statement=intent))))
        write("pod-binding", dict(attempt_id="az-test", caa=dict(container_id="cid"), pod=dict(manifest_sha256="a"*64)))
        error = dict(attempt_id="az-test", container_id="cid", errno=1, syscall="execveat", frame_hex="4558455201000000")
        write("guest-errno", error)
        with self.assertRaises(ValueError):
            check("post-pull-eperm", root, log)
        (root / "guest-rejection.json").unlink()
        self.assertEqual(check("post-pull-eperm", root, log)["status"], "PASS")
        write("guest-errno", dict(error, attempt_id="az-other"))
        with self.assertRaises(ValueError):
            check("post-pull-eperm", root, log)
        write("guest-errno", error)
        write("archive-ack", {})
        with self.assertRaises(ValueError):
            check("post-pull-eperm", root, log)
