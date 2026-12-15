import importlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

controller = importlib.import_module("compute-attempt")


class ComputeAttemptTest(unittest.TestCase):
    def reject_after_authorization(self, work, stage, expected=None, early=False):
        out = work / "attempt"
        out.mkdir()
        keys = work / "keys"
        keys.mkdir()
        (keys / "server.key").write_text("fixture")
        policy = work / "policy.json"
        controller.save(policy, {"trust": {"hardware": {}, "key_release": {}}})
        config = {
            "work": work,
            "authority_config": policy,
            "authority": "authority",
            "verifier": "verifier",
            "verifier_config": policy,
            "fixture": "fixture",
            "attempt_id": "attempt",
        }
        if expected is not None:
            config["expected_rejection"] = expected
        intent = {"statement": {"attempt_id": "attempt"}}
        challenge = {"statement": {"challenge_id": "challenge"}}
        capsule = {"launch": {
            "signed_intent": intent,
            "challenge": challenge,
            "expected_grant": {"binding": {"attempt_id": "attempt"}},
        }}
        serial = Mock()
        serial.receive.side_effect = [
            {},
            ("azure-snp-key-release", {"preparation": "fixture"}),
            ("azure-snp-rejected", {"stage": stage, "ignored": "unexpected field"}),
        ]
        if early:
            serial.receive.side_effect = [{}, ("azure-snp-rejected", {"stage": stage, "extra": "private"})]
        with patch.object(controller, "run_json", side_effect=[intent, challenge, capsule, {}]), \
                patch.object(controller.time, "sleep"):
            return controller.run_attempt(config, out, serial, None, "10.0.0.1")


    def test_aks_clock_and_preparation_share_one_receive_deadline(self):
        with TemporaryDirectory() as tmp:
            out = Path(tmp)
            serial = Mock()
            serial.receive.side_effect = [
                ("azure-snp-challenge-clock", {"first": 99, "checked": 100}),
                ("azure-snp-key-release", {"request": "same"}),
            ]
            window = {"not_before": 100, "expires": 280}
            with patch.object(controller.time, "monotonic", side_effect=[10, 12, 14]), \
                    patch.object(controller.time, "time", return_value=102.9):
                self.assertEqual(controller.receive_preparation(
                    serial, out, "attempt", window, 5), {"request": "same"})
            # An Azure PodVM clock can trail the controller by seconds; the sample records it.
            self.assertEqual(controller.read(out / "guest-clock.json"), {
                "attempt_id": "attempt", "guest_checked": 100,
                "controller_unix": 102, "guest_behind_s": 2,
            })
            self.assertLess(serial.receive.call_args.kwargs["timeout"], 45)
            self.assertEqual(controller.read(out / "challenge-clock.json"), {
                "attempt_id": "attempt", "first": 99, "checked": 100,
                "not_before": 100, "expires": 280, "status": "valid",
            })

    def test_invalid_guest_clock_does_not_admit_or_leak(self):
        for first, checked in ((False, 101), ("secret", 101), (99, 99), (99, 280),
                               (90, 101), (280, 100), (101, 99)):
            with self.subTest(first=first, checked=checked), TemporaryDirectory() as tmp:
                serial = Mock()
                serial.receive.return_value = ("azure-snp-challenge-clock", {
                    "first": first, "checked": checked})
                with self.assertRaises(RuntimeError):
                    controller.receive_preparation(serial, Path(tmp), "attempt",
                        {"not_before": 100, "expires": 280}, 5)
                self.assertFalse(list(Path(tmp).iterdir()))

    def test_time_rejection_bound_to_attempt_survives_secondary_io_error(self):
        with TemporaryDirectory() as tmp:
            out = Path(tmp)
            serial = Mock()
            serial.receive.return_value = ("azure-snp-rejected", {
                "stage": "capsule_challenge_expired", "extra": "secret",
                "clock": {"first": 280, "checked": 280, "private": "secret"}})
            with self.assertRaisesRegex(RuntimeError, "capsule_challenge_expired"):
                controller.receive_preparation(serial, out, "attempt",
                    {"not_before": 100, "expires": 280}, 5)
            self.assertNotIn("secret", (out / "guest-rejection.json").read_text())
            self.assertEqual(controller.read(out / "guest-rejection.json")["clock"]["attempt_id"], "attempt")
            with patch.object(controller, "save", side_effect=OSError(30, "secret")), \
                    self.assertRaisesRegex(RuntimeError, "early Azure guest rejection: capsule_challenge_expired"):
                controller.receive_preparation(serial, out, "attempt",
                    {"not_before": 100, "expires": 280}, 5)

    def test_unexpected_rejection_preserves_stage(self):
        with TemporaryDirectory() as tmp:
            work = Path(tmp)
            with self.assertRaisesRegex(RuntimeError, "unexpected Azure guest rejection"):
                self.reject_after_authorization(work, "preparation_authorization_verify")
            output = json.loads((work / "attempt/guest-rejection.json").read_text())
            self.assertEqual(output, {"stage": "preparation_authorization_verify"})

    def test_expected_rejection_remains_unproven(self):
        with TemporaryDirectory() as tmp:
            work = Path(tmp)
            self.assertEqual(
                self.reject_after_authorization(work, "kbs_key_release", ["kbs_key_release"]),
                "unproven",
            )
            output = json.loads((work / "attempt/guest-rejection.json").read_text())
            self.assertEqual(output, {"stage": "kbs_key_release"})

    def test_invalid_rejection_stage_is_not_written(self):
        with TemporaryDirectory() as tmp:
            work = Path(tmp)
            with self.assertRaisesRegex(RuntimeError, "invalid Azure guest rejection stage"):
                self.reject_after_authorization(work, "invalid\nstage")
            self.assertFalse((work / "attempt/guest-rejection.json").exists())

    def test_bridge_accepts_ready_line_after_diagnostics(self):
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, "rb") as stream, os.fdopen(write_fd, "wb") as writer:
            writer.write(b"setup\nAZURE_SNP_CONTROL_LISTENING\n")
            writer.flush()
            controller.wait_bridge_ready(stream)

    def test_bridge_rejects_embedded_marker_and_closed_stream(self):
        read_fd, write_fd = os.pipe()
        with os.fdopen(write_fd, "wb") as writer:
            writer.write(b"setup AZURE_SNP_CONTROL_LISTENING\n")
        with os.fdopen(read_fd, "rb") as stream:
            with self.assertRaisesRegex(RuntimeError, "bootstrap bridge did not start"):
                controller.wait_bridge_ready(stream)

    def test_early_guest_rejection_records_only_stage(self):
        with TemporaryDirectory() as tmp:
            work = Path(tmp)
            with self.assertRaisesRegex(RuntimeError, "early Azure guest rejection"):
                self.reject_after_authorization(work, "sandbox_verify", early=True)
            self.assertEqual(controller.read(work / "attempt/guest-rejection.json"), {"stage": "sandbox_verify"})

    def test_attach_rechecks_running_identity(self):
        scope = dict(namespace="jobs", name="app", uid="pod", node="worker", container_name="app")
        row = dict(name="app", restartCount=0, containerID="containerd://cid", state={"running": {}})
        def pod(item):
            return dict(metadata=scope, spec=dict(nodeName="worker"),
                        status=dict(phase="Running", containerStatuses=[item]))
        child = controller.child
        for after in (row, dict(row, restartCount=1), dict(row, containerID="containerd://other")):
            with patch.object(controller, "run_json", side_effect=[pod(row), pod(after)]) as status, \
                    patch.object(controller, "child", side_effect=lambda args, **kw: child(["cat"], **kw)):
                if after is row:
                    self.assertEqual(len(controller.echo({"kubeconfig": "fixture"}, scope, "cid")), 64)
                else:
                    with self.assertRaisesRegex(RuntimeError, "selected task changed"):
                        controller.echo({"kubeconfig": "fixture"}, scope, "cid")
                self.assertEqual(status.call_count, 2)
