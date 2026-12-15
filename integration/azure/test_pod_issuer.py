import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pod_issuer import Issuer, encode
from test_authority_service import ImmutableObjects
import test_pod_binding


class LateEnrollmentTest(unittest.TestCase):
    def setUp(self):
        fixture = test_pod_binding.PodEnrollmentTest()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.f = fixture
        self.binding = fixture.enroll()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        statement = {"purpose": "qlad.execution-proof.tenant-intent.v2", "version": 2,
                     "authority": "auth", "tenant": "tenant", "audience": "aud", "container_role": "application-init",
                     "workload_id": "task", "effective_launch_sha384": "56" * 48, "profile_sha384": "12" * 48,
                     "launch_policy_sha384": "34" * 48, "image_policy_sha384": "78" * 48,
                     "validity": {"not_before": 950, "expires": 1050},
                     "selected_manifest_sha256": fixture.selection["manifest_sha256"]}
        (self.root / "statement").write_bytes(encode(statement))
        self.cfg = {"job": {"selection": fixture.selection, "job_id": "job-1", "node_name": "node-a"},
                    "vm": fixture.vm, "statement": self.root / "statement",
                    "azure": {"image_id": fixture.arm["image_version_id"], "sku": fixture.caa["size"],
                              "location": "eastus", "client_id": "reader"}}
        self.journal = ImmutableObjects()
        self.issuer = Issuer(self.cfg, self.journal)
        for name, value in (("time.time", 1000), ("observe", (fixture.pod, {"sandbox": fixture.sandbox, "caa": fixture.caa})),
                            ("readback", fixture.arm)):
            mock = patch("pod_issuer." + name, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)

    def test_constraints_precede_signing_and_hold_after_restart(self):
        def sign(statement):
            return {"statement": statement, "signature": "ab" * 64}
        with patch.object(self.issuer, "sign", side_effect=sign) as signer:
            bad = {**self.binding, "forwarder_sha384": "cd" * 48}
            with self.assertRaises(ValueError):
                self.issuer.enroll(bad)
            signer.assert_not_called()
            row = self.issuer.enroll(self.binding)
            self.assertEqual(row, Issuer(self.cfg, self.journal).enroll(self.binding))
            with self.assertRaises(ValueError):
                self.issuer.enroll(bad)
            signer.assert_called_once()
            self.assertEqual(row["intent"]["statement"]["attempt_id"], self.binding["attempt_id"])

    @unittest.skipUnless(os.environ.get("AZURE_TENANT_SIGNER"), "requires the built tenant-intent contract signer")
    def test_independent_contract_signer(self):
        seed = os.urandom(32)
        public = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        key, pub = self.root / "tenant.pk8", self.root / "tenant.pub"
        key.write_bytes(bytes.fromhex("3051020101300506032b657004220420") + seed + bytes.fromhex("812100") + public)
        key.chmod(0o600)
        pub.write_bytes(public)
        self.cfg["signer"] = [os.environ["AZURE_TENANT_SIGNER"], "tenant-intent", "{statement}",
                              str(key), str(pub), "{signed}"]
        row = self.issuer.enroll(self.binding)
        self.assertEqual(row["intent"]["statement"]["selected_manifest_sha256"], self.f.selection["manifest_sha256"])

    def test_role_limited_enrollment_over_mtls(self):
        from cryptography.hazmat.primitives import hashes
        import ssl
        import threading
        from authority_service import Authority
        from pod_issuer import Handler, PrivateServer, remote
        from test_tls_api import issue
        ca = issue(self.root, "ca")
        issue(self.root, "server", ca)
        for name, attr in (("controller", "controller_sha256"), ("reader", "reader_sha256")):
            fp = issue(self.root, name, ca)[0].fingerprint(hashes.SHA256()).hex()
            self.cfg[attr] = fp if name == "controller" else [fp]
        issue(self.root, "foreign", ca)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_cert_chain(self.root / "server.crt", self.root / "server.key")
        ctx.load_verify_locations(self.root / "ca.crt")
        lost = []

        class DropFirstDecision(Handler):
            def send_response(self, code, message=None):
                if code == 200 and self.command == "PUT" and not lost:
                    lost.append(self.server.issuer.registered())
                    self.close_connection = True
                    self.wfile = self.enter_sink()
                    return
                super().send_response(code, message)

            def enter_sink(self):
                import io
                self._headers_buffer = []
                return io.BytesIO()

        with PrivateServer(("127.0.0.1", 0), DropFirstDecision) as server:
            server.context, server.issuer = ctx, self.issuer
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                def endpoint(name):
                    path = self.root / (name + ".json")
                    path.write_bytes(encode({"url": f"https://127.0.0.1:{server.server_port}",
                        "ca": str(self.root / "ca.crt"), "cert": str(self.root / (name + ".crt")),
                        "key": str(self.root / (name + ".key"))}))
                    return path
                reader = endpoint("reader")
                with self.assertRaises(ValueError):
                    remote(reader, self.binding)
                with patch.object(self.issuer, "sign", side_effect=lambda st: {"statement": st, "signature": "ab"*64}) as signer:
                    record = remote(endpoint("controller"), self.binding)
                signer.assert_called_once()
                self.assertEqual(lost, [record])
                self.assertEqual(remote(reader), record)
                with self.assertRaises(ValueError):
                    remote(endpoint("foreign"))
                policy = self.root / "policy"
                policy.write_bytes(b"{}")
                auth = Authority({"policy": policy, "tenant_issuer_tls": reader}, ImmutableObjects())
                auth.load_enrollment()
                self.assertEqual(auth.pod["caa"]["container_id"], self.binding["caa"]["container_id"])
                self.assertEqual(auth.intent, record["intent"])
            finally:
                server.shutdown()
                thread.join()

    def test_clock_boundary_and_freshness(self):
        import pod_issuer as module
        clock = module.time.time
        clock.return_value = 1000.999
        def arm(*args, **kw):
            clock.return_value = 1001
            return dict(self.f.arm, readback_unix=1001)
        module.readback.side_effect = arm
        with patch.object(self.issuer, "sign", return_value={}) as sign:
            self.issuer.enroll(self.binding)
            sign.assert_called_once()

    def test_limits_and_window_closed_by_io(self):
        import pod_issuer as module
        for stamp, finish in [(879, 1000), (1001, 1000), (1000, 1050), (880, 1000)]:
            module.time.time.return_value = 1000
            def arm(*args, **kw):
                module.time.time.return_value = finish
                return dict(self.f.arm, readback_unix=stamp)
            module.readback.side_effect = arm
            with patch.object(self.issuer, "sign", return_value={}) as signer:
                if stamp == 880:
                    self.issuer.enroll(self.binding)
                    signer.assert_called_once()
                else:
                    with self.assertRaises(ValueError):
                        self.issuer.enroll(self.binding)
                    signer.assert_not_called()
                    self.assertFalse(self.journal.slots)

    def test_reservation_io_cannot_extend_window(self):
        import pod_issuer as module
        request = self.journal.request
        def reserve(slot, data=None):
            if slot == "selected-binding":
                module.time.time.return_value = 1050
            return request(slot, data)
        self.journal.request = reserve
        with patch.object(self.issuer, "sign", return_value={}) as signer, self.assertRaises(ValueError):
            self.issuer.enroll(self.binding)
        signer.assert_not_called()

    def test_racing_replicas_reserve_one_binding(self):
        from concurrent.futures import ThreadPoolExecutor
        from pod_binding import enroll
        from threading import Barrier
        import pod_issuer as module
        rendezvous = Barrier(2)
        def arm(*args, **kw):
            rendezvous.wait(timeout=5)
            return self.f.arm
        module.readback.side_effect = arm
        f = self.f
        other = enroll(self.root / "other", "job-1", f.selection, f.pod, f.sandbox, f.caa,
                       f.arm, "another", "10.0.0.5", 1000)
        with patch.object(Issuer, "sign", return_value={}) as sign, ThreadPoolExecutor(2) as pool:
            futures = [pool.submit(Issuer(self.cfg, self.journal).enroll, b) for b in (self.binding, other)]
            self.assertEqual(sum(x.exception() is None for x in futures), 1)
            sign.assert_called_once()

    def test_no_confirmation_until_independent_cri_and_restart(self):
        from copy import deepcopy
        import pod_issuer as module
        f = self.f
        cid = self.binding["caa"]["container_id"]
        with patch.object(self.issuer, "sign", return_value={}):
            row = self.issuer.enroll(self.binding)
        with self.assertRaises(KeyError):
            self.issuer.confirmed({})
        self.assertNotIn("confirmed-binding", self.journal.slots)
        task = dict(id=cid, metadata={"name": "app", "attempt": 0}, state="CONTAINER_RUNNING",
                    labels={"io.kubernetes.pod.uid": f.selection["uid"]},
                    image={"image": f.selection["image"]}, imageRef=f.selection["image"])
        pod = dict(f.pod, status={"phase": "Running", "containerStatuses": [
            dict(name="app", restartCount=0, state={"running": {}}, containerID="containerd://" + cid)]})
        obs = {"caa": f.caa, "sandbox": f.sandbox, "container": {"status": task},
               "listed": {"containers": [dict(task, podSandboxId="sandbox-a")]}}
        for path in [("container", "status", "metadata", "name"), ("container", "status", "metadata", "attempt"),
                     ("listed", "containers", 0, "image", "image"), ("listed", "containers", 0, "id"),
                     ("container", "status", "labels", "io.kubernetes.pod.uid"), ("caa", "vm_id")]:
            changed = deepcopy(obs)
            target = changed
            for part in path[:-1]:
                target = target[part]
            target[path[-1]] = "foreign"
            module.observe.return_value = pod, changed
            with self.assertRaises(ValueError):
                self.issuer.confirmed({})
        module.observe.return_value = pod, dict(obs, listed={"containers": obs["listed"]["containers"] * 2})
        with self.assertRaises(ValueError):
            self.issuer.confirmed({})
        module.observe.return_value = pod, obs
        status = pod["status"]["containerStatuses"][0]
        status["restartCount"] = 1
        with self.assertRaises(ValueError):
            self.issuer.confirmed({})
        status["restartCount"] = 0
        pod["spec"]["containers"][0]["env"] = [{"name": "PRIVATE_FIELD"}]
        self.assertEqual(self.issuer.confirmed({}), row)
        saved = self.journal.slots["confirmed-binding"]
        self.assertNotIn(b"PRIVATE_FIELD", saved)
        self.assertEqual(json.loads(saved)["readback"]["observed_at_unix"], 1000)
        module.observe.side_effect = AssertionError("unexpected read after retirement")
        self.assertEqual(Issuer(self.cfg, self.journal).confirmed({}), row)

    def test_node_arm_journal_and_signer_errors_have_distinct_phases(self):
        import pod_issuer as module
        for phase, obj, name in (("node", module, "observe"), ("arm", module, "readback"),
                                 ("journal", self.journal, "request"), ("signer", self.issuer, "sign")):
            trace = {}
            with patch.object(obj, name, side_effect=OSError("sensitive")), self.assertRaises(OSError):
                self.issuer.enroll(self.binding, trace)
            self.assertEqual(trace["phase"], phase)
            self.assertNotIn("sensitive", str(trace))
