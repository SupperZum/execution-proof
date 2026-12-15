"""Render a fresh private deployment and exercise its two TLS routes on loopback."""
from contextlib import closing
from hashlib import sha384
from importlib import import_module
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import archive_delivery as delivery
import registration_service as registration
from azure_verifier import PROFILE, AzureVerifier
from collector import digest, encode, Rejected
from journal_collector import JournalStore
from test_authority_service import ImmutableObjects
from test_tls_api import issue
from tls_api import service

sender = import_module("archive-sender")
HERE = Path(__file__).parent


def read(path):
    return json.loads(path.read_bytes())


class Delivery(unittest.TestCase):
    def setUp(self):
        self.root = root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.job = "accept-test"
        self.signer = Ed25519PrivateKey.generate()
        (root / "collector.pem").write_bytes(self.signer.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        ca = issue(root, "ca")
        pins = {}
        roles = ["controller", "pod-issuer", "authority", "verifier", "collector"]
        for name in roles + ["archive-sender", "verifier-registrar", "archive-relay", "independent-reader",
                             "archive-recovery", "controller-issuer", "authority-issuer", "verifier-issuer",
                             "controller-node", "issuer-node", "verifier-authority", "controller-authority"]:
            cert, _ = issue(root, name, ca)
            pins[name] = {"der_sha256": cert.fingerprint(hashes.SHA256()).hex()}
        for role in ("collector", "verifier"):
            issue(root, "server", ca)
            for ext in (".crt", ".key"):
                (root / ("server" + ext)).replace(root / (role + ext))
        def put(name, obj):
            path = root / name
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(encode(obj))
        subscription = "299ba607-1381-4482-af31-8c49af5e207f"
        group = "onb17az-aks-test"
        base = f"/subscriptions/{subscription}/resourcegroups/{group}/providers/microsoft.compute/"
        gallery = base + "galleries/test/images/test/versions/1.0.0"
        repo = "testacr.azurecr.io/acceptance/encrypted-app"
        manifest = "ab" * 32
        uid = "53041ede-d031-11ee-a506-0242ac120004"
        self.cfg = {"job": self.job, "subscription": subscription, "resource_group": group,
                    "gallery": gallery, "approved_gallery": {"aks": gallery}, "node": "node",
                    "vm": {"resource_id": base + "virtualmachines/test", "vm_id": uid},
                    "private_ip": "10.0.0.4", "worker_sha384": "12"*48,
                    "selection": {"uid": uid, "manifest_sha256": manifest, "container_name": "app",
                                  "image": repo + "@sha256:" + manifest, "name": "proof-a", "namespace": "jobs"},
                    "approved_acr_repository": repo, "approved_cosign_artifact_sha256": "cc"*32,
                    "clients": dict.fromkeys(roles, "fixture"), "journal": {"containers":{k:k for k in ("authority","collector","pod-issuer")}}, "signer_resource": "fixture",
                    "addresses": dict.fromkeys(roles, "127.0.0.1")}
        self.cfg["selection"]["sandbox_id"] = "a" * 64
        self.cfg["initial_observation"] = dict(self.cfg["vm"], sandbox="a" * 64, pod_uid=uid,
                                               region="eastus", private_ip=self.cfg["private_ip"])
        key = list(self.signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        put("preparation.json", {"collector_public_key": key, "registry_repository": "registry.test:18443/team/app",
                                 "signature_artifact_sha256": "cc"*32})
        put("aks/config.json", {"roots": {"authority_public_key": [1]*32, "kbs_proof_public_key": [2]*32},
            "authority": "test", "tenant": "test", "launch_policy_sha384": "", "image_policy_sha384": ""})
        put("aks/snp-role.json", {"azure_pod_network":True, "intent_audience": "test", "tenant_public_key": [3]*32,
            "encrypted": {"release": {"manifest_sha256": manifest, "kbs_proof_public_key": [4]*32}}})
        put("signer-keys.json", dict(authority=[1]*32, policy=[2]*32, tenant=[3]*32, kbs=[4]*32, collector=key))
        put("pki-pins.json", {"roles": pins})
        for name in ("aks/boot-reference.json", "maa-pins.json", "Milan.crl", "signer-ca.pem",
                     "template/receipt.json", "relay/server.der", "relay/server-key.der", "relay/management-server.key"):
            put(name, {})
        raw = encode({"process": {"env": ["HOME=/"]}})
        binding = {"effective_launch_sha384": digest(raw)}
        put("tenant-intent.json", dict(binding, selected_manifest_sha256=manifest, authority="test",
                                       tenant="test", launch_policy_sha384="", image_policy_sha384=""))
        put("template/capsule.json", {"launch": {"effective_spec": list(raw), "expected_grant": {"binding": binding}}})

    def render(self, directory="output", valid=True):
        root = self.root
        (root / "enrollment").write_bytes(encode(self.cfg))
        # Synthetic loopback certificates and abbreviated guest inputs. The stand
        # qualification tests separately exercise the approved deployment contract.
        import runpy
        cli = [str(HERE/"build-service-configs.py"), str(root), str(root/"enrollment"), str(root), str(root/directory)]
        with patch.object(sys,"argv",cli), patch("qualification.stand.verify_render"), patch("os.umask"):
            if valid:
                runpy.run_path(cli[0])
            else:
                with self.assertRaises(ValueError):
                    runpy.run_path(cli[0])
        return root / directory

    def test_profiles(self):
        for i, name in enumerate(("proof-a", "proof-b", "proof-a")):
            selection = self.cfg["selection"]
            selection.update(name=name, uid=selection["uid"][:-1] + str(i))
            self.cfg["initial_observation"]["pod_uid"] = selection["uid"]
            out = self.render(str(i))
            launch = read(out / "authority/etc/onb17/acceptance/launch/template/capsule.json")["launch"]
            data = bytes(launch["effective_spec"])
            statement = read(out / "pod-issuer/etc/onb17/acceptance/accept-test/statement.json")
            self.assertEqual(json.loads(data)["process"]["env"][1], "HOSTNAME=" + name)
            self.assertEqual(statement["effective_launch_sha384"], sha384(data).hexdigest())
            self.assertEqual(launch["expected_grant"]["binding"]["effective_launch_sha384"], digest(data))
        self.cfg["initial_observation"]["sandbox"] = "b" * 64
        self.render("sandbox", valid=False)
        self.cfg["initial_observation"]["sandbox"] = "a" * 64
        self.cfg["scenario"] = "kbs-denial"
        deny = self.render("deny")
        self.assertEqual(read(deny / "controller/etc/onb17/controller/accept-test.json")["expected_rejection"],
                         ["kbs_key_release"])
        self.cfg["scenario"] = "post-pull-eperm"
        self.render("mixed", valid=False)
        self.cfg["scenario"] = "stock"
        self.cfg["selection"]["image"] = self.cfg["selection"]["image"].replace("testacr", "different")
        self.render("foreign", valid=False)

    def serve(self, server):
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, args=(0.02,))
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        return server.server_port

    def test_delivery(self):
        out = self.render()
        # Relocate service roots, test listeners and replay inputs only.
        def config(role, rel):
            root = out / role
            path = root / rel.lstrip("/")
            value = json.loads(path.read_text().replace('"/etc/onb17/', '"' + str(root) + '/etc/onb17/')
                               .replace('"/var/lib/onb17-controller/', '"' + str(self.root) + '/'))
            path.write_bytes(encode(value))
            return value
        ctrl = config("controller", "/etc/onb17/controller/accept-test.json")
        cfg = config("controller", "/etc/onb17/outbox/accept-test.json")
        verify = config("verifier", "/etc/onb17/verifier/accept-test.json")
        collector = config("collector", "/etc/onb17/collector/accept-test.json")
        tls = config("collector", "/etc/onb17/acceptance/accept-test/tls.json")
        tls["port"] = verify["port"] = 0
        Path(collector["tls"]).write_bytes(encode(tls))
        def route(role, path, target, port):
            data = config(role, str(Path(path).relative_to(out / role)))
            self.assertEqual(data["url"], "https://" + target)
            data["url"] = f"https://127.0.0.1:{port}"
            Path(path).write_bytes(encode(data))

        archive = os.getenv("AZURE_OFFLINE_EXPORT")
        if archive:
            src = Path(archive)
            trust = read(src / "verifier.json")["trust"]
            policy = json.loads(encode(trust))
            policy["hardware"].pop("vm")
            for role in (collector, verify):
                role.update(runtime=os.environ["AZURE_OFFLINE_RUNTIME"],
                            manifest=os.environ["AZURE_OFFLINE_RUNTIME"] + ".sha384")
                Path(role["policy"]).write_bytes(encode(policy))
            Path(verify["trust"]).write_bytes(encode(trust))
            intent, expected = (read(src / "attempt" / name) for name in ("intent.json", "expected-exec.json"))
            pack = (src / "attempt/pack.json").read_bytes()
            manifest = intent["statement"]["selected_manifest_sha256"]
            ctrl["pod"]["selection"]["manifest_sha256"] = manifest
            for target in (cfg, ctrl["archive"]):
                target["publication"].update(trust_sha384=digest(encode(trust)), manifest_sha256=manifest)
            replay = AzureVerifier(*(Path(collector[k]) for k in ("runtime", "manifest", "policy")))
            verdict = replay.replay(pack, encode(trust), intent, expected)
        else:
            trust = read(Path(verify["trust"]))
            intent = {"statement": {"attempt_id": "az-test", "selected_manifest_sha256": "ab"*32}}
            expected = {"container_id": "b"*64}
            verdict = dict(profile=PROFILE, version=2, claim="exec_committed", status="verified_exec",
                           attempt_id="az-test", identity_scope="authorized_workload_attempt",
                           event_id="c"*64, record_sha384="d"*96)
            pack = encode({"profile": PROFILE, "signed_intent": intent,
                           "execution": {"record": {"event_id": verdict["event_id"]}}})
            replay = Mock(return_value=verdict)
            replay.replay.return_value = verdict
            self.enterContext(patch.object(registration, "AzureVerifier", return_value=replay))
        attempt = intent["statement"]["attempt_id"]
        journal = ImmutableObjects()
        store = JournalStore(journal, self.root)
        store.bind_signer(self.signer)
        collector_server = service(collector["tls"], store, self.signer, replay)
        port = self.serve(collector_server)
        route("controller", cfg["sender_tls"], "collector.onb17.test:17444", port)
        route("verifier", verify["registrar_tls"], "collector.onb17.test:17444", port)
        verify["reader_context"] = str(self.root / "challenge.json")
        verifier = registration.server(verify)
        port = self.serve(verifier)
        route("controller", cfg["verifier_tls"], "verifier.onb17.test:17443", port)
        binding = {"attempt_id": attempt, "caa": {"container_id": expected["container_id"],
                                                **trust["hardware"]["vm"]}}
        remote = self.enterContext(patch("pod_issuer.remote", return_value={"intent": intent, "binding": binding}))
        self.enterContext(patch.object(registration, "authority_values", return_value=expected))
        with self.assertRaises(ValueError):
            sender.ready(dict(cfg, sender_tls=cfg["verifier_tls"]), ctrl, self.job)
        with self.assertRaises(ValueError):
            sender.ready(dict(cfg, outbox="/other"), ctrl, self.job)
        context = delivery.enrollment(intent, expected, verdict)
        original = Path(cfg["origin"])
        original.mkdir(mode=0o700)
        delivery.write_once(original,"pack.json",pack)
        control = Mock()
        # Lose the process before publishing, while the outbox still has no row.
        inputs = self.root / "submission.json"
        inputs.write_bytes(encode([cfg, trust, context]))
        child = subprocess.run([sys.executable, "-B", "-c", """
import json, os, sys
from pathlib import Path
from archive_delivery import Outbox, checkpoint, encode
cfg, trust, context = json.loads(Path(sys.argv[1]).read_bytes())
root = Path(cfg["outbox"])
root.mkdir(mode=0o700, exist_ok=True)
Outbox(root)
original = Path(cfg["origin"])
checkpoint(cfg, original, (original / "pack.json").read_bytes(), encode(trust), encode(context))
os._exit(31)
""", inputs], cwd=HERE)
        self.assertEqual(child.returncode, 31)
        self.assertFalse((Path(cfg["outbox"])/"published").exists())
        self.assertFalse(sender.drained(cfg))
        with self.assertRaisesRegex(ValueError, "not queued"):
            delivery.Outbox(Path(cfg["outbox"])).status(attempt)
        control.send.assert_not_called()
        queue, v, c, key = sender.ready(cfg, ctrl, self.job)
        self.assertEqual(queue.status(attempt)["delivery"], "pending")
        with self.assertRaises(TimeoutError):
            delivery.deliver_archive(dict(ctrl["archive"], timeout_seconds=0), original, trust, context, control)
        with closing(c.connection()) as conn:
            conn.request("PUT", f"/v1/attempts/{attempt}/pack", pack)
            self.assertEqual(conn.getresponse().status, 404)
        with patch.object(verifier.enrollment.verifier, "replay", side_effect=Rejected()):
            self.assertEqual(sender.flush(queue, v, c, key), 1)
        remote.assert_called_once_with(verify["tenant_issuer_tls"], confirmed=True)
        self.assertIsNone(store.fetch(attempt, "receipt"))
        # Admission needs both mTLS endpoints. Losing either during delivery
        # leaves one durable submission and no message to the guest.
        for listener, settings in ((verifier, verify), (collector_server, tls)):
            settings["port"] = listener.server_port
            listener.shutdown()
            listener.server_close()
            with self.assertRaises(OSError):
                sender.ready(cfg, ctrl, self.job)
            self.assertEqual(sender.flush(queue, v, c, key), 1)
            self.assertFalse(sender.drained(cfg))
            with closing(queue.connect()) as db:
                self.assertEqual(db.execute("SELECT attempt,pack,ack FROM deliveries").fetchall(),
                                 [(attempt, pack, None)])
            self.assertIsNone(store.fetch(attempt, "receipt"))
            self.assertIsNone(store.fetch(attempt, "verdict"))
            control.send.assert_not_called()
            if listener is verifier:
                verifier = registration.server(verify)
                self.serve(verifier)
            else:
                Path(collector["tls"]).write_bytes(encode(tls))
                collector_server = service(collector["tls"], store, self.signer, replay)
                self.serve(collector_server)
            queue, v, c, key = sender.ready(cfg, ctrl, self.job)
        # Drop the response after the immutable journal accepted the archive.
        original = store.submit
        def lose(*args):
            original(*args)
            raise OSError("lost response")
        with patch.object(store, "submit", side_effect=lose):
            self.assertEqual(sender.flush(queue, v, c, key), 1)
        receipt = store.fetch(attempt, "receipt")
        self.assertIsNotNone(receipt)
        snapshot = journal.slots.copy()
        collector_server.store = JournalStore(journal, self.root)
        queue = delivery.Outbox(Path(cfg["outbox"]))
        self.assertEqual(sender.flush(queue, v, c, Ed25519PrivateKey.generate().public_key()), 1)
        # A fresh sender must recover the first committed ACK through both mTLS routes.
        for role, data in (("controller", ctrl), ("outbox", cfg)):
            path = out / "controller/etc/onb17" / role / (self.job + ".json")
            path.write_bytes(encode(data))
        subprocess.run([sys.executable, "-B", HERE / "archive-sender.py", path, "--once"], check=True, timeout=45,
                       env={k: v for k, v in os.environ.items() if k != "NOTIFY_SOCKET"})
        self.assertTrue(sender.drained(cfg))
        self.assertEqual(sender.flush(queue, v, c, key), 0)
        self.assertEqual(journal.slots, snapshot)
        self.assertEqual(sum(k.endswith("/archive") for k in snapshot), 1)
        with self.assertRaises(EOFError):
            control.receive.side_effect = [{"attempt_id": attempt}, EOFError()]
            delivery.deliver_archive(ctrl["archive"], Path(cfg["origin"]), trust, context, control)
        self.assertEqual(journal.slots, snapshot)
        self.assertFalse((self.root / "archive-ack.json").exists())
        self.assertEqual(control.send.call_args.args, ({"archive_receipt": json.loads(receipt)},))
        # A stored reply can be lost or damaged between queue recovery and
        # delivery. Never forward unchecked bytes to an authenticated guest.
        from cryptography.exceptions import InvalidSignature
        invalid = dict(json.loads(receipt), signature="A"*86+"==")
        control.reset_mock()
        with patch.object(delivery.Outbox, "status", return_value={"receipt": invalid}):
            control.receive.side_effect = [{"attempt_id": attempt}]
            with self.assertRaises(InvalidSignature):
                delivery.deliver_archive(ctrl["archive"], Path(cfg["origin"]), trust, context, control)
            control.send.assert_called_once_with({"request_archive_status": True})
        with self.assertRaisesRegex(ValueError, "guest did not confirm"):
            control.receive.side_effect = [{"attempt_id": attempt}, {"attempt_id": "az-other"}]
            delivery.deliver_archive(ctrl["archive"], Path(cfg["origin"]), trust, context, control)
        control.receive.side_effect = [{"attempt_id": attempt}, {"attempt_id": attempt, "pack_sha384": digest(pack)}]
        ack = delivery.deliver_archive(ctrl["archive"], Path(cfg["origin"]), trust, context, control)
        self.assertEqual(ack["receipt"], json.loads(receipt))
        self.assertEqual(store.fetch(attempt, "pack"), pack)

        import aks_reader
        reader = self.root / "reader.json"
        reader.write_bytes(encode(dict(url=f"https://127.0.0.1:{collector_server.server_port}",
            ca=str(self.root/"ca.crt"),cert=str(self.root/"independent-reader.crt"),
            key=str(self.root/"independent-reader.key"))))
        directory = self.root / "download"
        with closing(delivery.Endpoint(reader).connection()) as conn:
            conn.request("PUT", f"/v1/attempts/{attempt}/pack", b"denied")
            self.assertEqual(conn.getresponse().status,403)
        aks_reader.download(reader,attempt,directory)
        for field in aks_reader.LIMITS:
            self.assertEqual(store.fetch(attempt,field), (directory/(field+".json")).read_bytes())
        if archive:
            (self.root/"trust.json").write_bytes(encode(trust))
            (self.root/"policy.json").write_bytes(Path(verify["policy"]).read_bytes())
            manifest = Path(verify["manifest"])
            pins = {n:digest((self.root/n).read_bytes()) for n in
                    ("trust.json","challenge.json","collector.pem","policy.json")}
            pins["runtime_manifest_sha384"] = digest(manifest.read_bytes())
            def check(which=attempt, proof=ack, approved=pins):
                return aks_reader.replay(directory,self.root,Path(verify["runtime"]),manifest,approved,which,proof)
            self.assertEqual(check()["event_id"],verdict["event_id"])
            for field in aks_reader.LIMITS:
                path = directory / (field+".json")
                raw = path.read_bytes()
                path.write_bytes(raw+b" ")
                with self.subTest(field=field),self.assertRaises((Rejected,ValueError)):
                    check()
                path.write_bytes(raw)
            for field in pins:
                with self.assertRaises(ValueError):
                    check(approved={**pins,field:"0"*96})
            with self.assertRaises(ValueError):
                check(which="az-other")
            from copy import deepcopy
            for field in ("signature","event_id","attempt_id","record_sha384"):
                bad = deepcopy(ack)
                if field=="signature":
                    bad["receipt"][field] = "A"*86+"=="
                else:
                    bad["receipt"]["statement"][field] = "0"*64
                (directory/"receipt.json").write_bytes(encode(bad["receipt"]))
                with self.assertRaises((ValueError,InvalidSignature)):
                    check(proof=bad)

    def test_measured_collector_key(self):
        path = self.root / "preparation.json"
        path.write_bytes(encode(dict(read(path), collector_public_key=[0]*32)))
        self.render(valid=False)
