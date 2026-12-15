import hashlib
import json
from pathlib import Path
import ssl
import tempfile
import threading
import unittest

from node_evidence import collect, Handler, PrivateServer, query, readiness
from unittest.mock import patch
import importlib
from test_tls_api import issue
from cryptography.hazmat.primitives import hashes


class NodeEvidenceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.uid = "53041ede-d031-11ee-a506-0242ac120004"
        self.sid, self.cid = "a" * 64, "b" * 64
        meta = {"namespace": "jobs", "name": "api", "uid": self.uid}
        self.docs = {"pods": {"items": [{"id": self.sid, "metadata": meta}]},
                     "inspectp": {"status": {"id": self.sid, "metadata": meta}},
                     "ps": {"containers": [{"id": self.cid, "podSandboxId": self.sid}]},
                     "inspect": {"status": {"id": self.cid, "metadata": {"name": "app"},
                                 "imageRef": "sha256:" + "1" * 64,
                                 "labels": {"io.kubernetes.pod.uid": self.uid}}}}
        task = self.docs["inspect"]["status"]
        task.update(image={"image": "acr/app@sha256:" + "1"*64}, state="CONTAINER_RUNNING")
        task["metadata"]["attempt"] = 0
        self.docs["ps"]["containers"][0].update(task)
        node_data = self.root / "cli.json"
        node_data.write_text(json.dumps(self.docs))
        cli = self.root / "cri-fixture"
        cli.write_text("#!/usr/bin/python3\nimport json,sys\nfrom pathlib import Path\n"
                       "row=json.loads(Path(__file__).with_name('cli.json').read_text())[sys.argv[3]]\n"
                       "if '_fixture_error' in row: sys.exit(row['_fixture_error'])\n"
                       "print(json.dumps(row))\n")
        cli.chmod(0o700)
        (self.root / self.sid).mkdir()
        self.apf = self.root / self.sid / "apf.json"
        self.apf.write_text('{"pod-name":"api","pod-namespace":"jobs","pod-network":{}}')
        self.receipt = self.root / (hashlib.sha256(self.sid.encode()).hexdigest() + ".json")
        self.publish()
        self.cfg = {"caa_dir": self.root, "pods_dir": self.root, "namespace": "jobs",
                    "cri_endpoint": "unix:///run/test-only", "crictl": str(cli)}

    def publish(self):
        self.receipt.write_text(json.dumps({"sandbox_id": self.sid,
            "forwarder_sha384": hashlib.sha384(self.apf.read_bytes()).hexdigest()}))

    def test_daemonset_preflight_and_projection(self):
        from node_evidence import probe_self, project
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        cfg = dict(self.cfg, node={"bootID":boot})
        ref = "fixture.invalid/test@sha256:" + "4"*64
        for row in (self.docs["inspect"]["status"], self.docs["ps"]["containers"][0]):
            row.update(image={"image":row["imageRef"], "userSpecifiedImage":ref, "annotations":{"bad":"private"}},
                       imageId=row["imageRef"], metadata={"name":"evidence", "attempt":0})
            self.assertEqual(project(row)["image"]["userSpecifiedImage"], ref)
            self.assertNotIn("private", str(project(row)))
        def run(cmd, *args):
            if cmd == "inspect":
                self.assertEqual(args, ("--quiet","-o","json",self.cid))
            else:
                self.assertEqual(args, ("--label","io.kubernetes.pod.uid="+self.uid,"-o","json"))
            return self.docs[cmd]
        result = probe_self(cfg, self.uid, run)
        self.assertEqual(result["list"]["userSpecifiedImage"], hashlib.sha256(ref.encode()).hexdigest())
        self.assertNotIn(ref, str(result))
        self.assertNotIn("private", str(result))
        for row, changes in [(cfg["node"], dict(bootID="changed")), (self.docs["inspect"]["status"], dict(id="d"*64)),
                             (self.docs["ps"], dict(containers=[]))]:
            with patch.dict(row, changes), self.assertRaises(ValueError):
                probe_self(cfg, self.uid, run)

    def test_alias_digest_and_private_key_rejections(self):
        run = lambda name, *unused: self.docs[name]
        for cid in ["../outside", "f" * 64]:
            with self.assertRaises(ValueError):
                collect(self.cfg, self.uid, cid, run)
        self.apf.write_text('{"tls-server-key":"fixture-only"}')
        with self.assertRaises(ValueError):
            collect(self.cfg, self.uid, None, run)
        self.publish()
        with self.assertRaises(ValueError):
            collect(self.cfg, self.uid, None, run)

    def test_private_node_read_over_mtls(self):
        ca = issue(self.root, "ca")
        issue(self.root, "server", ca)
        controller = issue(self.root, "controller", ca)
        issue(self.root, "other", ca)
        reader = issue(self.root, "reader", ca)
        gate = issue(self.root, "readiness", ca)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(self.root / "ca.crt")
        context.load_cert_chain(self.root / "server.crt", self.root / "server.key")
        with PrivateServer(("127.0.0.1", 0), Handler) as server:
            server.context, server.cfg = context, {**self.cfg, "client_sha256": controller[0].fingerprint(hashes.SHA256()).hex(),
                "enrollment_reader_sha256": reader[0].fingerprint(hashes.SHA256()).hex()}
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                def endpoint(identity):
                    dest = self.root / "endpoint.json"
                    dest.write_text(json.dumps({"url": f"https://127.0.0.1:{server.server_port}",
                        "ca": str(self.root / "ca.crt"), "cert": str(self.root / (identity + ".crt")),
                        "key": str(self.root / (identity + ".key"))}))
                    return dest
                self.assertEqual(query(endpoint("controller"), self.uid)["forwarder"], self.apf.read_text())
                self.assertEqual(set(query(endpoint("reader"), self.uid)), {"caa", "sandbox", "listed"})
                current = query(endpoint("controller"), self.uid, self.cid)
                self.assertEqual(current["container"]["status"]["id"], self.cid)
                self.assertNotIn("forwarder", current)
                with self.assertRaises(ValueError):
                    query(endpoint("other"), self.uid)
                node = dict(name="node", uid=self.uid, bootID=Path("/proc/sys/kernel/random/boot_id").read_text().strip())
                facts = dict(boot_id=node["bootID"], node=node["name"],uid=self.uid,active="stock",
                             started_utc="start",checked_utc="end",identity=dict(appid="a",oid="o",tid="t",aud="arm"),
                             results=dict(stock=dict(http=200), outside=dict(http=403)))
                path = self.root/".aks-readiness.json"
                path.write_text(json.dumps(facts))
                with patch.dict(server.cfg,node=node,readiness_reader_sha256=gate[0].fingerprint(hashes.SHA256()).hex()):
                    self.assertEqual(readiness(endpoint("readiness"),self.uid,"f"*64)["probe"],facts)
                    for role in ("controller","reader","other"):
                        with self.assertRaises(ValueError):
                            readiness(endpoint(role), self.uid,"f"*64)
                    with self.assertRaises(ValueError):
                        query(endpoint("readiness"),self.uid)
                    for bad in (dict(facts,extra="omit"),dict(facts,boot_id="other")):
                        path.write_text(json.dumps(bad))
                        with self.assertRaises(ValueError):
                            readiness(endpoint("readiness"),self.uid,"f"*64)

                def rejected(phase, reason, *, cid=None):
                    with self.assertLogs("node_evidence", "WARNING") as caught:
                        with self.assertRaisesRegex(ValueError, f"HTTP 409, {phase}/{reason}"):
                            query(endpoint("controller"), self.uid, cid)
                    self.assertIn(self.uid, caught.output[0])
                    self.assertNotIn("fixture-only", caught.output[0])

                def set_row(command, value):
                    docs = dict(self.docs)
                    if command:
                        docs[command] = value
                    (self.root / "cli.json").write_text(json.dumps(docs))

                node = dict(uid="node", bootID=Path("/proc/sys/kernel/random/boot_id").read_text().strip())
                with patch.dict(server.cfg, node=node):
                    with patch.dict(self.docs["inspectp"]["status"], state="SANDBOX_READY"):
                        set_row("ps", {"containers":[]})
                        task = self.docs["ps"]["containers"][0]
                        with patch("node_evidence.subprocess.check_output", return_value=json.dumps(task).encode()) as metadata:
                            independent = query(endpoint("reader"),self.uid,nonce="a"*64)
                            self.assertEqual(independent["pending"],task)
                            self.assertEqual(independent["nonce"],"a"*64)
                            self.assertNotIn("forwarder",independent)
                            self.assertEqual(metadata.call_args.args[0],["/usr/bin/cid-reader",self.uid,self.sid])
                            with patch.dict(node,bootID="replacement"):
                                rejected("ListContainers","boot_changed")
                            with self.assertRaisesRegex(ValueError,"invalid"):
                                query(endpoint("reader"),self.uid)
                set_row("pods", {"items": []})
                rejected("ListPodSandbox", "absent")
                foreign = {"id": self.sid, "metadata": {"uid": "another", "namespace": "jobs"}}
                set_row("pods", {"items": [foreign]})
                rejected("ListPodSandbox", "identity_mismatch")
                set_row("inspectp", {"_fixture_error": "rpc error: code = DeadlineExceeded desc = fixture-only"})
                rejected("PodSandboxStatus", "cri_deadline")

                controller = importlib.import_module("compute-attempt")
                config = {"work": self.root, "pod": {"job_id":"accept-a","selection": {"uid": self.uid, "image":"img","container_name":"app","sandbox_id":self.sid},
                          "node_tls": endpoint("controller"), "node_name": "node", "kubeconfig": "fixture"},
                          "caa": {}}
                keys = self.root / "keys"
                keys.mkdir()
                (keys / "server.key").write_text("fixture-only")
                from unittest.mock import Mock
                serial = Mock()
                serial.receive.side_effect = [{}, {}, {"container_id": self.cid}]
                pod_readback = {"metadata": {"uid": self.uid, "name":"api", "namespace":"jobs"}, "spec": {"nodeName": "node", "containers":[{"name":"app","image":"img"}]}}
                config["pod"]["selection"].update(namespace="jobs", name="api")
                with patch.object(controller.pod_binding, "run", return_value=pod_readback):
                    with self.assertRaisesRegex(ValueError, "HTTP 409, PodSandboxStatus/cri_deadline"):
                        controller.run_attempt(config, self.root, serial, None, "127.0.0.1")
                self.assertEqual(serial.receive.call_count, 3)

                set_row(None, None)
                self.receipt.unlink()
                rejected("CAAReadback", "file_missing")
                self.publish()
                self.apf.write_text("changed")
                rejected("APFReadback", "identity_mismatch")
                set_row("ps", {"containers": []})
                rejected("ListContainers", "absent", cid=self.cid)
                set_row("ps", {"containers": [{"id": self.cid, "podSandboxId": "e" * 64}]})
                rejected("ListContainers", "identity_mismatch", cid=self.cid)
                set_row("inspect", {"_fixture_error": "rpc error: code = NotFound desc = fixture-only"})
                rejected("ContainerStatus", "cri_not_found", cid=self.cid)
            finally:
                server.shutdown()
                thread.join()
