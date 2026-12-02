import hashlib
import json
from pathlib import Path
import ssl
import tempfile
import threading
import unittest

from node_evidence import collect, Handler, PrivateServer, query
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
        node_data = self.root / "cli.json"
        node_data.write_text(json.dumps(self.docs))
        cli = self.root / "cri-fixture"
        cli.write_text("#!/usr/bin/python3\nimport json,sys\nfrom pathlib import Path\n"
                       "print(json.dumps(json.loads(Path(__file__).with_name('cli.json').read_text())[sys.argv[3]]))\n")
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
                self.assertEqual(set(query(endpoint("reader"), self.uid)), {"caa", "sandbox"})
                current = query(endpoint("controller"), self.uid, self.cid)
                self.assertEqual(current["container"]["status"]["id"], self.cid)
                self.assertNotIn("forwarder", current)
                with self.assertRaises(ValueError):
                    query(endpoint("other"), self.uid)
            finally:
                server.shutdown()
                thread.join()
