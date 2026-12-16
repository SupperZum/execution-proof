"""Exercise real TLS on both sides of the isolated qualification origin."""

from contextlib import closing
from hashlib import sha256, sha384
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import ssl
import tempfile
import threading
import unittest

from aks_fault import isolated_log
from aks_queue import checksum, encode
from qualification.release_log import public_rows
from qualification.release_proxy import Audit, KEY_RELEASE, origin
from test_tls_api import issue


class Proxy(unittest.TestCase):
    def start(self, server):
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)
        return server.server_port

    def setUp(self):
        root = self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        issue(root, "server", issue(root, "ca"))
        self.log = root / "service.jsonl"
        audit = Audit(self.log)
        with self.assertRaises(FileExistsError):
            Audit(self.log)
        self.client = ssl.create_default_context(cafile=str(root / "ca.crt"))
        self.client.minimum_version = ssl.TLSVersion.TLSv1_3
        self.recipient = {"key": "synthetic guest"}
        self.permit = {"statement": {"keywrap_sha384": checksum(self.recipient)}}
        self.body = encode(dict(authorization=self.permit, recipient=self.recipient))
        self.requested = []
        case = self

        class Kbs(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                case.requested.append((self.path, self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(case.status)
                self.send_header("Content-Length", str(len(case.payload)))
                self.end_headers()
                self.wfile.write(case.payload)

        server = HTTPServer(("127.0.0.1", 0), Kbs)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(root / "server.crt", root / "server.key")
        server.socket = context.wrap_socket(server.socket, server_side=True)
        cfg = dict(
            cert=root / "server.crt",
            key=root / "server.key",
            kbs_ca=root / "ca.crt",
            kbs_ip="127.0.0.1",
            kbs_name="127.0.0.1",
            kbs_port=self.start(server),
            kbs_listen_port=0,
            registry_listen_port=0,
            listen="127.0.0.1",
            oci=root,
        )
        self.ports = {role: self.start(origin(cfg, audit, role)) for role in ("kbs", "registry")}

    def request(self, role, path, body=None):
        with closing(HTTPSConnection("127.0.0.1", self.ports[role], timeout=5, context=self.client)) as client:
            client.request("POST" if body else "GET", path, body)
            response = client.getresponse()
            return response.status, response.read()

    def test_denial(self):
        self.status, self.payload = 403, b""
        self.assertEqual(self.request("registry", KEY_RELEASE, self.body)[0], 400)
        self.assertEqual(self.request("kbs", KEY_RELEASE, self.body), (403, b""))
        self.assertEqual(self.requested, [(KEY_RELEASE, self.body)])
        isolated_log(public_rows(self.log.read_bytes()), self.permit, None, {})

    def test_delivery_with_signature_and_oci_objects(self):
        ciphertext = b"do-not-store"
        delivery = dict(statement=dict(ciphertext_sha384=sha384(ciphertext).hexdigest()))
        self.status, self.payload = 200, encode(dict(receipt=delivery, jwe=ciphertext.hex()))
        self.assertEqual(self.request("kbs", KEY_RELEASE, self.body), (200, self.payload))

        def get(kind, data):
            digest = sha256(data).hexdigest()
            directory = self.root / (kind[:-1] + "-")
            directory.mkdir(exist_ok=True)
            (directory / digest).write_bytes(data)
            status, content = self.request("registry", "/v2/team/app/" + kind + "/sha256:" + digest)
            self.assertEqual((status, content), (200, data))
            return digest

        app, signature = (get("manifests", v) for v in (b"app", b"signature"))
        body, config, layer = (get("blobs", v) for v in (b"payload", b"config", b"layer"))
        # Like image-rs, never fetch the empty config of the Cosign signature manifest.
        empty = sha256(b"{}").hexdigest()
        pins = dict(
            manifest_sha256=app,
            signature_artifact_sha256=signature,
            scope=dict(config_sha256=config),
            registry_objects=[app, signature, body, empty, layer, config],
        )
        log = self.log.read_bytes()
        rows = public_rows(log)
        isolated_log(rows, self.permit, delivery, pins)
        # Fetching that empty config is fine too.
        isolated_log(rows + [dict(kind="registry", namespace="blobs", sha256=empty)], self.permit, delivery, pins)
        # Every other pinned object is still required, and nothing foreign is allowed.
        for missing in (app, signature, body, layer, config):
            with self.subTest(missing=missing), self.assertRaisesRegex(ValueError, "incomplete OCI pull"):
                isolated_log([r for r in rows if r.get("sha256") != missing], self.permit, delivery, pins)
        foreign = dict(kind="registry", namespace="blobs", sha256=sha256(b"other").hexdigest())
        with self.assertRaisesRegex(ValueError, "incomplete OCI pull"):
            isolated_log(rows + [foreign], self.permit, delivery, pins)
        # The empty blob never stands in for the image config or a layer.
        for pinned in (dict(pins, scope=dict(config_sha256=empty)),
                       dict(pins, registry_objects=[app, signature, body, empty, config])):
            with self.assertRaisesRegex(ValueError, "missing signature, config or encrypted layer"):
                isolated_log(rows, self.permit, delivery, pinned)
        self.assertEqual(self.requested, [(KEY_RELEASE, self.body)])
        for value in (b"synthetic guest", ciphertext, ciphertext.hex().encode(), self.body, self.payload):
            self.assertNotIn(value, log)
