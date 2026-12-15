from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import ssl
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from aks_receipts import ReceiptSigner, encode, field
from journal_collector import JournalStore
from collector import DOMAIN
from test_tls_api import issue


class Receipts(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.ca = root / "ca.crt"
        ca = issue(root, "ca")
        issue(root, "server", ca)
        issue(root, "signing", ca)
        self.pair = (root / "signing.crt", root / "signing.key")
        self.keys = Ed25519PrivateKey.generate()
        self.key = self.keys.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.subject = dict(
            version=1,
            purpose="execution-proof.collector.receipt",
            attempt_id="az-" + "a" * 32,
            event_id="9" * 64,
            record_sha384="1" * 96,
            pack_sha384="2" * 96,
            trust_sha384="3" * 96,
            challenge_sha384="4" * 96,
            verdict_sha384="5" * 96,
        )
        self.identity = Mock()
        self.identity.authorize.return_value = "Bearer local-test-assertion"
        self.audience = "api://" + str(uuid4())
        self.address = "10.77.0.4"
        self.signer = ReceiptSigner(self.identity, self.address, self.audience, self.ca, self.key, *self.pair)
        self.data = DOMAIN + encode(self.subject)

    def test_receipt_only(self):
        for bad in (
            b"other",
            self.data + b" ",
            DOMAIN + encode(dict(self.subject, purpose="different")),
            DOMAIN + encode(dict(self.subject, event_id="0" * 64)),
            DOMAIN + encode(dict(self.subject, extra=True)),
            DOMAIN + encode(dict(self.subject, attempt_id="unrelated")),
        ):
            with self.assertRaises(ValueError):
                self.signer.sign(bad)
        self.identity.authorize.assert_not_called()
        for address in ("127.0.0.1", "169.254.169.254", "8.8.8.8"):
            with self.assertRaises(ValueError):
                ReceiptSigner(self.identity, address, self.audience, self.ca, self.key, *self.pair)
        journal = Mock()
        journal.request.return_value = self.key
        JournalStore(journal, "").bind_signer(self.signer)
        journal.request.assert_any_call("collector-key", self.key)

    def test_tls_receipt_success_and_rejection(self):
        calls = []
        data = self.data
        header = b"\r" + field(field(b"ssh-ed25519") + field(self.key))
        reply = b"\x0e" + field(field(b"ssh-ed25519") + field(self.keys.sign(data)))
        cases = iter(
            (
                (200, reply),
                (200, reply[:-1] + bytes([reply[-1] ^ 1])),
                (200, reply + b"!"),
                (403, b""),
                (307, b""),
            )
        )

        class Server(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                calls.append(
                    (
                        self.path,
                        self.headers.get("Authorization") == "Bearer local-test-assertion",
                        self.rfile.read(int(self.headers["Content-Length"])) == header + field(data) + bytes(4),
                    )
                )
                status, body = next(cases)
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = self.enterContext(HTTPServer(("127.0.0.1", 0), Server))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.ca.parent / "server.crt", self.ca.parent / "server.key")
        context.load_verify_locations(cafile=self.ca)
        context.verify_mode = ssl.CERT_REQUIRED
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 3)
        self.addCleanup(server.shutdown)

        def local(address, port, **kwargs):
            self.assertEqual((address, port), (self.address, 4443))
            return HTTPSConnection("127.0.0.1", server.server_port, **kwargs)

        with patch("aks_receipts.HTTPSConnection", side_effect=local):
            self.assertEqual(self.signer.sign(data), self.keys.sign(data))
            for _ in range(4):
                with self.assertRaisesRegex(OSError, "signing unavailable"):
                    self.signer.sign(data)
        self.assertEqual(calls, [("/sign", True, True)] * 5)
        self.identity.authorize.assert_called_with(self.audience)
