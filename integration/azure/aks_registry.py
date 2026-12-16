"""Serve the pinned encrypted OCI on the measured registry origin and relay only the key release.

Runs on the shared service VM under its own account. The guest pins the registry
TLS roots and the two addresses (registry and KBS origin) in its measured policy;
the relay terminates TLS for both origins and forwards key release to the local KBS.
"""

import argparse
from contextlib import closing
from hashlib import sha256
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import socket
import ssl
from threading import Lock, Thread

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("oci", type=Path)
parser.add_argument("log", type=Path)
parser.add_argument("--listen", required=True)
parser.add_argument("--kbs", default="127.0.0.1:18454", help="local KBS address")
args = parser.parse_args()
KBS_HOST, KBS_PORT = args.kbs.rsplit(":", 1)
if not re.fullmatch(r"(10|127)\.[0-9.]+", args.listen) or KBS_HOST != "127.0.0.1":
    parser.error("registry and KBS stay on private addresses of this VM")
# The controller reads the relay log through the registry group for fault evidence
# (StateDirectoryMode=0750, unit UMask=0027): the log is group-readable, never world-readable.
os.umask(0o027)
log_lock = Lock()
KEY_RELEASE = "/kbs/launch/azure-snp/v1/key-release"
limit = 128 << 10


def log(row):
    with log_lock, args.log.open("a") as stream:
        stream.write(json.dumps(row, separators=(",", ":")) + "\n")


def kbs_row(request, status, payload):
    """Public digests only, never the request, token, JWE or response body."""
    from qualification.release_log import observation

    if status in (200, 403):
        try:
            return observation(request, status, payload)
        except (ValueError, KeyError, TypeError, AttributeError):
            pass
    return {"kind": "kbs", "status": status, "response_bytes": len(payload)}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *unused):
        pass

    def respond(self, status, payload=b"", headers=()):
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        match = re.fullmatch(r"/v2/team/app/(manifests|blobs)/sha256:([a-f0-9]{64})", self.path)
        if self.server.server_port != 18443 or not match:
            return self.respond(404)
        namespace, digest = match.groups()
        source = args.oci / ("manifest-" if namespace == "manifests" else "blob-") / digest
        if not source.is_file():
            return self.respond(404)
        value = source.read_bytes()
        if sha256(value).hexdigest() != digest:
            return self.respond(500)
        media = "application/vnd.oci.image.manifest.v1+json" if namespace == "manifests" else "application/octet-stream"
        log({"kind": "registry", "namespace": namespace, "sha256": digest})
        self.respond(200, value, (("Content-Type", media), ("Docker-Content-Digest", "sha256:" + digest)))

    def do_POST(self):
        lengths = self.headers.get_all("Content-Length", [])
        if (self.server.server_port != 18444 or self.path != KEY_RELEASE or self.headers.get("Transfer-Encoding")
                or len(lengths) != 1 or not lengths[0].isdecimal() or not 0 < int(lengths[0]) <= limit):
            return self.respond(400)
        request = self.rfile.read(int(lengths[0]))
        if len(request) != int(lengths[0]):
            return self.respond(400)
        upstream = ssl.create_default_context(cafile=str(args.oci / "root.pem"))
        upstream.minimum_version = ssl.TLSVersion.TLSv1_3
        try:
            with closing(http.client.HTTPSConnection("registry.test", int(KBS_PORT), timeout=10, context=upstream)) as remote:
                remote._create_connection = lambda _, timeout, source: socket.create_connection(
                    (KBS_HOST, int(KBS_PORT)), timeout, source)
                remote.request("POST", KEY_RELEASE, request, {"Content-Type": "application/json"})
                backend = remote.getresponse()
                payload = backend.read(limit + 1)
                if len(payload) > limit:
                    return self.respond(502)
                log(kbs_row(request, backend.status, payload))
                self.respond(backend.status, payload, (("Content-Type", "application/json"),))
        except (OSError, http.client.HTTPException):
            return self.respond(502)


tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.minimum_version = ssl.TLSVersion.TLSv1_3
tls.load_cert_chain(args.oci / "leaf.pem", args.oci / "leaf.key")
servers = []
for port in (18443, 18444):
    server = ThreadingHTTPServer((args.listen, port), Handler)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    servers.append(server)
Thread(target=servers[0].serve_forever, daemon=True).start()
servers[1].serve_forever()
