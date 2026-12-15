"""Test-only OCI origin and KBS frontend for a single closed Azure fault case."""

import argparse
from contextlib import closing
import hashlib
from http.client import HTTPException, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import socket
import ssl
import sys
from threading import Lock, Thread

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from qualification.release_log import observation

KEY_RELEASE = "/kbs/launch/azure-snp/v1/key-release"
LIMIT = 128 << 10


def address(value):
    ip = IPv4Address(value)
    if not ip.is_private or ip.is_unspecified or ip.is_link_local or ip.is_reserved:
        raise ValueError("expected a private endpoint")
    return str(ip)


class Backend(HTTPSConnection):
    """Use the approved address for transport and verify the service name with its private CA."""

    def __init__(self, cfg):
        context = ssl.create_default_context(cafile=cfg["kbs_ca"])
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        super().__init__(cfg["kbs_name"], cfg["kbs_port"], timeout=10, context=context)
        self.fixed = address(cfg["kbs_ip"])

    def connect(self):
        with closing(socket.create_connection((self.fixed, self.port), self.timeout)) as client:
            self.sock = self._context.wrap_socket(client, server_hostname=self.host)


class Audit:
    def __init__(self, path):
        self.path, self.lock = path, Lock()
        # Never mix the log of a previous qualification session with this one.
        with path.open("xb") as file:
            os.fchmod(file.fileno(), 0o600)

    def append(self, row):
        with self.lock, self.path.open("ab") as out:
            out.write(json.dumps(row, separators=(",", ":")).encode() + b"\n")
            out.flush()
            os.fsync(out.fileno())


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, value=b"", content="application/json", digest=None):
        self.send_response(status)
        self.send_header("Content-Length", str(len(value)))
        self.send_header("Content-Type", content)
        if digest:
            self.send_header("Docker-Content-Digest", "sha256:" + digest)
        self.end_headers()
        self.wfile.write(value)

    def do_GET(self):
        match = re.fullmatch(r"/v2/team/app/(manifests|blobs)/sha256:([a-f0-9]{64})", self.path)
        if self.server.role != "registry" or not match:
            return self.reply(404)
        kind, digest = match.groups()
        path = Path(self.server.cfg["oci"]) / ("manifest-" if kind == "manifests" else "blob-") / digest
        if not path.is_file() or path.is_symlink():
            return self.reply(404)
        with path.open("rb") as src:
            data = src.read((64 << 20) + 1)
        if len(data) > 64 << 20 or hashlib.sha256(data).hexdigest() != digest:
            return self.reply(500)
        content = (
            "application/vnd.oci.image.manifest.v1+json" if kind == "manifests" else "application/octet-stream"
        )
        self.server.audit.append(dict(kind="registry", namespace=kind, sha256=digest))
        self.reply(200, data, content, digest)

    def do_POST(self):
        lengths = self.headers.get_all("Content-Length", [])
        if (
            self.server.role != "kbs"
            or self.path != KEY_RELEASE
            or self.headers.get_all("Transfer-Encoding")
            or len(lengths) != 1
            or not re.fullmatch("[0-9]{1,6}", lengths[0])
            or not 0 < int(lengths[0]) <= LIMIT
        ):
            return self.reply(400)
        message = self.rfile.read(int(lengths[0]))
        if len(message) != int(lengths[0]):
            return self.reply(400)
        try:
            # Check the request shape before dispatch. No retries on an ambiguous write.
            observation(message, 0, b"")
            with closing(Backend(self.server.cfg)) as connection:
                connection.request("POST", KEY_RELEASE, message, {"Content-Type": "application/json"})
                response = connection.getresponse()
                payload = response.read(LIMIT + 1)
                self.server.audit.append(observation(message, response.status, payload))
                status = response.status
        except (OSError, HTTPException, ValueError, KeyError, TypeError):
            self.server.audit.append(dict(kind="incomplete"))
            return self.reply(502)
        self.reply(status, payload)


class Origin(ThreadingHTTPServer):
    def get_request(self):
        connection, endpoint = super().get_request()
        try:
            connection.settimeout(10)
            return self.tls.wrap_socket(connection, server_side=True), endpoint
        except BaseException:
            connection.close()
            raise

    def handle_error(self, request, client_address):
        self.audit.append(dict(kind="incomplete"))


def origin(cfg, audit, role):
    if role not in ("registry", "kbs"):
        raise ValueError("unknown frontend")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(cfg["cert"], cfg["key"])
    listener = Origin((address(cfg["listen"]), cfg[role + "_listen_port"]), Handler)
    listener.tls, listener.audit, listener.cfg, listener.role = context, audit, cfg, role
    return listener


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("log", type=Path)
    options = parser.parse_args()
    os.umask(0o077)
    config = json.loads(options.config.read_bytes())
    output = Audit(options.log)
    with origin(config, output, "registry") as registry, origin(config, output, "kbs") as kbs:
        Thread(target=registry.serve_forever, daemon=True).start()
        kbs.serve_forever()
