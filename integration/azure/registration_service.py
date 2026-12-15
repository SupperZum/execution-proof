"""Enroll verified Azure archives from a private sender against fixed verifier-side inputs."""
import argparse
from hashlib import sha256
from http.server import BaseHTTPRequestHandler
import json
import os
import tempfile
from pathlib import Path
import re
import ssl
import subprocess

from archive_delivery import authority_values, enrollment, register_context
from azure_verifier import AzureVerifier, event
from collector import PACK_LIMIT, TRUST_LIMIT, Rejected, Unavailable, bounded, encode
from tls_api import PrivateServer


class Enrollment:
    def __init__(self, cfg, *, sidecar=False):
        self.reader_context = cfg.get("reader_context")
        self.trust = encode(json.loads(bounded(Path(cfg["trust"]), TRUST_LIMIT)))
        self.issuer = cfg.get("tenant_issuer_tls")
        if bool(self.issuer) == bool(cfg.get("intent")):
            raise ValueError("select one source of tenant enrollment")
        self.intent = None if self.issuer else json.loads(bounded(Path(cfg["intent"]), 16384))
        self.expected = json.loads(bounded(Path(cfg["expected"]), 16384)) if cfg.get("expected") else None
        self.authority = cfg.get("expectations_authority_tls")
        if (self.expected is None) == (self.authority is None):
            raise ValueError("select one independent source of execution expectations")
        self.registrar_tls = Path(cfg["registrar_tls"])
        engine = AzureVerifier
        if sidecar:
            from aks_replay import ArchiveVerifier
            engine = ArchiveVerifier
        self.verifier = engine(*(Path(cfg[k]) for k in ("runtime", "manifest", "policy")))

    def selected_intent(self):
        if self.intent is None:
            from pod_issuer import remote
            confirmed = remote(self.issuer, confirmed=True)
            self.binding = confirmed["binding"]
            self.intent = confirmed["intent"]
        return self.intent

    def register(self, pack):
        expected = self.expected if self.authority is None else authority_values(
            self.authority, "execution-expectations", [self.intent["statement"]["attempt_id"]])
        if self.issuer and (self.binding["attempt_id"] != self.intent["statement"]["attempt_id"]
                            or self.binding["caa"]["container_id"] != expected["container_id"]
                            or any(self.binding["caa"][k].lower() != value.lower()
                                   for k, value in json.loads(self.trust)["hardware"]["vm"].items())):
            raise Rejected("independent CRI confirmation differs")
        verdict = self.verifier.replay(pack, self.trust, self.intent, expected)
        context = enrollment(self.intent, expected, verdict)
        event(pack, context, verdict)
        if self.reader_context:
            target = Path(self.reader_context)
            with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
                source = Path(tmp) / "challenge.json"
                with source.open("xb") as f:
                    f.write(encode(context))
                    f.flush()
                    os.fsync(f.fileno())
                try:
                    os.link(source, target)
                except FileExistsError:
                    if target.read_bytes() != encode(context):
                        raise Rejected("different reader context")
                fd = os.open(target.parent, os.O_DIRECTORY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        register_context(self.registrar_tls, context["attempt_id"], self.trust, encode(context))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_HEAD(self):
        if self.path != "/v1/ready" or sha256(self.connection.getpeercert(binary_form=True)).hexdigest() != self.server.sender_pin:
            return self.send_error(403)
        self.send_response(204)
        self.end_headers()

    def do_PUT(self):
        service = self.server.enrollment
        if sha256(self.connection.getpeercert(binary_form=True)).hexdigest() != self.server.sender_pin:
            return self.send_error(403)
        try:
            attempt = service.selected_intent()["statement"]["attempt_id"]
        except (ValueError, KeyError, OSError):
            return self.send_error(503)
        if self.path != f"/v1/attempts/{attempt}/pack":
            return self.send_error(404)
        sizes = self.headers.get_all("Content-Length") or []
        if self.headers.get("Transfer-Encoding") or len(sizes) != 1 or not re.fullmatch(r"[0-9]{1,8}", sizes[0]):
            return self.send_error(411)
        size = int(sizes[0])
        if not 0 < size <= PACK_LIMIT:
            return self.send_error(413)
        try:
            pack = self.rfile.read(size)
            if len(pack) != size:
                return self.send_error(400)
            service.register(pack)
        except Rejected:
            return self.send_error(422)
        except (Unavailable, OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired):
            return self.send_error(503)
        self.send_response(204)
        self.end_headers()


def server(cfg, *, sidecar=False):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(cfg["cert"], cfg["tls_key"])
    context.load_verify_locations(cfg["client_ca"])
    context.verify_mode = ssl.CERT_REQUIRED
    pin = cfg["sender_sha256"]
    if not re.fullmatch(r"[0-9a-f]{64}", pin):
        raise ValueError("invalid sender certificate fingerprint")
    registration = Enrollment(cfg, sidecar=sidecar)
    listener = PrivateServer((cfg["host"], cfg["port"]), Handler)
    listener.context, listener.sender_pin, listener.enrollment = context, pin, registration
    return listener


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    with server(json.loads(parser.parse_args().config.read_bytes())) as listener:
        listener.serve_forever()
