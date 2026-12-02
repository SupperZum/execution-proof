"""Scope a tenant-authorized workload to the pending CRI container exactly once."""
import argparse
from contextlib import closing
from hashlib import sha256, sha384
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import tempfile
import time

from arm_identity import readback
from blob_journal import BlobJournal
from caa_binding import _attempt_id, bind_caa
from pod_binding import observe, pod_scope

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))
from tls_api import Endpoint, PrivateServer

LIMIT = 32768


def encode(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def remote(endpoint, binding=None):
    with closing(Endpoint(Path(endpoint)).connection()) as conn:
        conn.request("GET" if binding is None else "PUT", "/v1/enrollment",
                     None if binding is None else encode(binding))
        r = conn.getresponse()
        body = r.read(LIMIT + 1)
        if r.status != 200 or len(body) > LIMIT:
            raise ValueError("independent tenant enrollment unavailable")
        return json.loads(body)


class Issuer:
    def __init__(self, cfg, journal=None):
        self.cfg = cfg
        self.job = cfg["job"]
        self.statement = json.loads(Path(cfg["statement"]).read_bytes())
        if "attempt_id" in self.statement or self.statement["selected_manifest_sha256"] != self.job["selection"]["manifest_sha256"]:
            raise ValueError("tenant enrollment requires an unassigned attempt and the approved manifest")
        scope = sha384(encode(["azure-pod-issuer-v1", self.statement["tenant"], self.job["job_id"]])).hexdigest()
        self.policy = sha384(encode([self.statement, self.job["selection"], cfg["vm"],
                                     cfg["azure"]["image_id"], self.job["node_name"]])).hexdigest()
        self.log = journal if journal is not None else BlobJournal(cfg, scope, LIMIT)

    def registered(self):
        row = self.log.request("signed-intent")
        if row is None:
            raise LookupError("tenant enrollment pending")
        item = json.loads(row)
        if item["policy"] != self.policy:
            raise ValueError("tenant policy changed for this job")
        return item

    def validate(self, binding, now):
        cfg, job = self.cfg, self.job
        selected = job["selection"]
        pod, observations = observe(job, None)
        scope = pod_scope(selected, pod, observations["sandbox"])
        caa = observations["caa"]
        cloud = cfg["azure"]
        arm = readback(cfg["vm"]["resource_id"], cloud["image_id"], cloud["location"], cloud["sku"],
                       managed_identity=True, client_id=cloud["client_id"])
        if arm["vm"] != cfg["vm"]:
            raise ValueError("independent ARM enrollment changed")
        candidate = binding["caa"]
        vm = bind_caa(caa, arm, sandbox_id=scope["sandbox_id"], container_id=candidate["container_id"],
                      nonce=candidate["nonce"], peer=caa["private_ip"], now=now)
        fields = {"job_id": job["job_id"], "pod": scope, "caa": vm, "forwarder_sha384": caa["forwarder_sha384"]}
        if binding != {**fields, "attempt_id": _attempt_id(b"qlad.azure-snp.pod-attempt.v1", fields)}:
            raise ValueError("requested binding differs from independent tenant scope")

    def sign(self, statement):
        # The enrolled signer consumes the tenant-intent contract and verifies its own output.
        with tempfile.TemporaryDirectory() as tmp:
            source, destination = Path(tmp) / "statement", Path(tmp) / "signed"
            source.write_bytes(encode(statement))
            args = self.cfg["signer"]
            if not isinstance(args, list) or args.count("{statement}") != 1 or args.count("{signed}") != 1:
                raise ValueError("invalid tenant signer command")
            paths = {"{statement}": source, "{signed}": destination}
            subprocess.run([paths.get(arg, arg) for arg in args], check=True, timeout=15,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            with destination.open("rb") as f:
                raw = f.read(LIMIT + 1)
            if len(raw) > LIMIT:
                raise ValueError("oversized signer response")
            signed = json.loads(raw)
            if signed["statement"] != statement or not re.fullmatch("[a-f0-9]{128}", signed["signature"]):
                raise ValueError("signer returned another statement")
            return signed

    def enroll(self, binding):
        try:
            old = self.registered()
        except LookupError:
            old = None
        if old is not None:
            if old["binding"] != binding:
                raise ValueError("job already consumed")
            return old
        now = int(time.time())
        window = self.statement["validity"]
        if not window["not_before"] <= now < window["expires"]:
            raise ValueError("tenant job window closed")
        self.validate(binding, now)
        proposed = encode({"policy": self.policy, "binding": binding})
        # Reserve before signing. Competing replicas can only sign the committed binding.
        self.log.request("selected-binding", proposed)
        if self.log.request("selected-binding") != proposed:
            raise ValueError("another binding owns the job")
        signed = self.sign({**self.statement, "attempt_id": binding["attempt_id"]})
        self.log.request("signed-intent", encode({"policy": self.policy, "binding": binding, "intent": signed}))
        row = self.registered()
        if row["binding"] != binding or row["intent"] != signed:
            raise ValueError("signed enrollment conflicts with committed decision")
        return row


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def serve(self, write):
        if self.path != "/v1/enrollment":
            return self.send_error(404)
        fp = sha256(self.connection.getpeercert(binary_form=True)).hexdigest()
        cfg = self.server.issuer.cfg
        if fp != cfg["controller_sha256"] and (write or fp not in cfg["reader_sha256"]):
            return self.send_error(403)
        try:
            if write:
                lengths = self.headers.get_all("Content-Length") or []
                if self.headers.get("Transfer-Encoding") or len(lengths) != 1 or not re.fullmatch("[0-9]{1,5}", lengths[0]):
                    return self.send_error(400)
                length = int(lengths[0])
                if not 0 < length <= LIMIT:
                    return self.send_error(413)
                raw = self.rfile.read(length)
                if len(raw) != length:
                    return self.send_error(400)
                row = self.server.issuer.enroll(json.loads(raw))
            else:
                row = self.server.issuer.registered()
            body = encode(row)
        except KeyError:
            return self.send_error(422)
        except LookupError:
            return self.send_error(404)
        except (ValueError, TypeError):
            return self.send_error(409)
        except (OSError, subprocess.SubprocessError):
            return self.send_error(503)
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.serve(False)

    def do_PUT(self):
        self.serve(True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("config", type=Path)
    cfg = json.loads(p.parse_args().config.read_bytes())
    os.umask(0o077)
    if not cfg["job"].get("node_tls"):
        raise ValueError("tenant issuer requires independently authenticated node evidence")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cfg["cert"], cfg["tls_key"])
    ctx.load_verify_locations(cfg["client_ca"])
    ctx.verify_mode = ssl.CERT_REQUIRED
    with PrivateServer((cfg["host"], cfg["port"]), Handler) as server:
        server.context, server.issuer = ctx, Issuer(cfg)
        server.serve_forever()


if __name__ == "__main__":
    main()
