"""Serve bounded CAA and CRI readbacks to the enrolled private AKS controller."""
import argparse
from contextlib import closing
import hashlib
from http.server import BaseHTTPRequestHandler
import json
import logging
import os
from pathlib import Path
import re
import select
import ssl
import stat
import subprocess
import sys
import time

from arm_identity import uuid_text

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))
from tls_api import Endpoint, PrivateServer

ID = re.compile(r"[0-9a-f]{64}")
MAX_FRAME = 256 << 10
LOG = logging.getLogger(__name__)
PHASES = {"ListPodSandbox", "PodSandboxStatus", "CAAReadback", "APFReadback",
          "ListContainers", "ContainerStatus", "Response"}
REASONS = {"absent", "identity_mismatch", "ambiguous", "invalid", "file_missing",
           "io_error", "cri_failed", "cri_timeout", "cri_deadline", "cri_not_found",
           "too_large"}


class EvidenceError(ValueError):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def query(config, uid, container=None):
    uuid_text(uid)
    if container is not None and not ID.fullmatch(container):
        raise ValueError("invalid CRI selector")
    path = f"/v1/pods/{uid}" + (f"/containers/{container}" if container else "")
    with closing(Endpoint(Path(config)).connection()) as conn:
        conn.request("GET", path)
        response = conn.getresponse()
        data = response.read(MAX_FRAME + 1)
        if response.status != 200 or len(data) > MAX_FRAME:
            phase = response.getheader("X-Node-Evidence-Phase")
            reason = response.getheader("X-Node-Evidence-Reason")
            phase = phase if phase in PHASES else "unknown"
            reason = reason if reason in REASONS else "unknown"
            raise ValueError(f"node evidence unavailable: HTTP {response.status}, {phase}/{reason}")
        return json.loads(data)


def read_file(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        meta = os.fstat(stream.fileno())
        if not stat.S_ISREG(meta.st_mode) or not 0 < meta.st_size <= limit:
            raise ValueError("invalid node evidence file")
        raw = stream.read(limit + 1)
        if len(raw) != meta.st_size:
            raise ValueError("node evidence changed during read")
        return raw


def collect(cfg, uid, cid, run, *, public_only=False, trace=None):
    uuid_text(uid)
    trace = {} if trace is None else trace
    trace["phase"] = "ListPodSandbox"
    rows = run("pods", "--namespace", cfg["namespace"], "--label", f"io.kubernetes.pod.uid={uid}",
               "-o", "json")["items"]
    selected = [r for r in rows if r["metadata"]["uid"] == uid and r["metadata"]["namespace"] == cfg["namespace"]]
    if not selected:
        raise EvidenceError("identity_mismatch" if rows else "absent")
    if len(selected) != 1:
        raise EvidenceError("ambiguous")
    sid = selected[0]["id"]
    if not ID.fullmatch(sid):
        raise EvidenceError("invalid")
    trace.update(phase="PodSandboxStatus", sandbox=sid)
    # Verbose status queries the task through the shim while guest CreateContainer
    # may be waiting for this readback. The identity fields are in standard status.
    status = run("inspectp", "--quiet", "-o", "json", sid)["status"]
    meta = {key: status["metadata"][key] for key in ("name", "namespace", "uid")}
    if (status["id"] != sid or meta["namespace"] != cfg["namespace"] or meta["uid"] != uid
            or any(meta[key] != selected[0]["metadata"][key] for key in meta)):
        raise EvidenceError("identity_mismatch")
    if status.get("state") in ("SANDBOX_READY", "SANDBOX_NOTREADY"):
        trace["sandbox_state"] = status["state"]
    trace["phase"] = "CAAReadback"
    file = Path(cfg["caa_dir"]) / (hashlib.sha256(sid.encode()).hexdigest() + ".json")
    caa = json.loads(read_file(file, 16 << 10))
    if caa["sandbox_id"] != sid:
        raise EvidenceError("identity_mismatch")
    result = {"caa": caa, "sandbox": {"status": {"id": sid, "metadata": meta}}}
    if cid is None and public_only:
        return result
    if cid is None:
        trace["phase"] = "APFReadback"
        apf = read_file(Path(cfg["pods_dir"]) / sid / "apf.json", 128 << 10)
        if hashlib.sha384(apf).hexdigest() != caa["forwarder_sha384"]:
            raise EvidenceError("identity_mismatch")
        forwarder = json.loads(apf)
        if not isinstance(forwarder, dict) or forwarder.get("tls-server-key"):
            raise ValueError("node evidence requires the pre-enrolled relay TLS profile")
        result["forwarder"] = apf.decode("utf-8")
    else:
        if not ID.fullmatch(cid):
            raise ValueError("invalid container selector")
        trace["phase"] = "ListContainers"
        records = run("ps", "-a", "--pod", sid, "-o", "json")["containers"]
        matches = [r for r in records if r["id"] == cid and r["podSandboxId"] == sid]
        if not matches:
            foreign = any(r["id"] == cid for r in records)
            raise EvidenceError("identity_mismatch" if foreign else "absent")
        if len(matches) != 1:
            raise EvidenceError("ambiguous")
        trace["phase"] = "ContainerStatus"
        task = run("inspect", "-o", "json", cid)["status"]
        if task["id"] != cid or task["labels"]["io.kubernetes.pod.uid"] != uid:
            raise EvidenceError("identity_mismatch")
        result["container"] = {"status": {"id": cid, "imageRef": task["imageRef"],
            "metadata": {"name": task["metadata"]["name"]}, "labels": {"io.kubernetes.pod.uid": uid}}}
        result["listed"] = {"containers": [{"id": cid, "podSandboxId": sid}]}
    return result


def run_cri(cfg, *args):
    # Classify bounded stderr without recording any of its contents.
    deadline = time.monotonic() + 15
    with subprocess.Popen([cfg["crictl"], "--runtime-endpoint", cfg["cri_endpoint"], *args],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        out, err = bytearray(), bytearray()
        streams = {child.stdout: (out, 4 << 20), child.stderr: (err, 16 << 10)}
        try:
            while streams:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise EvidenceError("cri_timeout")
                ready = select.select(list(streams), [], [], left)[0]
                if not ready:
                    raise EvidenceError("cri_timeout")
                for stream in ready:
                    chunk = os.read(stream.fileno(), 65536)
                    if not chunk:
                        del streams[stream]
                        continue
                    data, limit = streams[stream]
                    data.extend(chunk)
                    if len(data) > limit:
                        raise EvidenceError("too_large")
            if child.wait(timeout=max(0, deadline - time.monotonic())):
                if b"code = DeadlineExceeded" in err:
                    raise EvidenceError("cri_deadline")
                if b"code = NotFound" in err:
                    raise EvidenceError("cri_not_found")
                raise EvidenceError("cri_failed")
            return json.loads(out)
        except subprocess.TimeoutExpired:
            raise EvidenceError("cri_timeout") from None
        finally:
            if child.poll() is None:
                child.kill()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        peer = hashlib.sha256(self.connection.getpeercert(binary_form=True)).hexdigest()
        public_only = peer != self.server.cfg["client_sha256"]
        if public_only and peer != self.server.cfg.get("enrollment_reader_sha256"):
            return self.send_error(403)
        match = re.fullmatch(r"/v1/pods/([0-9a-f-]{36})(?:/containers/([0-9a-f]{64}))?", self.path)
        if not match:
            return self.send_error(404)
        uid, cid = match.groups()
        cfg = self.server.cfg
        trace = {"uid": uid, "container": cid, "phase": "ListPodSandbox"}
        started = time.monotonic()
        try:
            result = collect(cfg, uid, cid, lambda *args: run_cri(cfg, *args),
                             public_only=public_only, trace=trace)
            trace["phase"] = "Response"
            wire = json.dumps(result, separators=(",", ":")).encode()
            if len(wire) > MAX_FRAME:
                raise EvidenceError("too_large")
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            if isinstance(exc, EvidenceError):
                reason = exc.reason
            elif isinstance(exc, FileNotFoundError) and trace["phase"] in {"CAAReadback", "APFReadback"}:
                reason = "file_missing"
            else:
                reason = "io_error" if isinstance(exc, (OSError, subprocess.SubprocessError)) else "invalid"
            LOG.warning("node evidence HTTP 409 %s",
                        json.dumps(dict(trace, reason=reason, elapsed_ms=round((time.monotonic() - started) * 1000))))
            self.send_response(409)
            self.send_header("X-Node-Evidence-Phase", trace["phase"])
            self.send_header("X-Node-Evidence-Reason", reason)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if not public_only:
            LOG.info("node evidence HTTP 200 %s",
                     json.dumps(dict(trace, elapsed_ms=round((time.monotonic() - started) * 1000))))
        self.send_response(200)
        self.send_header("Content-Length", str(len(wire)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(wire)


def main():
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    cfg = json.loads(parser.parse_args().config.read_bytes())
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cfg["cert"], cfg["tls_key"])
    ctx.load_verify_locations(cfg["client_ca"])
    ctx.verify_mode = ssl.CERT_REQUIRED
    with PrivateServer((cfg["host"], cfg["port"]), Handler) as server:
        server.context, server.cfg = ctx, cfg
        server.serve_forever()


if __name__ == "__main__":
    main()
