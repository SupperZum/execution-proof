"""Serve bounded CAA and CRI readbacks to the enrolled private AKS controller."""
import argparse
from contextlib import closing
import hashlib
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import re
import select
import time
import ssl
import stat
import subprocess
import sys

from arm_identity import uuid_text

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))
from tls_api import Endpoint, PrivateServer

ID = re.compile(r"[0-9a-f]{64}")
MAX_FRAME = 256 << 10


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
            raise ValueError("node evidence unavailable")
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


def collect(cfg, uid, cid, run, *, public_only=False):
    uuid_text(uid)
    rows = run("pods", "--namespace", cfg["namespace"], "--label", f"io.kubernetes.pod.uid={uid}",
               "-o", "json")["items"]
    selected = [r for r in rows if r["metadata"]["uid"] == uid and r["metadata"]["namespace"] == cfg["namespace"]]
    if len(selected) != 1 or not ID.fullmatch(selected[0]["id"]):
        raise ValueError("no unique CRI sandbox for enrolled Pod")
    sid = selected[0]["id"]
    status = run("inspectp", "-o", "json", sid)["status"]
    meta = {key: status["metadata"][key] for key in ("name", "namespace", "uid")}
    if (status["id"] != sid or meta["namespace"] != cfg["namespace"] or meta["uid"] != uid
            or any(meta[key] != selected[0]["metadata"][key] for key in meta)):
        raise ValueError("sandbox changed during readback")
    file = Path(cfg["caa_dir"]) / (hashlib.sha256(sid.encode()).hexdigest() + ".json")
    caa = json.loads(read_file(file, 16 << 10))
    if caa["sandbox_id"] != sid:
        raise ValueError("CAA and CRI differ")
    result = {"caa": caa, "sandbox": {"status": {"id": sid, "metadata": meta}}}
    if cid is None and public_only:
        return result
    if cid is None:
        apf = read_file(Path(cfg["pods_dir"]) / sid / "apf.json", 128 << 10)
        if hashlib.sha384(apf).hexdigest() != caa["forwarder_sha384"]:
            raise ValueError("APF bytes differ from CAA provisioning receipt")
        forwarder = json.loads(apf)
        if not isinstance(forwarder, dict) or forwarder.get("tls-server-key"):
            raise ValueError("node evidence requires the pre-enrolled relay TLS profile")
        result["forwarder"] = apf.decode("utf-8")
    else:
        if not ID.fullmatch(cid):
            raise ValueError("invalid container selector")
        records = run("ps", "-a", "--pod", sid, "-o", "json")["containers"]
        matches = [r for r in records if r["id"] == cid and r["podSandboxId"] == sid]
        if len(matches) != 1:
            raise ValueError("container does not belong to the enrolled sandbox")
        task = run("inspect", "-o", "json", cid)["status"]
        if task["id"] != cid or task["labels"]["io.kubernetes.pod.uid"] != uid:
            raise ValueError("container changed during readback")
        result["container"] = {"status": {"id": cid, "imageRef": task["imageRef"],
            "metadata": {"name": task["metadata"]["name"]}, "labels": {"io.kubernetes.pod.uid": uid}}}
        result["listed"] = {"containers": [{"id": cid, "podSandboxId": sid}]}
    return result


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
        try:
            cfg = self.server.cfg
            def run(*args):
                deadline = time.monotonic() + 15
                with subprocess.Popen([cfg["crictl"], "--runtime-endpoint", cfg["cri_endpoint"], *args],
                                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
                    try:
                        data = bytearray()
                        while len(data) <= 4 << 20:
                            left = deadline - time.monotonic()
                            if left <= 0 or not select.select([child.stdout], [], [], left)[0]:
                                raise ValueError("CRI read timeout")
                            chunk = os.read(child.stdout.fileno(), 65536)
                            if not chunk:
                                if child.wait(timeout=max(0, deadline - time.monotonic())):
                                    raise ValueError("CRI query failed")
                                return json.loads(data)
                            data.extend(chunk)
                        raise ValueError("CRI read exceeds bound")
                    finally:
                        if child.poll() is None:
                            child.kill()
            wire = json.dumps(collect(cfg, *match.groups(), run, public_only=public_only), separators=(",", ":")).encode()
            if len(wire) > MAX_FRAME:
                raise ValueError("node evidence too large")
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            return self.send_error(409)
        self.send_response(200)
        self.send_header("Content-Length", str(len(wire)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(wire)


def main():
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
