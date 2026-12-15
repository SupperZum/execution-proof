"""Serve bounded CAA and CRI readbacks to the enrolled private AKS controller."""
import argparse
from contextlib import closing
import hashlib
from ipaddress import IPv4Address, IPv4Network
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
PHASES = {"ContainerMetadata", "ListPodSandbox", "PodSandboxStatus", "CAAReadback", "APFReadback",
          "ListContainers", "ContainerStatus", "Response"}
REASONS = {"absent", "identity_mismatch", "ambiguous", "invalid", "file_missing",
           "io_error", "cri_failed", "cri_timeout", "cri_deadline", "cri_not_found",
           "too_large", "metadata_missing", "cri_forbidden", "metadata_timeout", "boot_changed"}


class EvidenceError(ValueError):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def query(config, uid, container=None, *, nonce=None):
    uuid_text(uid)
    if container is not None and not ID.fullmatch(container):
        raise ValueError("invalid CRI selector")
    path = f"/v1/pods/{uid}" + (f"/containers/{container}" if container else "")
    with closing(Endpoint(Path(config)).connection()) as conn:
        conn.request("GET", path, headers={"X-Enrollment-Nonce":nonce} if nonce else {})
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


def readiness(endpoint, uid, nonce):
    """Use a separate read-only TLS identity that cannot obtain workload data."""
    uuid_text(uid)
    if not ID.fullmatch(nonce):
        raise ValueError("invalid readiness nonce")
    client = Endpoint(Path(endpoint))
    client.context.minimum_version = ssl.TLSVersion.TLSv1_3
    with closing(client.connection()) as conn:
        conn.timeout = 8
        conn.request("GET", "/v1/readiness/"+uid, headers={"X-Readiness-Nonce":nonce})
        response = conn.getresponse()
        data = response.read((16 << 10)+1)
        if response.status != 200 or len(data) > 16 << 10:
            raise ValueError("node readiness unavailable")
        reply = json.loads(data)
        if reply["pod_uid"] != uid or reply["nonce"] != nonce:
            raise ValueError("wrong node readiness response")
        return reply


def ready_projection(cfg, uid, nonce):
    uuid_text(uid)
    if not ID.fullmatch(nonce):
        raise ValueError("invalid readiness nonce")
    doc = json.loads(read_file(Path(cfg["caa_dir"])/".aks-readiness.json", 12 << 10))
    node = cfg["node"]
    if (set(doc) != {"boot_id","uid","node","active","started_utc","checked_utc","identity","results"}
            or doc["boot_id"] != node["bootID"] or doc["node"] != node["name"]
            or node["bootID"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            or set(doc["identity"]) != {"appid","oid","tid","aud"}
            or set(doc["results"]) != {"outside","stock"}
            or any(set(row) - {"http","request_id","requested_id","returned_id","provisioned",
                               "replication","region_state","code"} for row in doc["results"].values())):
        raise ValueError("unexpected readiness record")
    uuid_text(doc["uid"])
    return dict(pod_uid=uid, nonce=nonce, node=node, probe=doc)


def project(task):
    return {**({"imageId": task["imageId"]} if "imageId" in task else {}),
            "id": task["id"], "imageRef": task["imageRef"],
            "image": {k: task["image"][k] for k in ("image", "userSpecifiedImage") if k in task["image"]},
            "metadata": {key: task["metadata"][key] for key in ("name", "attempt")},
            "labels": {"io.kubernetes.pod.uid": task["labels"]["io.kubernetes.pod.uid"]}}



def probe_self(cfg, uid, run):
    """Read only this DaemonSet container, before any workload is admitted."""
    uuid_text(uid)
    rows = run("ps", "--label", "io.kubernetes.pod.uid=" + uid, "-o", "json")["containers"]
    if len(rows) != 1 or not ID.fullmatch(rows[0]["id"]):
        raise EvidenceError("ambiguous")
    cid = rows[0]["id"]
    status = run("inspect", "--quiet", "-o", "json", cid)["status"]
    if status["state"] != "CONTAINER_RUNNING":
        raise EvidenceError("absent")
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    if boot != cfg["node"]["bootID"]:
        raise EvidenceError("boot_changed")
    result = {"uid":uid, "cid":cid, "boot":boot}
    for source, task in (("list", rows[0]), ("status", status)):
        row = project(task)
        if (row["id"] != cid or row["labels"]["io.kubernetes.pod.uid"] != uid
                or row["metadata"] != {"name":"evidence", "attempt":0}):
            raise EvidenceError("identity_mismatch")
        # Only fingerprints cross the logging boundary. Do not record the
        # contents of an unrecognized CRI field, even on a failed check.
        fields = {**row["image"], "imageRef":row["imageRef"], "imageId":row["imageId"]}
        if not all(isinstance(v, str) for v in fields.values()):
            raise EvidenceError("invalid")
        result[source] = {k:hashlib.sha256(v.encode()).hexdigest() for k,v in fields.items()}
    return result


def collect(cfg, uid, cid, run, *, public_only=False, trace=None):
    uuid_text(uid)
    trace = {} if trace is None else trace
    trace["phase"] = "ListPodSandbox"
    rows = run("pods", "--namespace", cfg["namespace"], "--label", f"io.kubernetes.pod.uid={uid}",
               "-o", "json")["items"]
    if len(rows) > 1:
        raise EvidenceError("ambiguous")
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
    meta = {}
    for key in ("name","namespace","uid"):
        original = selected[0]["metadata"].get(key)
        actual = status.get("metadata", {}).get(key)
        if not original or not actual or actual != original:
            trace.update(field=key, mismatch="missing" if not original or not actual else "conflict")
            raise EvidenceError("identity_mismatch")
        meta[key] = actual
    if status.get("id") != sid:
        trace["field"] = "sandbox_id"
        raise EvidenceError("identity_mismatch")
    if "node" in cfg and status.get("state")!="SANDBOX_READY":
        trace["field"] = "sandbox_state"
        raise EvidenceError("identity_mismatch")
    if status.get("state") in ("SANDBOX_READY", "SANDBOX_NOTREADY"):
        trace["sandbox_state"] = status["state"]
    trace["phase"] = "CAAReadback"
    file = Path(cfg["caa_dir"]) / (hashlib.sha256(sid.encode()).hexdigest() + ".json")
    caa = json.loads(read_file(file, 16 << 10))
    if caa["sandbox_id"] != sid:
        raise EvidenceError("identity_mismatch")
    result = {"caa": caa, "sandbox": {"status": {"id": sid, "metadata": meta}}}
    # ListContainers is a store read. Never query a pending task through
    # the shim while its CreateContainer is waiting for enrollment.
    trace["phase"] = "ListContainers"
    records = run("ps", "-a", "--pod", sid, "-o", "json")["containers"]
    trace["listed"] = len(records)
    if "node" in cfg:
        node = cfg["node"]
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        if boot != node["bootID"]:
            raise EvidenceError("boot_changed")
        result["node"] = node
        trace.update(node_uid=node["uid"], boot_id=boot)
        if public_only and cid is None and not records:
            trace["phase"] = "ContainerMetadata"
            try:
                raw = subprocess.check_output(["/usr/bin/cid-reader", uid, sid], timeout=4,
                                              stderr=subprocess.DEVNULL)
            except subprocess.TimeoutExpired:
                raise EvidenceError("metadata_timeout") from None
            except subprocess.CalledProcessError as error:
                trace["helper_code"] = error.returncode
                raise EvidenceError("metadata_missing") from None
            result["pending"] = json.loads(raw)
    if len(records) > 1:
        raise EvidenceError("ambiguous")

    if cid is None:
        result["listed"] = {"containers": [dict(project(r), podSandboxId=r["podSandboxId"]) for r in records]}
    if cid is None and public_only and "node" not in cfg:
        return result
    if cid is None:
        trace["phase"] = "APFReadback"
        apf = read_file(Path(cfg["pods_dir"]) / sid / "apf.json", 128 << 10)
        if hashlib.sha384(apf).hexdigest() != caa["forwarder_sha384"]:
            raise EvidenceError("identity_mismatch")
        forwarder = json.loads(apf)
        if not isinstance(forwarder, dict) or forwarder.get("tls-server-key"):
            raise ValueError("node evidence requires the pre-enrolled relay TLS profile")
        if not public_only:
            result["forwarder"] = apf.decode("utf-8")
    else:
        if not ID.fullmatch(cid):
            raise ValueError("invalid container selector")
        trace["phase"] = "ListContainers"
        matches = [r for r in records if r["id"] == cid and r["podSandboxId"] == sid]
        if not matches:
            foreign = any(r["id"] == cid for r in records)
            raise EvidenceError("identity_mismatch" if foreign else "absent")
        if len(matches) != 1:
            raise EvidenceError("ambiguous")
        trace["phase"] = "ContainerStatus"
        task = run("inspect", "--quiet", "-o", "json", cid)["status"]
        if task["id"] != cid or task["labels"]["io.kubernetes.pod.uid"] != uid:
            raise EvidenceError("identity_mismatch")
        result["container"] = {"status": dict(project(task), state=task["state"])}
        result["listed"] = {"containers": [dict(project(matches[0]), podSandboxId=sid)]}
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
                if b"PermissionDenied" in err:
                    raise EvidenceError("cri_forbidden")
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
        if self.path.startswith("/v1/readiness/"):
            cfg = self.server.cfg
            if peer != cfg.get("readiness_reader_sha256") or peer in (
                    cfg["client_sha256"],cfg.get("enrollment_reader_sha256")):
                return self.send_error(403)
            try:
                nonce, = self.headers.get_all("X-Readiness-Nonce",[])
                reply = ready_projection(cfg, self.path.removeprefix("/v1/readiness/"),nonce)
                wire = json.dumps(reply,separators=(",",":")).encode()
            except (OSError, KeyError, TypeError, ValueError, AttributeError, RecursionError):
                return self.send_error(503)
            self.send_response(200)
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(wire)))
            self.end_headers()
            self.wfile.write(wire)
            return
        public_only = peer != self.server.cfg["client_sha256"]
        if public_only and peer != self.server.cfg.get("enrollment_reader_sha256"):
            return self.send_error(403)
        match = re.fullmatch(r"/v1/pods/([0-9a-f-]{36})(?:/containers/([0-9a-f]{64}))?", self.path)
        if not match:
            return self.send_error(404)
        uid, cid = match.groups()
        cfg = self.server.cfg
        trace = {"unix_ns": time.time_ns(), "uid": uid, "container": cid, "phase": "ListPodSandbox"}
        started = time.monotonic()
        try:
            result = collect(cfg, uid, cid, lambda *args: run_cri(cfg, *args),
                             public_only=public_only, trace=trace)
            if public_only and not cid and "node" in cfg:
                nonce = self.headers.get("X-Enrollment-Nonce")
                if not ID.fullmatch(nonce or ""):
                    raise EvidenceError("invalid")
                result["nonce"] = nonce
                trace["nonce"] = nonce
                trace["cid_source"] = "containerd" if "pending" in result else "ListContainers"
                if result.get("pending", {}).get("oci_sha256"):
                    trace["oci_sha256"] = result["pending"]["oci_sha256"]
                candidate = result.get("pending") or result["listed"]["containers"][0]
                if ID.fullmatch(candidate["id"]):
                    trace["container"] = candidate["id"]
            trace["phase"] = "Response"
            wire = json.dumps(result, separators=(",", ":")).encode()
            if len(wire) > MAX_FRAME:
                raise EvidenceError("too_large")
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            if isinstance(exc, KeyError) and exc.args[0] in {
                    "id","name","namespace","uid","metadata","status","items","containers","imageRef","image",
                    "podSandboxId","attempt","labels","io.kubernetes.pod.uid","sandbox_id","forwarder_sha384"}:
                trace.update(field=exc.args[0],mismatch="missing")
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
        if public_only:
            trace["source"] = "issuer"
        LOG.info("node evidence HTTP 200 %s",
                     json.dumps(dict(trace, elapsed_ms=round((time.monotonic() - started) * 1000))))
        self.send_response(200)
        self.send_header("Content-Length", str(len(wire)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(wire)


def listener(cfg):
    if not cfg.get("bind_pod_ip"):
        return cfg["host"]
    address = IPv4Address(os.environ["ONB17_EVIDENCE_IP"])
    scopes = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    if address == IPv4Address(cfg["host"]) or not any(address in IPv4Network(c) for c in scopes):
        raise ValueError("expected the private Pod address outside the host namespace")
    return str(address)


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
    if "ONB17_PROBE_UID" in os.environ:
        for trial in range(4):
            try:
                record = probe_self(cfg, os.environ["ONB17_PROBE_UID"], lambda *args:run_cri(cfg, *args))
                LOG.info("node CRI self-check %s", json.dumps(record, separators=(",", ":")))
                break
            except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
                if trial == 3:
                    raise SystemExit("node CRI self-check unavailable") from None
                time.sleep(1)
    with PrivateServer((listener(cfg), cfg["port"]), Handler) as server:
        server.context, server.cfg = ctx, cfg
        server.serve_forever()


if __name__ == "__main__":
    main()
