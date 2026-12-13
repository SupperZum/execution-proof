"""Scope a tenant-authorized workload to the pending CRI container exactly once."""
import argparse
from contextlib import closing
from hashlib import sha256, sha384
from http.server import BaseHTTPRequestHandler
import json
import logging
import http.client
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
from caa_binding import _attempt_id, _fresh, bind_caa
from pod_binding import observe, pod_scope, check_container, compare, audit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))
from tls_api import Endpoint, PrivateServer

LIMIT = 32768


def encode(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


LOG = logging.getLogger(__name__)
PHASES = {"request", "journal", "node", "arm", "window", "binding", "signer", "cri", "response"}


def remote(endpoint, binding=None, *, confirmed=False):
    path = "/v1/confirmed" if confirmed else "/v1/enrollment"
    start = time.monotonic()
    try:
        with closing(Endpoint(Path(endpoint)).connection()) as conn:
            conn.request("GET" if binding is None else "PUT", path,
                         None if binding is None else encode(binding))
            r = conn.getresponse()
            body = r.read(LIMIT + 1)
            phase = r.getheader("X-Enrollment-Phase")
            phase = phase if phase in PHASES else "response"
            attempt = binding.get("attempt_id") if binding else None
            if not re.fullmatch("az-[0-9a-f]{32}", str(attempt)):
                attempt = None
            if r.status != 200 or len(body) > LIMIT:
                raise ValueError(f"tenant enrollment HTTP {r.status} phase={phase} "
                                 f"attempt={attempt} elapsed_ms={round((time.monotonic()-start)*1000)}")
            return json.loads(body)
    except (OSError, http.client.HTTPException):
        raise ValueError("tenant enrollment transport unavailable") from None


class Issuer:
    def __init__(self, cfg, journal=None):
        self.cfg = cfg
        self.job = cfg["job"]
        self.statement = json.loads(Path(cfg["statement"]).read_bytes())
        if "attempt_id" in self.statement or self.statement["selected_manifest_sha256"] != self.job["selection"]["manifest_sha256"]:
            raise ValueError("tenant enrollment requires an unassigned attempt and the approved manifest")
        scope = sha384(encode(["azure-pod-issuer-v1", self.statement["tenant"], self.job["job_id"]])).hexdigest()
        self.policy = sha384(encode([self.statement, self.job["selection"], cfg["vm"],
                                     cfg["azure"]["image_id"], self.job["node_name"], self.job.get("node_identity")])).hexdigest()
        self.log = journal if journal is not None else BlobJournal(cfg, scope, LIMIT)

    def registered(self):
        row = self.log.request("signed-intent")
        if row is None:
            raise LookupError("tenant enrollment pending")
        item = json.loads(row)
        if item["policy"] != self.policy:
            raise ValueError("tenant policy changed for this job")
        return item

    def valid_time(self, trace, *observations):
        trace["phase"] = "window"
        now = int(time.time())
        window = self.statement["validity"]
        trace["remaining_s"] = window["expires"] - now
        if not window["not_before"] <= now < window["expires"]:
            raise ValueError("tenant job window closed")
        for source, value in zip(("caa", "arm"), observations):
            trace["phase"] = source if source == "arm" else "node"
            trace[source + "_age_s"] = now - value["readback_unix"]
            _fresh(value, now)
        return now

    def validate(self, binding, trace):
        cfg, job = self.cfg, self.job
        selected = job["selection"]
        trace["phase"] = "node"
        candidate = binding["caa"]
        nonce = candidate["nonce"]
        if not re.fullmatch("[0-9a-f]{64}", nonce):
            raise ValueError("invalid enrollment nonce")
        pod, observations = observe(job, None, nonce=nonce)
        scope = pod_scope(selected, pod, observations["sandbox"])
        caa = observations["caa"]
        cloud = cfg["azure"]
        trace["phase"] = "arm"
        arm = readback(cfg["vm"]["resource_id"], cloud["image_id"], cloud["location"], cloud["sku"],
                       managed_identity=True, client_id=cloud["client_id"])
        compare("arm", arm["vm"], cfg["vm"])
        now = self.valid_time(trace, caa, arm)
        trace["phase"] = "cri"
        if job.get("node_tls"):
            if "config_sha256" not in scope:
                raise ValueError("missing pinned OCI config digest")
            if not re.fullmatch("[0-9a-f]{64}", candidate["container_id"]):
                raise ValueError("invalid candidate CID")
            compare("node", observations, {"nonce":nonce})
            compare("node", observations.get("node", {}), job["node_identity"])
            listed = observations["listed"]["containers"]
            trace.update(count=len(listed), source="ListContainers" if listed else "ContainerMetadata")
            if "pending" in observations:
                listed = [*listed, observations["pending"]]
            check_container(scope, candidate["container_id"], {"containers":listed})
        elif "listed" in observations:
            check_container(scope, candidate["container_id"], observations["listed"])
        trace["phase"] = "binding"
        vm = bind_caa(caa, arm, sandbox_id=scope["sandbox_id"], container_id=candidate["container_id"],
                      nonce=candidate["nonce"], peer=caa["private_ip"], now=now)
        fields = {"job_id": job["job_id"], "pod": scope, "caa": vm, "forwarder_sha384": caa["forwarder_sha384"]}
        if binding != {**fields, "attempt_id": _attempt_id(b"qlad.azure-snp.pod-attempt.v1", fields)}:
            raise ValueError("requested binding differs from independent tenant scope")

        audit("issuer.binding", job=job["job_id"], uid=scope["uid"], sandbox=scope["sandbox_id"],
              vm=vm["vm_id"], cid=vm["container_id"], nonce=nonce, attempt=binding["attempt_id"])
        return caa, arm

    @staticmethod
    def evidence(pod, obs, arm, now, binding):
        # Retain only the fields used for independent replay, before guest Stop.
        scope = binding["pod"]
        selected = scope["container_name"]
        status, = (r for r in pod["status"]["containerStatuses"] if r["name"] == selected)
        public = {
            "metadata": {k: pod["metadata"][k] for k in ("name", "namespace", "uid")},
            "spec": {"nodeName": pod["spec"]["nodeName"], "restartPolicy": pod["spec"]["restartPolicy"],
                     "containers": [{"name": selected, "image": scope["image"]}]},
            "status": {"phase": pod["status"]["phase"], "containerStatuses": [
                {"name": selected, "restartCount": status["restartCount"], "containerID": status["containerID"],
                 "state": {"running": {}}}]},
        }
        caa = {k: obs["caa"][k] for k in ("resource_id", "vm_id", "image_version_id", "private_ip", "location",
                                          "size", "readback_unix", "sandbox_id", "forwarder_sha384")}
        return {"pod": public, "caa": caa, "arm": arm, "observed_at_unix": now,
                **{k: obs[k] for k in ("sandbox", "container", "listed", "node") if k in obs}}

    def confirmed(self, trace):
        # The guest can block CreateContainer on issuance. Only the second
        # read, after execution, authorizes registration. Persist for retries.
        trace["phase"] = "journal"
        row = self.registered()
        binding = row["binding"]
        from pod_binding import confirm
        saved = self.log.request("confirmed-binding")
        if saved is None:
            trace["phase"] = "node"
            pod, obs = observe(self.job, None, binding["caa"]["container_id"])
            trace["phase"] = "arm"
            cloud = self.cfg["azure"]
            arm = readback(self.cfg["vm"]["resource_id"], cloud["image_id"], cloud["location"],
                           cloud["sku"], managed_identity=True, client_id=cloud["client_id"])
            trace["phase"] = "cri"
            now = int(time.time())
            confirm(binding, self.job["selection"], pod, obs, arm, now)
            proof = encode({"policy": self.policy, "binding": binding,
                            "readback": self.evidence(pod, obs, arm, now, binding)})
            if len(proof) > LIMIT:
                raise ValueError("oversized CRI confirmation")
            trace["phase"] = "journal"
            self.log.request("confirmed-binding", proof)
            saved = self.log.request("confirmed-binding")
        proof = json.loads(saved)
        if proof["policy"] != self.policy or proof["binding"] != binding:
            raise ValueError("different confirmed binding")
        evidence = proof["readback"]
        if "node_identity" in self.job:
            compare("node", evidence.get("node", {}), self.job["node_identity"])
        confirm(binding, self.job["selection"], evidence["pod"], evidence, evidence["arm"],
                evidence["observed_at_unix"])
        return row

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

    def enroll(self, binding, trace=None):
        trace = {} if trace is None else trace
        trace["phase"] = "journal"
        try:
            old = self.registered()
        except LookupError:
            old = None
        if old is not None:
            if old["binding"] != binding:
                raise ValueError("job already consumed")
            return old
        self.valid_time(trace)
        observations = self.validate(binding, trace)
        proposed = encode({"policy": self.policy, "binding": binding})
        # Reserve before signing. Competing replicas can only sign the committed binding.
        self.valid_time(trace, *observations)
        trace["phase"] = "journal"
        self.log.request("selected-binding", proposed)
        if self.log.request("selected-binding") != proposed:
            raise ValueError("another binding owns the job")
        self.valid_time(trace, *observations)
        trace["phase"] = "signer"
        signed = self.sign({**self.statement, "attempt_id": binding["attempt_id"]})
        self.valid_time(trace, *observations)
        trace["phase"] = "journal"
        self.log.request("signed-intent", encode({"policy": self.policy, "binding": binding, "intent": signed}))
        row = self.registered()
        if row["binding"] != binding or row["intent"] != signed:
            raise ValueError("signed enrollment conflicts with committed decision")
        return row


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def serve(self, write):
        start = time.monotonic()
        trace = {"phase": "request", "unix_ns":time.time_ns()}

        def reject(status):
            LOG.warning("tenant enrollment HTTP %d %s elapsed_ms=%d", status, json.dumps(trace),
                        round((time.monotonic() - start) * 1000))
            self.send_response(status)
            self.send_header("X-Enrollment-Phase", trace["phase"])
            self.send_header("Content-Length", "0")
            self.end_headers()

        if self.path != "/v1/enrollment" and (write or self.path != "/v1/confirmed"):
            return reject(404)
        fp = sha256(self.connection.getpeercert(binary_form=True)).hexdigest()
        cfg = self.server.issuer.cfg
        if fp != cfg["controller_sha256"] and (write or fp not in cfg["reader_sha256"]):
            return reject(403)
        try:
            if write:
                lengths = self.headers.get_all("Content-Length") or []
                if self.headers.get("Transfer-Encoding") or len(lengths) != 1 or not re.fullmatch("[0-9]{1,5}", lengths[0]):
                    return reject(400)
                length = int(lengths[0])
                if not 0 < length <= LIMIT:
                    return reject(413)
                raw = self.rfile.read(length)
                if len(raw) != length:
                    return reject(400)
                binding = json.loads(raw)
                if not isinstance(binding, dict):
                    return reject(422)
                if re.fullmatch("az-[0-9a-f]{32}", str(binding.get("attempt_id"))):
                    trace["attempt"] = binding["attempt_id"]
                row = self.server.issuer.enroll(binding, trace)
            elif self.path == "/v1/confirmed":
                row = self.server.issuer.confirmed(trace)
            else:
                trace["phase"] = "journal"
                row = self.server.issuer.registered()
            body = encode(row)
        except KeyError:
            return reject(422)
        except LookupError:
            return reject(404)
        except (ValueError, TypeError) as error:
            if re.fullmatch(r"(?:cri|node|kubernetes|arm|caa|selection)[a-zA-Z0-9_ .,:=/+-]{1,250}", str(error)):
                trace["reason"] = str(error)
            return reject(409)
        except (OSError, http.client.HTTPException, subprocess.SubprocessError):
            return reject(503)
        LOG.warning("tenant enrollment HTTP 200 %s elapsed_ms=%d", json.dumps(trace), round((time.monotonic()-start)*1000))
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
    if not cfg["job"].get("node_tls") or not cfg["job"].get("node_identity"):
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
