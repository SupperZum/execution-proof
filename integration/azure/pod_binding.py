"""Enroll a Pod alias and verify its execution against independent Kubernetes, CRI and ARM data."""
import argparse
import json
from pathlib import Path
import secrets
import sqlite3
from contextlib import closing
import subprocess
import time

from arm_identity import readback, uuid_text
from caa_binding import _attempt_id, bind_caa, digest_syntax, identifier, recheck_arm


def pod_scope(selection, pod, sandbox):
    meta = pod["metadata"]
    cri = sandbox["status"]
    if (meta.get("deletionTimestamp") or
            any(meta[k] != selection[k] or cri["metadata"][k] != selection[k]
                for k in ("name", "namespace", "uid"))):
        raise ValueError("Pod selection, Kubernetes API and CRI sandbox differ")
    uuid_text(selection["uid"])
    digest = digest_syntax(selection["manifest_sha256"], 64)
    images = [c["image"] for c in pod["spec"]["containers"]
              if c["name"] == selection["container_name"]]
    if len(images) != 1 or not images[0].endswith("@sha256:" + digest):
        raise ValueError("Pod does not pin the selected container image")
    return {field: identifier(selection[field]) for field in
            ("name", "namespace", "uid", "container_name", "manifest_sha256")} | {
                "sandbox_id": identifier(cri["id"]), "node": identifier(pod["spec"]["nodeName"])}


def enroll(state, job_id, selection, pod, sandbox, caa, arm, container_id, peer, now):
    # The caller supplies the independently authorized job ID across relists.
    # Store the first nonce and immutable scope atomically before issuing the intent.
    scope = pod_scope(selection, pod, sandbox)
    with closing(sqlite3.connect(state, timeout=5)) as db, db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("CREATE TABLE IF NOT EXISTS attempts (job TEXT PRIMARY KEY, binding TEXT NOT NULL)")
        db.execute("BEGIN IMMEDIATE")
        saved = db.execute("SELECT binding FROM attempts WHERE job=?", (identifier(job_id),)).fetchone()
        nonce = json.loads(saved[0])["caa"]["nonce"] if saved else secrets.token_hex(32)
        vm = bind_caa(caa, arm, sandbox_id=scope["sandbox_id"], container_id=container_id,
                      nonce=nonce, peer=peer, now=now)
        binding = {"job_id": job_id, "pod": scope, "caa": vm,
                   "forwarder_sha384": digest_syntax(caa["forwarder_sha384"], 96)}
        binding["attempt_id"] = _attempt_id(b"qlad.azure-snp.pod-attempt.v1", binding)
        if saved:
            if json.loads(saved[0]) != binding:
                raise ValueError("attempt already belongs to another Pod, task or VM incarnation")
        else:
            db.execute("INSERT INTO attempts VALUES(?,?)", (job_id, json.dumps(binding)))
        return binding


def check(binding, selection, pod, sandbox, container, listed, arm, pack, verified, now):
    scope = pod_scope(selection, pod, sandbox)
    vm = binding["caa"]
    recheck_arm(vm, arm, now)
    record = pack["execution"]["record"]
    cid = vm["container_id"]
    attempt = _attempt_id(b"qlad.azure-snp.pod-attempt.v1",
                          {k: v for k, v in binding.items() if k != "attempt_id"})
    status = container["status"]
    rows = [r for r in listed["containers"] if r["id"] == cid]
    image_ref = status["imageRef"].split("@")[-1]
    if (scope != binding["pod"] or scope["sandbox_id"] != vm["sandbox_id"]
            or len(rows) != 1 or rows[0]["podSandboxId"] != scope["sandbox_id"]
            or status["id"] != cid or status["metadata"]["name"] != scope["container_name"]
            or status["labels"].get("io.kubernetes.pod.uid") != scope["uid"]
            or image_ref != "sha256:" + scope["manifest_sha256"]
            or pack["signed_intent"]["statement"]["selected_manifest_sha256"] != scope["manifest_sha256"]
            or pack["signed_intent"]["statement"]["attempt_id"] != attempt
            or verified["attempt_id"] != attempt or binding["attempt_id"] != attempt
            or verified["event_id"] != record["event_id"] or verified["claim"] != "exec_committed"
            or verified["status"] != "verified_exec" or record["task"]["container_id"] != cid):
        raise ValueError("execution differs from independent Pod enrollment")


def run(*cmd):
    return json.loads(subprocess.check_output(cmd, timeout=30))


def observe(job, caa_file, cid=None):
    selected = job["selection"]
    pod = run("kubectl", "--kubeconfig", job["kubeconfig"], "--namespace", selected["namespace"],
              "get", "pod", selected["name"], "-o", "json")
    if pod["metadata"]["uid"] != selected["uid"]:
        raise ValueError("selected Pod was replaced")
    if job.get("node_tls"):
        from node_evidence import query
        if pod["spec"]["nodeName"] != job["node_name"]:
            raise ValueError("node evidence endpoint belongs to a different node")
        observed = query(job["node_tls"], selected["uid"], cid)
    else:
        caa = json.loads(Path(caa_file).read_bytes())
        cri = ["crictl", "--runtime-endpoint", job["cri_endpoint"]]
        sid = caa["sandbox_id"]
        observed = {"caa": caa, "sandbox": run(*cri, "inspectp", "-o", "json", sid)}
        if cid is not None:
            observed["container"] = run(*cri, "inspect", "-o", "json", cid)
            observed["listed"] = run(*cri, "ps", "-a", "--pod", sid, "-o", "json")
    return pod, observed


def capsule_inputs(binding, path=None, *, supplied=None):
    from hashlib import sha384
    fields = {k: v for k, v in binding.items() if k != "attempt_id"}
    if binding["attempt_id"] != _attempt_id(b"qlad.azure-snp.pod-attempt.v1", fields):
        raise ValueError("Pod enrollment digest differs from authorized attempt")
    if supplied is None:
        with Path(path).open("rb") as source:
            raw = source.read((128 << 10) + 1)
    else:
        raw = supplied.encode("utf-8")
    if len(raw) > 128 << 10 or sha384(raw).hexdigest() != binding["forwarder_sha384"]:
        raise ValueError("forwarder configuration differs from enrollment")
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=True), raw.decode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--job", type=Path, required=True)
    parser.add_argument("--arm", type=Path, help="previously authenticated ARM readback for offline checks")
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--pack", type=Path)
    args = parser.parse_args()
    job = json.loads(args.job.read_bytes())
    selected = job["selection"]
    if args.arm:
        arm = json.loads(args.arm.read_bytes())
    else:
        azure = job["azure"]
        arm = readback(azure["resource_id"], azure["image_id"], azure["location"], azure["sku"],
                       managed_identity=True, client_id=azure["client_id"])
    binding = None
    if args.pack:
        with closing(sqlite3.connect(args.state.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            row = db.execute("SELECT binding FROM attempts WHERE job=?", (job["job_id"],)).fetchone()
            if row is None:
                raise ValueError("no prior enrollment for this job")
            binding = json.loads(row[0])
    cid = binding["caa"]["container_id"] if binding else None
    pod, observed = observe(job, job.get("caa_readback"), cid)
    caa, sandbox = observed["caa"], observed["sandbox"]
    if binding is None:
        binding = enroll(args.state, job["job_id"], selected, pod, sandbox, caa, arm,
                         job["container_id"], job["private_peer"], int(time.time()))
    else:
        if (binding["forwarder_sha384"] != caa["forwarder_sha384"]
                or binding["caa"]["vm_id"] != caa["vm_id"]):
            raise ValueError("forwarder or VM incarnation differs from enrollment")
        cid = binding["caa"]["container_id"]
        current, listed = observed["container"], observed["listed"]
        policy = json.loads(Path(job["verifier_config"]).read_bytes())
        if policy["trust"]["hardware"]["vm"] != arm["vm"]:
            raise ValueError("verifier trust does not select the current ARM VM")
        verdict = run(job["verifier"], "replay-archive", job["verifier_config"], job["signed_intent"],
                      job["expected_execution"], str(args.pack))
        check(binding, selected, pod, sandbox, current, listed, arm,
              json.loads(args.pack.read_bytes()), verdict, int(time.time()))
    print(json.dumps(binding, sort_keys=True))


if __name__ == "__main__":
    main()
