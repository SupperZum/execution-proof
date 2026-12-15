"""Enroll a Pod alias and verify its execution against independent Kubernetes, CRI and ARM data."""
import argparse
import json
from pathlib import Path
import secrets
import re
import sys
import sqlite3
from contextlib import closing
import subprocess
import time

from arm_identity import readback, uuid_text
from caa_binding import _attempt_id, bind_caa, digest_syntax, identifier, recheck_arm


def audit(source, **fields):
    # Only public identifiers and fixed status codes, never a request body or APF.
    safe = {k: v for k, v in fields.items() if v is not None and
            (type(v) is int or isinstance(v, str) and re.fullmatch(r"[a-zA-Z0-9_.:-]{1,128}", v))}
    print(json.dumps(dict(source=source, unix_ns=time.time_ns(), **safe)), file=sys.stderr, flush=True)


def compare(source, actual, expected):
    failures = []
    for field, value in expected.items():
        if field not in actual:
            failures.append(field + "=missing")
        elif actual[field] != value or type(actual[field]) is not type(value):
            failures.append(field + "=conflict")
    if failures:
        raise ValueError(f"{source} at {time.time_ns()}: " + ", ".join(failures))


def selected_pod(selection, pod):
    meta = pod.get("metadata", {})
    for field in ("uid", "name", "namespace", "container_name", "image"):
        if not selection.get(field):
            raise ValueError("selection." + field + "=missing")
    compare("kubernetes.metadata", meta, {k: selection[k] for k in ("uid","namespace","name")})
    if meta.get("deletionTimestamp") is not None:
        audit("kubernetes.metadata", uid=meta["uid"], deletionTimestamp=meta["deletionTimestamp"])
        raise ValueError("kubernetes.metadata.deletionTimestamp=present")
    spec = pod.get("spec", {})
    containers = spec.get("containers", [])
    if len(containers) != 1:
        raise ValueError("kubernetes.spec.containers=ambiguous_or_missing")
    compare("kubernetes.container", containers[0], {"name":selection["container_name"], "image":selection["image"]})
    return spec


def pod_scope(selection, pod, sandbox):
    spec = selected_pod(selection, pod)
    cri = sandbox.get("status", {})
    compare("cri.metadata", cri.get("metadata", {}), {k: selection[k] for k in ("uid","namespace","name")})
    compare("cri.sandbox", cri, {"id":selection["sandbox_id"]})
    compare("kubernetes.spec", {"hostname":spec.get("hostname", selection["name"]), **spec},
            {"hostname":selection["name"], "restartPolicy":"Never"})
    uuid_text(selection["uid"])
    digest = digest_syntax(selection["manifest_sha256"], 64)
    if not selection.get("internal_image"):
        raise ValueError("selection.internal_image=missing")
    for key in ("image", "internal_image"):
        if not selection[key].endswith("@sha256:" + digest):
            raise ValueError("selection." + key + "=manifest_conflict")
    if not spec.get("nodeName"):
        raise ValueError("kubernetes.spec.nodeName=missing")
    # A qualified AKS run pins the config in the selected single-platform manifest.
    # Historical enrollments retain their original wire bytes and attempt IDs.
    config = {}
    if "config_sha256" in selection:
        config["config_sha256"] = digest_syntax(selection["config_sha256"], 64)
    return config | {"image": selection["image"], "internal_image": selection["internal_image"]} | {field: identifier(selection[field]) for field in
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


def check_image(scope, task, source, trace=None):
    """Check the kubelet request and the two different containerd readbacks."""
    where = "cri." + source
    spec = task.get("image")
    if not isinstance(spec, dict):
        raise ValueError(where + ": image=missing")
    ref = scope["image"]
    manifest = "sha256:" + scope["manifest_sha256"]
    if "config_sha256" not in scope:
        compare(where, spec, {"image": ref})
        if task.get("imageRef") not in (ref, manifest):
            raise ValueError(where + ".imageRef=missing_or_conflict")
        return

    config = "sha256:" + scope["config_sha256"]
    repo = ref.rsplit("@", 1)[0]
    def kind(obj, key):
        if key not in obj:
            return "missing"
        value = obj[key]
        if not isinstance(value, str):
            return "invalid"
        if value in (ref, manifest, config, ""):
            return {ref:"reference", manifest:"manifest", config:"config", "":"empty"}[value]
        if re.fullmatch(re.escape(repo) + r":[A-Za-z0-9_][A-Za-z0-9._-]{0,127}", value):
            return "repository_tag"
        return "other"

    fields = {key: kind(obj, key) for obj, key in (
        (spec, "image"), (spec, "userSpecifiedImage"), (task, "imageRef"), (task, "imageId"))}
    if trace is not None:
        # Only bounded categories enter diagnostics, never untrusted registry values.
        trace.setdefault("images", {})[source] = fields
    if source == "status":
        # A tag may replace the display name only. Both immutable identifiers
        # remain mandatory, as does the independently checked list row.
        compare(where, task, {"imageRef":ref, "imageId":config})
        if fields["image"] not in ("reference", "config", "repository_tag"):
            raise ValueError(where + ": image=conflict")
        if fields["userSpecifiedImage"] not in ("reference", "empty", "missing"):
            raise ValueError(where + ": userSpecifiedImage=conflict")
    else:
        compare(where, task, {"imageRef":config})
        if source == "list" or "imageId" in task:
            compare(where, task, {"imageId":config})
        # Kubelet may set Image to the resolved config digest. In that case
        # only UserSpecifiedImage can bind the exact repository and manifest.
        if fields["image"] not in ("config", "reference"):
            raise ValueError(where + ": image=conflict")
        if fields["image"] == "config" or "userSpecifiedImage" in spec:
            compare(where, spec, {"userSpecifiedImage":ref})


def check_container(scope, cid, listed, container=None, *, pending=False, trace=None):
    rows = listed["containers"]
    if not rows:
        raise ValueError("cri.ListContainers=empty")
    if len(rows) != 1:
        raise ValueError("cri.ListContainers=ambiguous")
    compare("cri.list", rows[0], {"podSandboxId":scope["sandbox_id"]})
    for source, task in [("pending" if pending else "list", rows[0])] + ([("status", container["status"])] if container else []):
        compare("cri." + source, task, {"id":cid})
        compare("cri." + source + ".metadata", task.get("metadata", {}), {"name":scope["container_name"],"attempt":0})
        compare("cri." + source + ".labels", task.get("labels", {}), {"io.kubernetes.pod.uid":scope["uid"]})
        check_image(scope, task, source, trace)


def running(scope, pod, cid):
    meta = pod.get("metadata", {})
    compare("kubernetes.running", meta, {k:scope[k] for k in ("uid","name","namespace")})
    if meta.get("deletionTimestamp") is not None:
        raise ValueError("kubernetes.running.deletionTimestamp=present")
    compare("kubernetes.spec",pod.get("spec", {}),{"nodeName":scope["node"]})
    status = pod.get("status", {})
    compare("kubernetes.status",status,{"phase":"Running"})
    matches = [r for r in status.get("containerStatuses", []) if r.get("name")==scope["container_name"]]
    if len(matches)!=1:
        raise ValueError("kubernetes.status.containerStatuses=ambiguous_or_missing")
    compare("kubernetes.status.container",matches[0],{"containerID":"containerd://"+cid,"restartCount":0})
    if not isinstance(matches[0].get("state",{}).get("running"),dict):
        raise ValueError("kubernetes.status.running=missing")


def confirm(binding, selection, pod, observed, arm, now, *, trace=None):
    scope = pod_scope(selection, pod, observed["sandbox"])
    vm, caa = binding["caa"], observed["caa"]
    recheck_arm(vm, arm, now)
    compare("caa", caa, {k: vm[k] for k in ("resource_id","vm_id","sandbox_id","image_version_id","private_ip")})
    compare("caa", caa, {"forwarder_sha384":binding["forwarder_sha384"]})
    compare("cri.status", observed["container"]["status"], {"state":"CONTAINER_RUNNING"})
    if scope != binding["pod"]:
        raise ValueError("enrollment.pod=conflict")
    check_container(scope, vm["container_id"], observed["listed"], observed["container"], trace=trace)
    running(scope, pod, vm["container_id"])


def check(binding, selection, pod, sandbox, container, listed, arm, pack, verified, now):
    scope = pod_scope(selection, pod, sandbox)
    vm = binding["caa"]
    recheck_arm(vm, arm, now)
    record = pack["execution"]["record"]
    cid = vm["container_id"]
    attempt = _attempt_id(b"qlad.azure-snp.pod-attempt.v1",
                          {k: v for k, v in binding.items() if k != "attempt_id"})
    check_container(scope, cid, listed, container)
    if (scope != binding["pod"] or scope["sandbox_id"] != vm["sandbox_id"]
            or pack["signed_intent"]["statement"]["selected_manifest_sha256"] != scope["manifest_sha256"]
            or pack["signed_intent"]["statement"]["attempt_id"] != attempt
            or verified["attempt_id"] != attempt or binding["attempt_id"] != attempt
            or verified["event_id"] != record["event_id"] or verified["claim"] != "exec_committed"
            or verified["status"] != "verified_exec" or record["task"]["container_id"] != cid):
        raise ValueError("execution differs from independent Pod enrollment")


def run(*cmd):
    return json.loads(subprocess.check_output(cmd, timeout=30, stderr=subprocess.DEVNULL))


def observe(job, caa_file, cid=None, *, nonce=None):
    selected = job["selection"]
    pod = run("kubectl", "--kubeconfig", job["kubeconfig"], "--namespace", selected["namespace"],
              "get", "pod", selected["name"], "-o", "json")
    audit("kubernetes.get", job=job["job_id"], uid=selected["uid"], cid=cid,
          resourceVersion=pod.get("metadata", {}).get("resourceVersion"))
    selected_pod(selected, pod)
    if job.get("node_tls"):
        from node_evidence import query
        if pod["spec"]["nodeName"] != job["node_name"]:
            raise ValueError("node evidence endpoint belongs to a different node")
        observed = query(job["node_tls"], selected["uid"], cid, nonce=nonce)
        if "node_identity" in job:
            compare("node", observed.get("node", {}), job["node_identity"])
            if nonce is not None:
                compare("node", observed, {"nonce":nonce})
        audit("node", job=job["job_id"], uid=selected["uid"], sandbox=selected["sandbox_id"],
              node_uid=observed.get("node", {}).get("uid"), boot=observed.get("node", {}).get("bootID"),
              vm=observed["caa"].get("vm_id"), count=len(observed["listed"]["containers"]))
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
