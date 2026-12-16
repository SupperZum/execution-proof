"""Generate the per-role service inputs for one independently enrolled AKS Pod."""

from argparse import ArgumentParser
from hashlib import sha384
import json
import os
from pathlib import Path
import re
import shutil
import time
from uuid import UUID

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


parser = ArgumentParser(description=__doc__)
parser.add_argument("inputs", type=Path, help="prepared public qualification material")
parser.add_argument("enrollment", type=Path)
parser.add_argument("pki", type=Path)
parser.add_argument("output", type=Path)
parser.add_argument("--collector-preflight", action="store_true", help="Render collector and controller client without a Pod or VM")
parser.add_argument("--role", choices=("controller", "authority", "verifier", "pod-issuer", "collector"),
                    help="Render only this host's inputs for an approved AKS reservation")
args = parser.parse_args()
if args.collector_preflight and args.role not in (None, "controller", "collector"):
    parser.error("unexpected preflight role")
os.umask(0o077)
args.output.mkdir()


def read(path):
    return json.loads(path.read_bytes())


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x") as out:
        print(json.dumps(value, indent=2), file=out)


def copy(role, label, source, name=None):
    if args.role and args.role != role:
        return absolute(label, name or source.name)
    destination = folder(role, label, name or source.name)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        if destination.read_bytes() != source.read_bytes():
            raise ValueError("role file collision")
    else:
        shutil.copyfile(source, destination)
    return absolute(label, destination.name)


def folder(role, label, name):
    base = args.output / role / "etc/onb17/acceptance"
    return base / label / name


def absolute(label, name):
    return "/etc/onb17/acceptance/" + label + "/" + name


def setting(role, label, name, value):
    if not args.role or args.role == role:
        write(folder(role, label, name), value)
    return absolute(label, name)


if args.role:
    from aks_config import enrollment
    cfg = enrollment(args)
else:
    cfg = read(args.enrollment)
job = cfg["job"]
if not re.fullmatch(r"aks-[a-f0-9]{28}" if args.role and not args.collector_preflight else r"accept-[a-z0-9-]{1,30}", job):
    raise ValueError("invalid enrollment identifier")
if (job == "accept-preflight") != args.collector_preflight:
    raise ValueError("accept-preflight requires collector preflight mode")
subscription = str(UUID(cfg["subscription"]))
gallery = cfg["gallery"]
group = cfg["resource_group"].lower()
if not re.fullmatch(r"[a-z0-9_.-]{1,90}" if args.role else r"onb17az-aks-[a-z0-9-]{1,60}", group):
    raise ValueError("invalid private acceptance group")
scope = f"/subscriptions/{subscription}/resourcegroups/{group}/providers/microsoft.compute/"
if not gallery.lower().startswith(scope + "galleries/"):
    raise ValueError("gallery is outside the private test scope")
if not args.collector_preflight:
    selection = cfg["selection"]
    UUID(selection["uid"])
    name_pattern = "[a-z0-9](?:[a-z0-9-]{0,47}[a-z0-9])?" if args.role else "[a-z0-9][a-z0-9-]{0,61}[a-z0-9]"
    if not re.fullmatch(name_pattern, selection["name"]):
        raise ValueError("invalid Pod hostname")
    registry = cfg["approved_acr_repository"]
    if not re.fullmatch(r"[a-z0-9]{5,50}(-[a-z0-9]+)?\.azurecr\.io/acceptance/encrypted-app", registry):
        raise ValueError("unexpected ACR repository")
    suffix = "@sha256:" + selection["manifest_sha256"]
    if selection["image"] != registry + suffix or not re.fullmatch("[0-9a-f]{64}", selection["manifest_sha256"]):
        raise ValueError("Pod and approved ACR manifest differ")
    preparation = read(args.inputs / "preparation.json")
    if ((not args.role and preparation["registry_repository"] != "registry.test:18443/team/app") or
            preparation["signature_artifact_sha256"] != cfg["approved_cosign_artifact_sha256"]):
        raise ValueError("internal pull or pinned Cosign artifact differs")
    selection["internal_image"] = preparation["registry_repository"] + suffix
    # Match the canonical VM identity emitted by ARM readback.
    vm = {
        "resource_id": cfg["vm"]["resource_id"].lower(),
        "vm_id": str(UUID(cfg["vm"]["vm_id"])),
    }
    initial = cfg["initial_observation"]
    if (not re.fullmatch("[0-9a-f]{64}", selection["sandbox_id"])
            or initial["sandbox"] != selection["sandbox_id"] or initial["pod_uid"] != selection["uid"]
            or initial["private_ip"] != cfg["private_ip"] or initial["region"] != "eastus"
            or any(initial[k].lower() != vm[k] for k in vm)):
        raise ValueError("initial observation differs from selected Pod or VM")
    vm_group = cfg["vm_resource_group"].lower() if args.role else group
    vm_prefix = f"/subscriptions/{subscription}/resourcegroups/{vm_group}/providers/microsoft.compute/"
    if not vm["resource_id"].startswith(vm_prefix + "virtualmachines/"):
        raise ValueError("enrollment is outside the private test scope")
profile = cfg.get("profile", "aks")
scenario = cfg.get("scenario", "stock")
if (scenario not in {"stock", "post-pull-eperm", "kbs-denial"}
        or (profile == "fault") != (scenario == "post-pull-eperm")
        or gallery.lower() != cfg["approved_gallery"][profile].lower()):
    raise ValueError("scenario and qualified Gallery profile differ")
if profile not in {"aks", "fault"}:
    raise ValueError("unknown qualified image profile")

boot = read(args.inputs / profile / "config.json")
pod_policy = read(args.inputs / profile / "snp-role.json")
release = pod_policy["encrypted"]["release"]
if ((not args.collector_preflight and release["manifest_sha256"] != selection["manifest_sha256"])
        or not pod_policy.get("azure_pod_network")):
    raise ValueError("manifest or measured KBS key changed")
keys = read(args.inputs / "signer-keys.json")
if (set(keys) != {"tenant","collector","authority","policy","kbs"}
        or len({bytes(v) for v in keys.values()})!=5 or any(len(v)!=32 or not any(v) for v in keys.values())
        or keys["policy"]!=boot["roots"]["kbs_proof_public_key"]
        or keys["kbs"]!=release["kbs_proof_public_key"]):
    raise ValueError("invalid AKS policy, KBS or ACK key")
public = serialization.load_pem_public_key((args.inputs / "collector.pem").read_bytes())
if (not isinstance(public, Ed25519PublicKey)
        or list(public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)) != keys["collector"]
        or read(args.inputs / "preparation.json")["collector_public_key"] != keys["collector"]
        or keys["tenant"] != pod_policy["tenant_public_key"]
        or keys["authority"] != boot["roots"]["authority_public_key"]):
    raise ValueError("signer and measured public keys differ")
from qualification.stand import verify_render
verify_render(args, cfg, keys)
pins = read(args.inputs / "pki-pins.json")["roles"]
from aks_trust import public_policy
trust = public_policy(args.inputs, profile)
if args.role and cfg["profile_sha384"] != trust["profile_sha384"]:
    raise ValueError("stock hardware profile differs from scheduler")
paths = {"controller": "controller", "pod-issuer": "pod-issuer", "authority": "authority",
         "verifier": "verifier", "collector": "collector"}
for role in (("controller", "collector") if args.collector_preflight else paths):
    copy(role, "tls", args.pki / "ca.crt")


def pin(name):
    return pins[name]["der_sha256"]


ports = {"authority": 17441, "pod-issuer": 17442, "verifier": 17443, "collector": 17444, "node-evidence": 17445}


def endpoint(role, cert, server):
    for suffix in (".crt", ".key"):
        copy(role, "tls", args.pki / (cert + suffix))
    return setting(role, "tls", cert + "-to-" + server + ".json", {
        "url": route_url(server),
        "ca": absolute("tls", "ca.crt"), "cert": absolute("tls", cert + ".crt"), "key": absolute("tls", cert + ".key"),
    })


def route_url(server):
    host = pins[server]["dns"] if args.role else server + ".onb17.test"
    if args.role == "verifier" and server == "collector":
        host = cfg.get("collector_service", host)
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]", host):
        raise ValueError("invalid role host")
    return f"https://{host}:{ports[server]}"


def server(role):
    bind = cfg["addresses"][role]
    return {"host": bind, "port": ports[role], "client_ca": absolute("tls", "ca.crt"),
            "cert": copy(role, "tls", args.pki / (role + ".crt")),
            "tls_key": copy(role, "tls", args.pki / (role + ".key"))}


def storage(role):
    journal = cfg["journal"].copy()
    containers = journal.pop("containers")
    if set(containers)!={"authority","collector","pod-issuer"} or len(set(containers.values()))!=3:
        raise ValueError("journal writer collision")
    return {**journal, "container":containers[role], "minimum_retention_days": 1, "subscription_id": subscription,
            "identity_client_id": cfg["clients"][role]}


def azure(role):
    return {"image_id": gallery, "location": "eastus", "sku": "Standard_DC2as_v5",
            "client_id": cfg["clients"][role], "lifecycle_client_id": cfg["clients"][role]}


def pod(role, tls_name):
    suffix = "/var/lib/onb17-" + role
    return {"node_identity":cfg.get("node_identity"), "selection": selection, "job_id": job, "node_name": cfg["node"],
            "kubeconfig": absolute("tls", "kubeconfig"), "state": f"{suffix}/{job}.binding.sqlite",
            "session_database": f"{suffix}/{job}.session.sqlite",
            "node_tls": endpoint(role, tls_name, "node-evidence")}


def bare(role, target, value):
    if not args.role or args.role == role:
        write(args.output / role / "etc/onb17" / target / (job + ".json"), value)


def agent(role, key):
    socket = f"/run/onb17-signer-relay-{role}/agent.sock"
    return setting(role, "signer", key + ".agent.json", {"socket": socket, "public_key": keys[key]})


for role in (("collector",) if args.collector_preflight else ("authority", "pod-issuer", "collector")):
    copy(role, "signer", args.inputs / "signer-ca.pem")
    setting(role, "signer", "relay.json", {
        "endpoint": "https://" + (cfg["signer_address"] if args.role else "10.67.18.4") + ":4443/sign",
        "tls_ca": absolute("signer", "signer-ca.pem"),
        "resource": cfg["signer_resource"], "socket": f"/run/onb17-signer-relay-{role}/agent.sock",
    })

runtime = "/opt/onb17/runtime"
manifest = "/opt/onb17/runtime.sha384"
collector = "collector"
tls = server(collector)
tls["key"] = tls.pop("tls_key")
prefixes = ["az-"]
tls["clients"] = {
    pin(name): {"roles": [role], "prefixes": prefixes} for name, role in (
        ("archive-sender", "sender"), ("verifier-registrar", "registrar"), ("archive-relay", "relay"),
        ("independent-reader", "reader"), ("archive-recovery", "recovery"),
    )
}
bare(collector, collector, {
    **storage(collector), "scratch": "/var/lib/onb17-collector",
    "signing_agent": agent(collector, collector), "signing_binary": "/opt/onb17/bin/azure-snp-agent-sign",
    "tls": setting(collector, job, "tls.json", tls), "runtime": runtime, "manifest": manifest,
    "policy": setting(collector, job, "policy.json", trust),
})
if args.collector_preflight:
    endpoint("controller", "archive-sender", "collector")
    print(json.dumps({"job": job, "collector_preflight": True}))
    raise SystemExit(0)

attempt_trust = {**trust, "hardware": {**trust["hardware"], "vm": vm}}
payload = read(args.inputs / "tenant-intent.json")
payload.pop("attempt_id", None)
if any(payload[k] != boot[k] for k in ("authority", "tenant", "launch_policy_sha384", "image_policy_sha384")):
    raise ValueError("intent and measured guest policy differ")
template = read(args.inputs / "template/capsule.json")
launch = template["launch"]
raw = bytes(launch["effective_spec"])
binding = launch["expected_grant"]["binding"]
if (sha384(raw).hexdigest() != payload["effective_launch_sha384"]
        or binding["effective_launch_sha384"] != payload["effective_launch_sha384"]
        or payload["selected_manifest_sha256"] != release["manifest_sha256"]):
    raise ValueError("unsigned template substitution")
spec = json.loads(raw)
if spec["process"]["env"] != ["HOME=/"]:
    raise ValueError("unexpected initial process environment")
spec["process"]["env"] = ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                          "HOSTNAME=" + selection["name"], "HOME=/"]
raw = json.dumps(spec, separators=(",", ":"), sort_keys=True).encode()
launch["effective_spec"] = list(raw)
binding["effective_launch_sha384"] = payload["effective_launch_sha384"] = sha384(raw).hexdigest()
binding["selected_manifest_sha256"] = release["manifest_sha256"]
payload["validity"] = cfg["validity"] if args.role else {
    "not_before": int(time.time()) - 15, "expires": int(time.time()) + 900}
issuer_tls = endpoint("controller", "controller-issuer", "pod-issuer")
bare("pod-issuer", "pod-issuer", {
    **server("pod-issuer"), **storage("pod-issuer"), "statement": setting("pod-issuer", job, "statement.json", payload),
    "job": pod("pod-issuer", "issuer-node"), "vm": vm, "azure": azure("pod-issuer"),
    "controller_sha256": pin("controller-issuer"), "reader_sha256": [pin("authority-issuer"), pin("verifier-issuer")],
    "signer": ["/opt/onb17/bin/azure-snp-agent-sign", "tenant-intent", agent("pod-issuer", "tenant"),
               "{statement}", "{signed}"],
})

worker = "/opt/onb17/bin/azure-snp-hardware-verifier"
hardware = {"trust": attempt_trust, "worker_path": worker, "worker_sha384": cfg["worker_sha384"],
            "capacity": 8, "ttl_seconds": 180}
authority = "authority"
work = job + "/launch" if args.role else "launch"
copy(authority, work + "/inputs", args.inputs / profile / "config.json")
copy(authority, work + "/inputs", args.inputs / profile / "snp-role.json")
for key in (("authority", "policy") if args.role in (None, authority) else ()):
    reference = agent(authority, key)
    value = read(folder(authority, "signer", Path(reference).name))
    setting(authority, work + "/keys", key + ".agent.json", value)
setting(authority, work + "/template", "capsule.json", template)
copy(authority, work + "/template", args.inputs / "template/receipt.json")
bare(authority, authority, {
    **server(authority), **storage(authority), "require_agent_signing": True, "key": absolute("signer", "authority.agent.json"),
    "binary": "/opt/onb17/bin/azure-snp-authority", "launch_binary": "/opt/onb17/bin/azure-snp-launch",
    "launch_work": absolute(work, "").rstrip("/"), "launch_template": absolute(work, "template"),
    "scratch": "/var/lib/onb17-authority", "policy": setting(authority, job, "hardware.json", hardware),
    "tenant_issuer_tls": endpoint(authority, "authority-issuer", "pod-issuer"),
    "client_sha256": pin("controller-authority"), "expectations_reader_sha256": pin("verifier-authority"),
})

verifier = "verifier"
bare(verifier, verifier, {
    "reader_context": f"/var/lib/onb17-verifier/{job}.challenge.json",
    **server(verifier), "sender_sha256": pin("archive-sender"), "runtime": runtime, "manifest": manifest,
    "policy": setting(verifier, job, "policy.json", trust), "trust": setting(verifier, job, "trust.json", attempt_trust),
    "tenant_issuer_tls": endpoint(verifier, "verifier-issuer", "pod-issuer"),
    "expectations_authority_tls": endpoint(verifier, "verifier-authority", "authority"),
    "registrar_tls": endpoint(verifier, "verifier-registrar", "collector"),
})

controller = "controller"
for name in ("server.der", "server-key.der"):
    copy(controller, "relay/keys", args.inputs / "relay" / name)
copy(controller, "relay/keys", args.inputs / "relay" / "management-server.key", name="server.key")
bridge = setting(controller, job, "bridge.json", {
    "listen": (cfg["addresses"][controller] if args.role else "10.67.17.4") + ":15151",
    "peer": cfg["private_ip"], "tls_certificate_der": absolute("relay/keys", "server.der"),
    "tls_key_pkcs8_der": absolute("relay/keys", "server-key.der"),
})
reader = "/opt/onb17/runtime/opt/onb17/trusted/bin/azure-snp-hardware-verifier"
controller_policy = setting(controller, job, "hardware.json", {**hardware, "worker_path": reader})
trust_bytes = json.dumps(attempt_trust, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
publication = {"job": job, "uid": selection["uid"], "manifest_sha256": selection["manifest_sha256"],
               "trust_sha384": sha384(trust_bytes).hexdigest()}
archive = {"publication": publication, "outbox": f"/var/lib/onb17-controller/{job}.outbox", "timeout_seconds": 150,
           "origin": f"/var/lib/onb17-controller/{job}",
           "public_key": copy(controller, job, args.inputs / "collector.pem")}
bare(controller, "outbox", {
    **archive, "job": job, "verifier_tls": endpoint(controller, "archive-sender", "verifier"),
    "sender_tls": endpoint(controller, "archive-sender", "collector"),
})
bare(controller, controller, {
    "authority_config": controller_policy, "authority": "/opt/onb17/bin/azure-snp-authority",
    "verifier_config": controller_policy, "verifier": "/opt/onb17/bin/azure-snp-authority",
    "azure": azure(controller), "caa": {"already_booting": True}, "bridge_config": bridge,
    **({"qualification_exec_errno": True} if profile == "fault" else {}),
    **({"expected_rejection": ["kbs_key_release"]} if scenario == "kbs-denial" else {}),
    "pod": {**pod(controller, "controller-node"), "initial_observation": cfg["initial_observation"],
             "tenant_issuer_tls": issuer_tls, "echo_probe": scenario == "stock", "scenario": scenario},
    "authority_tls": endpoint(controller, "controller-authority", "authority"),
    "socket_dir": f"/run/onb17-pod-session-{job}", "work": "/etc/onb17/acceptance/relay",
    "archive": archive, "rpc": "/opt/onb17/bin/kata-azure-compute-rpc",
})
if args.role in (None, controller):
    root = args.output / controller
    sender = read(root / f"etc/onb17/outbox/{job}.json")
    for field, target in (("verifier_tls", "verifier"), ("sender_tls", "collector")):
        route = read(root / sender[field].lstrip("/"))
        if route["url"] != route_url(target):
            raise ValueError("archive route collision")
print(json.dumps({"job": job, "selected_pod_uid": selection["uid"], "profile": profile,
                  "base_trust_sha384": sha384(json.dumps(trust, sort_keys=True).encode()).hexdigest()}))
