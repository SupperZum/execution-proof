"""Derive role-local inputs from an approved deployment and an observed AKS allocation."""

from hashlib import sha384
from ipaddress import IPv4Address
import json
import time

from aks_guard import observed
from aks_lifecycle import allocation
from aks_scheduler import check, guest_scope, policy_check, profiles, verify_ticket
from qualification.stand import load, read

ROLE_CERTS = {
    "controller": {"controller-issuer", "controller-authority", "controller-node", "archive-sender"},
    "pod-issuer": {"pod-issuer", "issuer-node"},
    "authority": {"authority", "authority-issuer"},
    "verifier": {"verifier", "verifier-authority", "verifier-issuer", "verifier-registrar"},
    "collector": {"collector"},
}
# Measured guest inputs per approved image profile, in the renderer's folder names.
FOLDERS = {"stock": "aks", "fault": "fault"}
GUEST = ("config.json", "snp-role.json", "boot-reference.json")
PUBLIC = (
    *("aks/" + name for name in GUEST),
    "preparation.json",
    "tenant-intent.json",
    "template/capsule.json",
    "template/receipt.json",
    "collector.pem",
    "Milan.crl",
    "maa-pins.json",
    "pki-pins.json",
    "relay/server.der",
    "signer-ca.pem",
    "signer-keys.json",
)


def public_names(directory):
    """Public inputs a role receives: the fault profile's guest inputs only where it is approved."""
    return PUBLIC + (tuple("fault/" + name for name in GUEST) if (directory / "fault").exists() else ())


def public_pins(directory):
    # Only immutable public inputs. Key files never enter a receipt.
    return {name: sha384((directory / name).read_bytes()).hexdigest() for name in public_names(directory)}


def enrollment(args):
    now = time.time()
    stand = load(args.inputs, now)
    approved, dep = stand["policy"], stand["deployment"]
    scheduler = read(args.inputs / "scheduler-policy.json")
    settings = stand["autonomous"]
    policy_check(scheduler, settings["scheduler_sha384"])
    check(
        stand["jobs"] == ["accept-autonomy"]
        and set(approved["profiles"]) == profiles(scheduler["gallery"]) == set(dep["gallery"])
        and all(scheduler["gallery"][k] == dep["gallery"][k] for k in approved["profiles"])
        and settings["inputs"] == public_pins(args.inputs)
        and scheduler["packages"] == dep["packages"]
        and scheduler["node"] == dep["node"]
        and scheduler["cluster_id"].lower() == dep["cluster"].lower()
        and scheduler["scope"].lower() == dep["scope"].lower()
        and guest_scope(scheduler) == dep.get("guest_scope", dep["scope"])
        and scheduler["gallery"]["image"] == dep["loginServer"] + "/" + approved["images"]["aks-caa"]
        and scheduler["gallery"]["region"] == dep["region"]
        and scheduler["gallery"]["client"] == dep["caa_client"]
        and scheduler["gallery"]["object"] == dep["caa_object"]
        and scheduler["gallery"]["outside"] == dep["outside"]
        and scheduler["gallery"]["sku"] == "Standard_DC2as_v5"
        and scheduler["gallery"]["tenant"] == dep["tenant"]
        and scheduler["controller"]["identity"]["tenant"] == dep["tenant"]
        and scheduler["controller"]["identity"]["client"] == dep["clients"]["controller"]
        and dep["caa_client"] not in dep["clients"].values()
        and scheduler["config_sha256"] == approved["config_sha256"]
        and stand["not_before"] <= scheduler["not_before"] < scheduler["expires"] <= stand["expires"],
        "unauthorized autonomous deployment",
    )
    names = ROLE_CERTS[args.role]
    check(
        {p.name for p in args.pki.iterdir()}
        == {"ca.crt"} | {n + ext for n in names for ext in (".crt", ".key")},
        "unexpected TLS material for local role",
    )
    check(
        all(
            not p.is_symlink() and p.is_file() and (p.suffix != ".key" or not p.stat().st_mode & 0o077)
            for p in args.pki.iterdir()
        ),
        "role TLS files must be private regular files",
    )
    if args.role != "controller":
        check(
            not any(
                (args.inputs / "relay" / name).exists() for name in ("server-key.der", "management-server.key")
            ),
            "foreign bridge material",
        )
    raw = args.enrollment.read_bytes()
    check(0 < len(raw) <= 16 << 10, "invalid reservation size")
    msg = json.loads(raw)
    storage = dep["blob_scope"].split("/")
    scope = dep["scope"].split("/")
    check(
        len(scope) == 5 and len(storage) == 12 and scope[2].lower() == storage[2].lower(),
        "wrong deployment subscription",
    )
    signer = IPv4Address(settings["signer_address"])
    check(
        signer.is_private
        and not (signer.is_link_local or signer.is_loopback or signer.is_unspecified)
        and str(signer) not in dep["addresses"].values(),
        "signer must be separate",
    )
    common = dict(
        subscription=scope[2],
        resource_group=scope[4],
        vm_resource_group=guest_scope(scheduler).split("/")[-1],
        profile="aks",
        scenario="stock",
        approved_gallery={FOLDERS[k]: v for k, v in dep["gallery"].items()},
        gallery=dep["gallery"]["stock"],
        addresses=dep["addresses"],
        clients=dep["clients"],
        journal=dict(resource_group=storage[4], storage_account=storage[8], containers=dep["containers"]),
        signer_resource=dep["signer_resource"],
        signer_address=str(signer),
        profile_sha384=scheduler["profile_sha384"],
    )
    workloads = settings.get("workloads", {})
    if args.role == "verifier" and "collector" in workloads and "verifier" in workloads:
        from aks_coordination import service_address
        from aks_scheduler import LABEL

        namespace = workloads["collector"]["namespace"]
        check(
            LABEL.fullmatch(namespace)
            and namespace == workloads["verifier"]["namespace"]
            and workloads["collector"]["account"] == "proof-collector",
            "collector outside the verifier namespace",
        )
        common["collector_service"] = service_address("collector", stand, namespace)
    if args.collector_preflight:
        check(args.role in ("collector", "controller") and msg == {}, "preflight cannot accept an allocation")
        return dict(common, job="accept-preflight")
    check(set(msg) == {"ticket", "arm"}, "unexpected reservation fields")
    ticket, arm = msg["ticket"], msg["arm"]
    verify_ticket(scheduler, ticket, int(now))
    r = ticket["request"]
    # The signed policy bound this Pod name to its scenario and image profile.
    common.update(profile=FOLDERS[r["profile"]], scenario=r["scenario"], gallery=dep["gallery"][r["profile"]])
    observed(arm, now)
    allocation(guest_scope(scheduler), r["name"], r["uid"], arm["sandbox"], arm)
    address = IPv4Address(arm["private_ip"])
    check(
        address.is_private
        and not (address.is_link_local or address.is_loopback or address.is_unspecified)
        and arm["region"] == dep["region"]
        and r["image"] == dep["loginServer"] + "/" + approved["images"]["encrypted-app"],
        "wrong PodVM peer or image",
    )
    selection = {
        key: r[key]
        for key in ("name", "namespace", "uid", "image", "container_name", "manifest_sha256", "config_sha256")
    }
    return dict(
        **common,
        job=ticket["job"],
        initial_observation=arm,
        approved_acr_repository=r["image"].split("@")[0],
        approved_cosign_artifact_sha256=approved["cosign"],
        worker_sha384=approved["worker"],
        node=dep["node"]["name"],
        node_identity=dep["node"],
        private_ip=str(address),
        vm={key: arm[key] for key in ("resource_id", "vm_id")},
        selection=dict(selection, sandbox_id=arm["sandbox"]),
        validity=dict(not_before=ticket["issued"], expires=min(ticket["expires"], arm["stop_epoch"])),
    )
