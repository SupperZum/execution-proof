"""Compile an approved AKS installation from public evidence. Never load operator credentials."""

import argparse
from importlib import import_module
import json
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aks_config import ROLE_CERTS, public_pins
from aks_hosts import identity_base, plan as host_plan
from aks_node import resources
from aks_queue import checksum, encode
from aks_readiness import GALLERY_READER, caa_incarnation
from aks_scheduler import check, policy_check
from aks_signer import Boundary, KEYS, shared_binding
from aks_trust import public_policy
from aks_workloads import build as manifests, private
from arm_identity import uuid_text
from caa_binding import digest_syntax
from qualification.aks_credentials import put
from qualification.aks_principals import qualify
from qualification.stand import check as validate, read

NODE_IMAGES = {
    "aks-caa": "aks-caa-oci",
    "node-evidence": "node-image",
    "aks-installer": "aks-installer",
    "encrypted-app": "encrypted-app",
}
COMPACT = ("collector", "verifier")
COORDINATORS = ("scheduler", "worker", "auditor")
GATE = "onb17.azure-snp/allocation"
RUNTIME = "kata-remote"


def image_inventory(candidate, services):
    check(
        candidate["images"]["status"] == "PASS"
        and candidate["runtime_manifest_sha384"] == services["runtime_manifest_sha384"]
        and set(services["roles"]) == set(COMPACT + COORDINATORS + ("archive",))
        and set(candidate["roles"]) == set(ROLE_CERTS),
        "inconsistent OCI or service inventory",
    )
    images = {r: "acceptance/" + r + "@" + candidate["images"]["oci"][d] for r, d in NODE_IMAGES.items()}
    cluster = {r: "roles/" + r + "@" + services["roles"][r]["manifest"] for r in services["roles"]}
    digests = [v.rsplit("@", 1)[1] for v in (*images.values(), *cluster.values())]
    check(
        len(set(digests)) == len(digests)
        and all(d.startswith("sha256:") and digest_syntax(d[7:], 64) for d in digests),
        "ambiguous registry closure",
    )
    return images, cluster


def request(plan, name):
    check(name in plan["names"], "unapproved workload")
    image = plan["loginServer"] + "/" + plan["images"]["encrypted-app"]
    pod = import_module("acceptance-pods").manifest(plan["namespace"], name, RUNTIME, image)
    pod["spec"].update(
        schedulingGates=[dict(name=GATE)], activeDeadlineSeconds=300, terminationGracePeriodSeconds=0
    )
    return pod


def node_inputs(plan, actual, tls, roles):
    ident = roles["caa"]
    node = actual["node"]
    check(
        set(node) == {"name", "uid", "bootID"}
        and plan["control"] == tls["control"]
        and plan["system"] == tls["system"]
        and len({plan["namespace"], plan["control"], plan["system"]}) == 3
        and private(plan["evidence_ip"]) not in plan["addresses"].values()
        and plan["expires"] <= tls["expires"]
        and set(plan["pools"]) == {"peer", "services"}
        and len(set(plan["pools"].values())) == 2,
        "incomplete node placement or trust",
    )
    registry = plan["loginServer"] + "/"
    approved = set(plan["gallery"])
    check(approved in ({"stock"}, {"stock", "fault"}), "unapproved PodVM image profiles")
    assignments = {}
    for profile in sorted(approved):
        # Each profile is a separate image definition with its own Reader grant.
        assignment = actual["gallery_assignment" if profile == "stock" else profile + "_gallery_assignment"]
        definition = plan["gallery"][profile].rsplit("/", 2)[0].lower()
        prefix = definition + "/providers/microsoft.authorization/roleassignments/"
        check(
            assignment["id"].lower().startswith(prefix)
            and uuid_text(assignment["id"][len(prefix) :])
            and assignment["scope"].lower() == definition
            and assignment["principal"].lower() == ident["object"]
            and assignment["role"].lower().rsplit("/", 1)[-1] == GALLERY_READER,
            "unverified Gallery grant",
        )
        assignments[profile] = dict(id=assignment["id"], principal=ident["object"], role=GALLERY_READER)
    pins = dict(
        client=ident["client"],
        object=ident["object"],
        scope=plan["scope"],
        tenant=plan["tenant"],
        guest_scope=plan["guest_scope"],
        federated_account=ident["account"],
        namespace=ident["namespace"],
        region=plan["region"],
        active_profile="stock",
        **{profile: plan["gallery"][profile] for profile in approved},
        assignments=assignments,
        outside=plan["outside"],
        image=registry + plan["images"]["aks-caa"],
        sku="Standard_DC2as_v5",
        daemonset="proof-adaptor",
    )
    certs = tls["roles"]["roles"]
    return dict(
        caa_account=ident["account"],
        namespace=plan["namespace"],
        names=plan["names"],
        scope=plan["scope"],
        pool=plan["pools"]["peer"],
        node=node,
        gallery=pins,
        subnet=plan["subnet"],
        tls_secret="proof-caa-tls",
        evidence=dict(
            secret="proof-node-tls",
            service=dict(
                {"pod-issuer": plan["addresses"]["pod-issuer"]},
                control=plan["control"],
                address=plan["evidence_ip"],
                controller=plan["addresses"]["controller"],
            ),
            host=private(actual["node_ip"]),
            controller=certs["controller-node"]["der_sha256"],
            issuer=certs["issuer-node"]["der_sha256"],
            readiness=certs["readiness"]["der_sha256"],
            image=registry + plan["images"]["node-evidence"],
        ),
    )


def bootstrap(plan, actual, tls):
    inputs = node_inputs(plan, actual, tls, qualify(plan, actual))
    result = resources(inputs)
    result["slots"] = [
        dict(
            apiVersion="v1",
            kind="ConfigMap",
            metadata=dict(name="alloc-" + name, namespace=plan["namespace"]),
            data=dict(sandbox="vacant", scope=plan["guest_scope"]),
        )
        for name in plan["names"]
    ]
    result["requests"] = {n: request(plan, n) for n in plan["names"]}
    return result


def admitted(plan, name, item, selector):
    requested = request(plan, name)
    meta, spec = item["metadata"], item["spec"]
    check(
        item["apiVersion"] == "v1"
        and item["kind"] == "Pod"
        and all(meta.get(k) == v for k, v in requested["metadata"].items())
        and not any(meta.get(k) for k in ("labels", "ownerReferences", "finalizers", "deletionTimestamp")),
        "unexpected admission metadata",
    )
    allowed = dict(requested["spec"], nodeSelector=selector, schedulerName="default-scheduler")
    (container,) = spec["containers"]
    (expected,) = allowed.pop("containers")
    check(
        all(encode(spec[k]) == encode(v) for k, v in allowed.items())
        and all(encode(container[k]) == encode(v) for k, v in expected.items()),
        "admission changed the request",
    )
    check(
        set(container) - set(expected) <= {"terminationMessagePath", "terminationMessagePolicy", "resources"}
        and not container.get("resources")
        and container.get("terminationMessagePath", "/dev/termination-log") == "/dev/termination-log"
        and container.get("terminationMessagePolicy", "File") == "File",
        "unapproved execution inputs",
    )
    defaults = {
        "dnsPolicy": "ClusterFirst",
        "serviceAccountName": "default",
        "serviceAccount": "default",
        "securityContext": {},
        "priority": 0,
        "preemptionPolicy": "PreemptLowerPriority",
        "priorityClassName": "",
    }
    check(
        set(spec) - set(allowed) <= {*defaults, "containers", "tolerations"}
        and all(encode(spec[k]) == encode(v) for k, v in defaults.items() if k in spec),
        "unapproved Pod fields",
    )
    for row in spec.get("tolerations", ()):
        check(
            row.get("key") in ("node.kubernetes.io/not-ready", "node.kubernetes.io/unreachable")
            and row == dict(key=row["key"], operator="Exists", effect="NoExecute", tolerationSeconds=300),
            "unexpected worker placement",
        )
    return spec


def scheduler(plan, actual, tls, roles):
    node = node_inputs(plan, actual, tls, roles)
    objects = actual["kubernetes"]
    runtime = objects["runtime"]
    selector = {"agentpool": node["pool"], "onb17.azure-snp/ready": "true"}
    check(
        runtime["metadata"]["name"] == runtime["handler"] == RUNTIME
        and runtime["scheduling"] == dict(nodeSelector=selector)
        and objects["namespace"]["metadata"]["name"] == node["namespace"],
        "wrong RuntimeClass or namespace",
    )
    caa = objects["caa"]
    grant = dict(node["gallery"], daemonset_uid=uuid_text(objects["daemonset_uid"]))
    caa_incarnation(caa, grant, node["node"]["name"], grant["active_profile"])
    slots = {}
    templates = {}
    for name in node["names"]:
        slot = objects["slots"][name]
        meta = slot["metadata"]
        check(
            meta["name"] == "alloc-" + name
            and meta["namespace"] == node["namespace"]
            and not (meta.get("deletionTimestamp") or slot.get("binaryData") or slot.get("immutable"))
            and slot["data"] == dict(sandbox="vacant", scope=plan["guest_scope"]),
            "stale or foreign allocation slot",
        )
        slots[name] = uuid_text(meta["uid"])
        templates[name] = admitted(plan, name, objects["admission"][name], selector)
    check(len({checksum(v) for v in templates.values()}) == 1, "workload templates differ")
    msi = {r: {k: roles[r][k] for k in ("client", "object", "username")} for r in ("controller", "pod-issuer")}
    msi["retirement"] = msi["controller"]
    pins = dict(
        identity=dict(
            client=roles["controller"]["client"], object=roles["controller"]["object"], tenant=plan["tenant"]
        )
    )
    for k, role in (("controller", "controller"), ("canary", "authority")):
        pins[k] = dict(id=roles[role]["resource_id"], vm_id=roles[role]["vm_id"])
    policy = dict(
        version=1,
        namespace=node["namespace"],
        namespace_uid=uuid_text(objects["namespace"]["metadata"]["uid"]),
        scope=node["scope"],
        names=node["names"],
        slot_uids=slots,
        runtime=RUNTIME,
        runtime_uid=uuid_text(runtime["metadata"]["uid"]),
        gate=GATE,
        node=node["node"],
        spec=next(iter(templates.values())),
        annotations=request(plan, node["names"][0])["metadata"]["annotations"],
        labels={},
        config_sha256=plan["config_sha256"],
        cluster_id=plan["cluster"],
        lease_seconds=300,
        not_before=plan["not_before"],
        expires=plan["expires"],
        profile_sha384=plan["profile_sha384"],
        packages=plan["packages"],
        gallery=grant,
        controller=pins,
        kubernetes_clients=msi,
    )
    if "scenarios" in plan:
        # Fault scenarios are bound to approved Pod names, never chosen by a Pod.
        policy["scenarios"] = {name: plan["scenarios"][name] for name in node["names"]}
    policy_check(policy, checksum(policy))
    return policy


def workload(plan, row):
    return dict(
        client_id=row["client"], tenant=plan["tenant"], account=row["account"], namespace=row["namespace"]
    )


def layout(plan, actual, tls, roles):
    routes = {k: private(actual[k]) for k in ("apiserver", "api_backend")}
    check(routes["apiserver"] != routes["api_backend"], "missing API backend")
    service = dict(storage_class=plan["storage_class"], **routes)
    images = {r: plan["loginServer"] + "/" + img for r, img in plan["role_images"].items()}
    pools = plan["pools"]
    return dict(
        control=plan["control"],
        caa_account=plan["caa_account"],
        replay_image=images["archive"],
        evidence_namespace=plan["system"],
        node_ip=private(actual["node_ip"]),
        subnet=plan["subnet"],
        azure_https=plan["azure_https"],
        worker_der_sha256=tls["worker_der_sha256"],
        auditor_der_sha256=tls["auditor_der_sha256"],
        roles={r: dict(**service, image=images[r], pool=pools["services"]) for r in COMPACT},
        coordination=dict(
            **service,
            images={r: images[r] for r in COORDINATORS},
            pools={r: pools["services"] for r in ("coordination", "auditor")},
            runtime_manifest_sha384=plan["runtime_manifest_sha384"],
            peers=tls["peers"],
            identity=workload(plan, roles["auditor"]),
        ),
    )


def signing(plan, tls, roles, keys):
    callers = {}
    for r in KEYS:
        row = roles[r]
        keep = {"vm": ("resource_id", "vm_id"), "shared": ("resource_id", "vm_id", "identity_id")}.get(row["mode"], ("subject",))
        callers[r] = dict(
            der_sha256=tls["signing"][r], **{k: row[k] for k in ("client", "object", "mode", *keep)}
        )
    policy = dict(
        tenant=plan["tenant"],
        audience=plan["audience"],
        reader=roles["signer"]["client"],
        namespace=plan["control"],
        public_keys=keys,
        callers=callers,
        address=private(plan["addresses"]["signer"]),
        port=4443,
        cert="/etc/onb17-signer/server.crt",
        key="/etc/onb17-signer/server.key",
        client_ca="/etc/onb17-signer/client-ca.crt",
    )
    # qualify() proved each hosted identity is unfederated and attached only
    # to the service VM; the pinned signer policy carries that exact binding.
    policy["shared_binding"] = shared_binding(callers)
    Boundary(policy, None)
    return policy


def storage(plan, actual):
    check(set(actual["journals"]) == set(plan["containers"]), "missing journal readbacks")
    for role, name in plan["containers"].items():
        lock = actual["journals"][role]
        check(
            lock["name"] == name
            and lock["id"].lower() == (plan["blob_scope"] + "/" + name).lower()
            and lock["state"] == "Locked"
            and lock["days"] >= 1
            and lock["protected_append"] is False,
            "unlocked or mutable journal",
        )


def enroll(directory, plan, actual, tls):
    now = time.time()
    roles = qualify(plan, actual)
    storage(plan, actual)
    policy = scheduler(plan, actual, tls, roles)
    cfg = layout(plan, actual, tls, roles)
    files = public_pins(directory)
    check(
        files == plan["inputs"]
        and read(directory / "pki-pins.json") == tls["roles"]
        and public_policy(directory)["profile_sha384"] == policy["profile_sha384"],
        "inputs differ from the deployment inventory",
    )
    check(
        plan["not_before"] <= now < plan["expires"] <= now + 86400, "deployment outside the authorized window"
    )
    keys = read(directory / "signer-keys.json")
    signer = signing(plan, tls, roles, keys)
    approved = dict(
        profiles={
            profile: read(directory / folder / "boot-reference.json")
            for profile, folder in (("stock", "aks"), ("fault", "fault"))
            if profile in plan["gallery"]
        },
        config_sha256=plan["config_sha256"],
        keys=keys,
        tls=tls["roles"],
        maa=read(directory / "maa-pins.json"),
        control_leaf=files["relay/server.der"],
        control_ca=plan["control_ca_sha384"],
        crl=files["Milan.crl"],
        signer_ca=files["signer-ca.pem"],
        worker=plan["worker_sha384"],
        cosign=plan["cosign"],
        revisions=plan["revisions"],
        images=plan["images"],
        registry_objects=plan["registry_objects"],
        runtime_manifest_sha384=plan["runtime_manifest_sha384"],
    )
    dep = {
        k: plan[k]
        for k in (
            "scope",
            "guest_scope",
            "packages",
            "region",
            "cluster",
            "gallery",
            "tenant",
            "outside",
            "containers",
            "loginServer",
            "registry_id",
            "blob_scope",
        )
    }
    dep.update(
        node=policy["node"],
        caa_client=roles["caa"]["client"],
        caa_object=roles["caa"]["object"],
        clients={k: roles[k]["client"] for k in ROLE_CERTS},
        addresses={k: plan["addresses"][k] for k in ROLE_CERTS},
        signer_resource="api://" + plan["audience"],
    )
    stand = dict(
        jobs=["accept-autonomy"],
        not_before=plan["not_before"],
        expires=plan["expires"],
        deployment=dep,
        policy=approved,
        autonomous=dict(
            inputs=files,
            scheduler_sha384=checksum(policy),
            signer_address=signer["address"],
            workloads={k: workload(plan, roles[k]) for k in COMPACT},
        ),
    )
    faults = sorted(set(policy.get("scenarios", {}).values()) - {"stock"})
    if faults:
        stand["autonomous"]["scenarios"] = faults
    validate(stand, now)
    pin = checksum(stand)
    put(directory, "stand.json", encode(stand))
    put(directory, "scheduler-policy.json", encode(policy))
    rollout = checksum(dict(stand_sha384=pin, layout=cfg))
    objects = manifests(directory, cfg, rollout)
    hosts = {}
    for role in ("controller", "pod-issuer", "authority"):
        host = dict(client=roles[role]["client"], address=dep["addresses"][role])
        if role != "authority":
            host.update(api_dns=actual["api_dns"])
        if role == "controller":
            host.update(
                control_ca_sha384=plan["control_ca_sha384"],
                staging=plan["staging"],
                staging_ip=private(actual["staging_ip"]),
                api_ip=private(actual["api_backend"]),
            )
        grant = checksum(dict(stand_sha384=pin, layout=cfg, host=host, role=role))
        host_plan(role, directory, cfg, host, grant)
        hosts[role] = dict(settings=host, sha384=grant)
    # All four VM roles share one service VM. The broker hands each Unix
    # account only its own user-assigned identity.
    identity = dict(
        clients={r: roles[r]["client"] for r in ("controller", "pod-issuer", "authority", "signer")},
        signer_audience="api://" + plan["audience"],
    )
    identity_base(**identity)
    return dict(
        stand_sha384=pin,
        rollout_sha384=rollout,
        layout=cfg,
        objects=objects,
        hosts=hosts,
        identity=identity,
        signer=signer,
        signer_sha384=checksum(signer),
        policy_sha384=checksum(policy),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["node", "enroll"])
    for name in ("directory", "plan", "readbacks", "enrollment", "destination"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--sha384", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    spec, evidence, credentials = map(read, (args.plan, args.readbacks, args.enrollment))
    check(
        checksum(dict(plan=spec, actual=evidence, tls=credentials)) == args.sha384,
        "changed deployment approval",
    )
    result = (
        bootstrap(spec, evidence, credentials)
        if args.phase == "node"
        else enroll(args.directory, spec, evidence, credentials)
    )
    put(args.destination.parent, args.destination.name, encode(result))
    print(json.dumps(dict(phase=args.phase, sha384=checksum(result))))
