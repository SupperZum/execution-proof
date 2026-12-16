"""Bind the current CAA, Gallery permissions and controller canary to a gated Pod."""

import re

from aks_lifecycle import instant
from aks_identity import AUTHORITY, TOKEN_PATH
from aks_scheduler import IMAGE, LABEL, check, profiles
from arm_identity import GALLERY_VERSION_ID, VM_RESOURCE_ID, uuid_text

GALLERY_READER = "cf7c76d2-98a3-4358-a134-615aa78bf44d"


def fresh(raw, now, maximum):
    at = instant(raw)
    check(0 <= now - at <= maximum, "stale or future-dated observation")
    return at


def current_caa(api, pins, node):
    """A profile switch replaces the CAA Pod. Select it by its pinned DaemonSet and worker."""
    check(LABEL.fullmatch(pins["namespace"]) and LABEL.fullmatch(pins["daemonset"]), "CAA selection")
    query = {
        "labelSelector": "app.kubernetes.io/name=" + pins["daemonset"],
        "fieldSelector": "spec.nodeName=" + node,
        "limit": 4,
    }
    rows = api.request("/api/v1/namespaces/" + pins["namespace"] + "/pods", query=query)
    check(not rows["metadata"].get("continue"), "incomplete CAA inventory")
    # A rollout leaves two Pods for a while. Wait until exactly one remains.
    check(len(rows["items"]) == 1, "CAA rollout in progress")
    return rows["items"][0]


def caa_incarnation(pod, pins, name, profile="stock"):
    meta, spec = pod["metadata"], pod["spec"]
    (owner,) = [item for item in meta.get("ownerReferences", []) if item.get("controller") is True]
    check(profile in profiles(pins), "unapproved CAA profile")
    check(
        meta["namespace"] == pins["namespace"]
        and LABEL.fullmatch(meta["name"])
        and not meta.get("deletionTimestamp")
        and spec["nodeName"] == name
        and owner["kind"] == "DaemonSet"
        and owner["name"] == pins["daemonset"]
        and owner["uid"] == pins["daemonset_uid"],
        "wrong CAA owner",
    )
    (container,) = [c for c in spec["containers"] if c["name"] == "caa"]
    (status,) = [c for c in pod["status"]["containerStatuses"] if c["name"] == "caa"]
    env = {row["name"]: row.get("value") for row in container["env"]}
    expected = dict(
        CLOUD_PROVIDER="azure",
        AZURE_SNP_EXECUTION_PROOF="true",
        AZURE_SNP_MANAGED_IDENTITY="true",
        ENABLE_SECURE_BOOT="true",
        DISABLECVM="false",
        USE_PUBLIC_IP="false",
        AZURE_REGION=pins["region"],
        AZURE_INSTANCE_SIZE=pins["sku"],
    )
    if "federated_account" in pins:
        expected.update(
            AZURE_SNP_MANAGED_IDENTITY="false",
            AZURE_AUTHORITY_HOST=AUTHORITY + "/",
            AZURE_SNP_GALLERY_RESOURCE_GROUP=pins["scope"].split("/")[-1],
            AZURE_RESOURCE_GROUP=pins["guest_scope"].split("/")[-1],
            AZURE_FEDERATED_TOKEN_FILE=TOKEN_PATH,
        )
        directory, filename = TOKEN_PATH.rsplit("/", 1)
        (volume,) = [v for v in spec["volumes"] if v["name"] == "caa-exchange"]
        (mount,) = [v for v in container["volumeMounts"] if v["name"] == "caa-exchange"]
        check(
            spec["serviceAccountName"] == pins["federated_account"]
            and len(spec["containers"]) == 1
            and not spec.get("ephemeralContainers")
            and not container.get("command")
            and container["args"] == ["azure"]
            and mount["mountPath"] == directory
            and mount["readOnly"] is True
            and not any(mount.get(k) for k in ("subPath", "subPathExpr"))
            and volume["projected"]
            == dict(
                defaultMode=0o400,
                sources=[
                    dict(
                        serviceAccountToken=dict(
                            path=filename, audience="api://AzureADTokenExchange", expirationSeconds=3600
                        )
                    )
                ],
            )
            and all(
                v["name"] != "caa-exchange"
                for c in spec.get("initContainers", [])
                for v in c.get("volumeMounts", [])
            )
            and not set(env).intersection(
                {
                    "AZURE_CLIENT_CERTIFICATE_PATH",
                    "MSI_ENDPOINT",
                    "IDENTITY_ENDPOINT",
                    "AZURE_KUBERNETES_TOKEN_PROXY",
                }
            ),
            "wrong CAA identity projection",
        )
    else:
        check(
            "AZURE_FEDERATED_TOKEN_FILE" not in env and "guest_scope" not in pins, "unexpected CAA identity"
        )
    check(
        not container.get("envFrom")
        and len(env) == len(container["env"])
        and "AZURE_CLIENT_SECRET" not in env
        and all(env.get(k) == v for k, v in expected.items())
        and env["AZURE_CLIENT_ID"].lower() == uuid_text(pins["client"])
        and env["AZURE_TENANT_ID"].lower() == uuid_text(pins["tenant"])
        and env["AZURE_IMAGE_ID"].lower() == pins[profile].lower(),
        "wrong CAA profile",
    )
    image = pins["image"]
    check(
        IMAGE.fullmatch(image)
        and container["image"] == image
        and status["imageID"].endswith(image.split("@")[1])
        and status["ready"] is True
        and status["state"]["running"]
        and re.fullmatch("containerd://[0-9a-f]{64}", status["containerID"]),
        "CAA not ready",
    )
    return dict(
        uid=uuid_text(meta["uid"]),
        container_id=status["containerID"],
        image_id=status["imageID"],
        restart_count=status["restartCount"],
    )


def gallery(scope, pins, receipt, now, profile="stock"):
    check(profile in profiles(pins), "unapproved Gallery profile")
    active, outside = (pins[k].lower() for k in (profile, "outside"))
    prefix = scope.lower() + "/providers/"
    check(
        all(GALLERY_VERSION_ID.fullmatch(pins[k].lower()) and pins[k].lower().startswith(prefix)
            for k in pins["assignments"])
        and GALLERY_VERSION_ID.fullmatch(outside)
        and not outside.startswith(prefix)
        and pins["scope"].lower() == scope.lower(),
        "unapproved Gallery scope",
    )
    assignment = pins["assignments"][profile]
    group = active.rsplit("/versions/", 1)[0] + "/providers/microsoft.authorization/roleassignments/"
    check(
        assignment["id"].lower().startswith(group)
        and assignment["principal"].lower() == uuid_text(pins["object"])
        and assignment["role"].lower() == GALLERY_READER,
        "unapproved Gallery role",
    )
    uuid_text(assignment["id"].lower().removeprefix(group))
    probe = receipt["probe"]
    end = fresh(probe["checked_utc"], now, 90)
    fresh(probe["started_utc"], end, 30)
    identity = probe["identity"]
    check(
        identity["aud"].rstrip("/") == "https://management.azure.com"
        and all(
            identity[k].lower() == uuid_text(pins[p])
            for k, p in (("appid", "client"), ("oid", "object"), ("tid", "tenant"))
        )
        and probe["active"].lower() == active,
        "Gallery probe identity",
    )
    exists = receipt["outside_exists"]
    fresh(exists["checked_utc"], now, 300)
    check(exists["http"] == 200 and exists["returned_id"].lower() == outside, "outside version unavailable")
    rows = probe["results"]
    check(
        set(rows) == {"stock", "outside"} and len({uuid_text(r["request_id"]) for r in rows.values()}) == 2,
        "incomplete Gallery reads",
    )
    # The CAA probe names its configured image "stock"; here it must be the ticket profile.
    yes, no = rows["stock"], rows["outside"]
    check(
        yes["http"] == 200
        and yes["requested_id"].lower() == yes["returned_id"].lower() == active
        and yes["provisioned"] == "Succeeded"
        and yes["replication"] == yes["region_state"] == "Completed"
        and no["requested_id"].lower() == outside
        and no["http"] == 403
        and no["code"] == "AuthorizationFailed",
        "unexpected Gallery access",
    )


def controller(scope, pins, receipt, now, *, clients=None):
    end = fresh(receipt["checked_utc"], now, 90)
    fresh(receipt["started_utc"], end, 35)
    check(
        receipt["scope"].lower() == scope.lower()
        and all(
            receipt["identity"][k].lower() == uuid_text(pins["identity"][k])
            for k in ("client", "object", "tenant")
        ),
        "controller identity",
    )
    for role in ("controller", "canary"):
        rid = pins[role]["id"].lower()
        check(
            VM_RESOURCE_ID.fullmatch(rid)
            and rid.startswith(scope.lower() + "/providers/")
            and not rid.split("/")[-1].startswith("podvm-")
            and receipt[role]["id"].lower() == rid
            and receipt[role]["vm_id"].lower() == uuid_text(pins[role]["vm_id"]),
            "controller VM drift",
        )
    target = pins["canary"]["id"].lower()
    reads = receipt["reads"]
    if target == pins["controller"]["id"].lower():
        # The compact host has a single VM incarnation. Its two Kubernetes
        # observers must be distinct identities attached to that exact VM.
        check(
            clients
            and set(clients) == {"controller", "retirement", "pod-issuer"}
            and clients["controller"] == clients["retirement"]
            and pins["controller"] == pins["canary"]
            and all(clients["controller"][k] == pins["identity"][k] for k in ("client", "object")),
            "missing shared controller binding",
        )
        attached = receipt.get("attachments", {})
        check(
            len(attached) == 4
            and len({uuid_text(k) for k in (*attached, *attached.values())}) == 8
            and clients["controller"]["client"] != clients["pod-issuer"]["client"]
            and all(
                attached.get(uuid_text(clients[k]["client"])) == uuid_text(clients[k]["object"])
                for k in ("controller", "pod-issuer")
            ),
            "wrong shared host identities",
        )
    check(
        set(reads) == {"vm_get", "instance_view_get"}
        and len({uuid_text(row["request_id"]) for row in reads.values()}) == 2,
        "ARM canary",
    )
    for key, suffix in (("vm_get", ""), ("instance_view_get", "/instanceview")):
        row = reads[key]
        check(row["http"] == 200 and row["requested_id"].lower() == target + suffix, "ARM read refused")


def worker_ready(api, policy, ticket, evidence, now):
    from aks_signer import KEYS

    uid, profile = (ticket["request"][k] for k in ("uid", "profile"))
    node = policy["node"]
    expected = uid, node["uid"], node["bootID"]
    facts, probe, canary = (evidence[k] for k in ("environment", "gallery", "controller"))
    fresh(facts["checked_utc"], now, 90)
    check(
        all((row["pod_uid"], row["node_uid"], row["boot_id"]) == expected for row in (facts, probe))
        and canary["pod_uid"] == uid
        and probe["profile"] == profile
        and all(
            facts[key] == "PASS"
            for key in (
                "caa_readback",
                "private_transport",
                "vxlan_rollback",
                "collector_environment",
                "controller_environment",
            )
        )
        and facts["collector_sender_mtls"] == {"verdict": 404, "pack": 403}
        and facts.get("signing") == {role: sorted(names) for role, names in KEYS.items()},
        "gate environment",
    )
    pins = policy["gallery"]
    pod = current_caa(api, pins, node["name"])
    # A ticket issued before a profile switch still needs a probe of the new CAA.
    check(caa_incarnation(pod, pins, node["name"], profile) == probe["caa"], "CAA restarted since probe")
    gallery(policy["scope"], pins, probe, now, profile)
    controller(policy["scope"], policy["controller"], canary, now, clients=policy.get("kubernetes_clients"))
