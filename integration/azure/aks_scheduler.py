"""Observe qualified AKS Pods and reserve work before an Azure CID or vmId exists."""

import argparse
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import sqlite3
import time

from aks_api import ApiError, Kubernetes, list_watch
from aks_lifecycle import instant
from aks_queue import LaunchQueue, checksum, encode
from arm_identity import uuid_text


LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
IMAGE = re.compile(r"[a-z0-9][a-z0-9.-]*\.azurecr\.io/[a-z0-9/_.-]+@sha256:[a-f0-9]{64}")
GROUP = re.compile(r"/subscriptions/([a-f0-9-]{36})/resourcegroups/[a-z0-9_.()-]{1,90}")
TRANSIENT = (ApiError, HTTPException, OSError, sqlite3.Error)
INVALID = (ValueError, KeyError, TypeError, AttributeError, IndexError)
# Each qualification scenario runs on one approved PodVM image profile.
SCENARIOS = {"stock": "stock", "kbs-denial": "stock", "post-pull-eperm": "fault"}


def check(value, message):
    if not value:
        raise ValueError(message)


def guest_scope(policy):
    """Only the dedicated VM group is writable by the federated CAA."""
    main = policy["scope"]
    gallery = policy["gallery"]
    if "guest_scope" not in gallery:
        check("federated_account" not in gallery, "federated CAA without a guest group")
        return main
    scope = gallery["guest_scope"]
    pinned, isolated = GROUP.fullmatch(main.lower()), GROUP.fullmatch(scope.lower())
    check(
        pinned
        and isolated
        and pinned[1] == isolated[1]
        and main.lower() != scope.lower()
        and scope == "/subscriptions/" + isolated[1] + "/resourceGroups/" + scope.split("/")[-1]
        and LABEL.fullmatch(gallery["federated_account"]),
        "guest scope must be a different group in the same subscription",
    )
    return scope


def profiles(gallery):
    """Approved PodVM image profiles, each with its own Gallery version and grant."""
    names = set(gallery["assignments"])
    check(
        names in ({"stock"}, {"stock", "fault"})
        and all(name in gallery for name in names)
        and ("fault" in gallery) == ("fault" in names)
        and gallery["active_profile"] in names
        and len({gallery[name].lower() for name in names}) == len(names),
        "unapproved PodVM image profiles",
    )
    return names


def scenario(policy, name):
    """The signed deployment policy, never the Pod, selects the scenario of a Pod name."""
    check(name in policy["names"], "unapproved Pod name")
    chosen = policy.get("scenarios", {}).get(name, "stock")
    return chosen, SCENARIOS[chosen]


def policy_check(policy, pin):
    check(checksum(policy) == pin and policy["version"] == 1, "deployment policy pin")
    group = GROUP.fullmatch(policy["scope"].lower())
    check(
        group
        and policy["cluster_id"].lower()
        == group.group()
        + "/providers/microsoft.containerservice/managedclusters/"
        + policy["cluster_id"].lower().split("/")[-1],
        "cluster scope",
    )
    uuid_text(group[1])
    guest_scope(policy)
    check(LABEL.fullmatch(policy["cluster_id"].split("/")[-1]), "cluster name")
    for field in ("namespace", "runtime"):
        check(LABEL.fullmatch(policy[field]), "Kubernetes selection")
        uuid_text(policy[field + "_uid"])
    names = policy["names"]
    check(
        isinstance(names, list)
        and 0 < len(names) == len(set(names))
        and all(LABEL.fullmatch(name) and len(name) <= 49 for name in names),
        "approved Pod names",
    )
    if "scenarios" in policy:
        approved = policy["scenarios"]
        check(
            set(approved) == set(names)
            and all(approved[name] in SCENARIOS for name in names)
            and {SCENARIOS[approved[name]] for name in names} <= profiles(policy["gallery"]),
            "unapproved Pod scenario",
        )
    else:
        profiles(policy["gallery"])
    check(
        set(policy["slot_uids"]) == set(names)
        and len({uuid_text(v) for v in policy["slot_uids"].values()}) == len(names),
        "allocation slot identities",
    )
    check(
        set(policy["packages"]) == {"controller", "pod-issuer", "authority", "verifier", "collector"}
        and all(re.fullmatch("[0-9a-f]{96}", v) for v in policy["packages"].values()),
        "role packages",
    )
    node = policy["node"]
    check(LABEL.fullmatch(node["name"]), "worker node")
    uuid_text(node["uid"])
    uuid_text(node["bootID"])
    spec = policy["spec"]
    check(
        spec["runtimeClassName"] == policy["runtime"]
        and spec["restartPolicy"] == "Never"
        and spec["automountServiceAccountToken"] is False
        and spec["enableServiceLinks"] is False
        and spec["schedulerName"] == "default-scheduler"
        and spec["activeDeadlineSeconds"] == 300
        and spec.get("serviceAccountName", "default") == "default"
        and len(spec["schedulingGates"]) == 1
        and spec["schedulingGates"][0]["name"] == policy["gate"]
        and spec["nodeSelector"].get("onb17.azure-snp/ready") == "true"
        and spec["nodeSelector"].get("agentpool")
        and "kubernetes.io/hostname" not in spec["nodeSelector"]
        and not any(
            spec.get(k)
            for k in (
                "nodeName",
                "volumes",
                "initContainers",
                "ephemeralContainers",
                "affinity",
                "hostNetwork",
                "hostPID",
                "hostIPC",
                "shareProcessNamespace",
            )
        ),
        "unqualified Pod template",
    )
    (container,) = spec["containers"]
    security = container["securityContext"]
    check(
        IMAGE.fullmatch(container["image"])
        and LABEL.fullmatch(container["name"])
        and security.get("privileged", False) is False
        and security["allowPrivilegeEscalation"] is False
        and security["runAsNonRoot"] is True
        and security["readOnlyRootFilesystem"] is True
        and security["capabilities"] == {"drop": ["ALL"]}
        and not any(container.get(k) for k in ("envFrom", "volumeMounts", "volumeDevices", "lifecycle")),
        "unqualified encrypted container",
    )
    check(
        re.fullmatch("[0-9a-f]{64}", policy["config_sha256"])
        and re.fullmatch("[0-9a-f]{96}", policy["profile_sha384"]),
        "deployment inputs",
    )
    check(
        all(type(policy[k]) is int for k in ("not_before", "expires", "lease_seconds"))
        and 30 <= policy["lease_seconds"] <= 600
        and policy["expires"] > policy["not_before"],
        "reservation window",
    )


def base(policy):
    return "/api/v1/namespaces/" + policy["namespace"]


def reservation(policy, name, uid, created):
    check(name in policy["names"] and uuid_text(uid) == uid and type(created) is int, "Pod identity")
    (container,) = policy["spec"]["containers"]
    chosen, profile = scenario(policy, name)
    return dict(
        deployment=checksum(policy),
        scenario=chosen,
        profile=profile,
        cluster_id=policy["cluster_id"],
        namespace=policy["namespace"],
        name=name,
        uid=uid,
        created=created,
        profile_sha384=policy["profile_sha384"],
        node=policy["node"],
        image=container["image"],
        container_name=container["name"],
        manifest_sha256=container["image"].rsplit(":", 1)[1],
        config_sha256=policy["config_sha256"],
    )


def verify_ticket(policy, ticket, now, *, allow_closed=False):
    """Recompute the full selection locally. The worker cannot choose its own policy or lease."""
    request = ticket["request"]
    created, issued = request["created"], ticket["issued"]
    approved = reservation(policy, request["name"], request["uid"], created)
    expires = min(policy["expires"], created + policy["lease_seconds"])
    expected = dict(request=approved, job="aks-" + checksum(approved)[:28], issued=issued, expires=expires)
    check(
        type(issued) is int
        and policy["not_before"] <= created <= issued <= now
        and issued < expires
        and (allow_closed or now < expires)
        and encode(ticket) == encode(expected),
        "invalid Azure reservation",
    )


def node_check(api, policy):
    ns = api.request(base(policy))["metadata"]
    check(ns["uid"] == policy["namespace_uid"] and not ns.get("deletionTimestamp"), "namespace incarnation")
    runtime = api.request("/apis/node.k8s.io/v1/runtimeclasses/" + policy["runtime"])
    check(
        runtime["metadata"]["uid"] == policy["runtime_uid"]
        and not runtime["metadata"].get("deletionTimestamp")
        and runtime["handler"] == policy["runtime"]
        and runtime["scheduling"]["nodeSelector"] == policy["spec"]["nodeSelector"],
        "RuntimeClass drift",
    )
    expected = policy["node"]
    node = api.request("/api/v1/nodes/" + expected["name"])
    meta, spec, status = node["metadata"], node.get("spec", {}), node["status"]
    labels = meta["labels"]
    check(
        meta["uid"] == expected["uid"]
        and meta["name"] == expected["name"]
        and not meta.get("deletionTimestamp")
        and not spec.get("unschedulable")
        and status["nodeInfo"]["bootID"] == expected["bootID"]
        and labels.get("kubernetes.io/hostname") == expected["name"]
        and all(labels.get(k) == v for k, v in policy["spec"]["nodeSelector"].items())
        and [c["status"] for c in status["conditions"] if c["type"] == "Ready"] == ["True"]
        and not any(t["effect"] in ("NoSchedule", "NoExecute") for t in spec.get("taints", [])),
        "worker identity or readiness changed",
    )


TOPOLOGY = {"topology.kubernetes.io/region", "topology.kubernetes.io/zone"}


def bound_labels(api, policy, pod, opened):
    approved = policy["labels"]
    actual = pod["metadata"].get("labels", {})
    if actual == approved:
        return True
    expected = policy["node"]
    if (not opened or pod["spec"].get("nodeName") != expected["name"]
            or pod["spec"].get("schedulingGates") or set(actual) - set(approved) != TOPOLOGY):
        return False
    topology = {key: actual[key] for key in TOPOLOGY}
    if actual != {**approved, **topology} or not all(LABEL.fullmatch(v) for v in topology.values()):
        return False
    if topology["topology.kubernetes.io/region"] != policy["gallery"]["region"]:
        return False
    # The retirement identity has no access to Nodes. It may only use a
    # topology digest enrolled for this exact node incarnation and policy.
    pin = os.environ.get("ONB17_PEER_TOPOLOGY_SHA384")
    if pin is not None:
        return pin == checksum(dict(policy=checksum(policy), node=expected, topology=topology))
    node = api.request("/api/v1/nodes/" + expected["name"])
    meta = node["metadata"]
    return (
        meta["uid"] == expected["uid"] and meta["name"] == expected["name"]
        and not meta.get("deletionTimestamp")
        and node["status"]["nodeInfo"]["bootID"] == expected["bootID"]
        and all(meta["labels"].get(key) == value for key, value in topology.items())
    )


def selected(api, policy, name, uid, *, opened=False):
    check(name in policy["names"] and uuid_text(uid) == uid, "Pod selection")
    pod = api.request(base(policy) + "/pods/" + name)
    meta, spec = pod["metadata"], pod["spec"]
    check(
        pod["kind"] == "Pod"
        and pod["apiVersion"] == "v1"
        and meta["namespace"] == policy["namespace"]
        and meta["name"] == name
        and meta["uid"] == uid
        and meta["resourceVersion"]
        and not any(meta.get(k) for k in ("ownerReferences", "deletionTimestamp", "finalizers"))
        and meta.get("annotations", {}) == policy["annotations"]
        and bound_labels(api, policy, pod, opened),
        "Pod identity changed",
    )
    expected = policy["spec"].copy()
    if opened:
        del expected["schedulingGates"]
        expected["nodeSelector"] = {
            **expected["nodeSelector"],
            "kubernetes.io/hostname": policy["node"]["name"],
        }
        if spec.get("schedulingGates") == []:
            expected["schedulingGates"] = []
        if "nodeName" in spec:
            expected["nodeName"] = policy["node"]["name"]
    check(encode(spec) == encode(expected), "Pod differs from approved admission")
    return pod


class Scheduler:
    def __init__(self, api, policy, queue, clock=time.time):
        policy_check(policy, queue.deployment)
        self.api, self.policy, self.queue, self.clock = api, policy, queue, clock

    def enqueue(self, hint):
        policy = self.policy
        meta = hint.get("metadata", {})
        uid, name = meta.get("uid"), meta.get("name")
        if (
            hint.get("kind") != "Pod"
            or meta.get("namespace") != policy["namespace"]
            or name not in policy["names"]
            or not uid
            or meta.get("deletionTimestamp")
            or hint.get("spec", {}).get("schedulingGates") != policy["spec"]["schedulingGates"]
        ):
            return None
        pod = selected(self.api, policy, name, uid)
        node_check(self.api, policy)
        now = int(self.clock())
        created = int(instant(pod["metadata"]["creationTimestamp"]))
        check(policy["not_before"] <= created <= now < policy["expires"], "Pod outside deployment window")
        request = reservation(policy, name, uid, created)
        return self.queue.issue_once(request, now, min(policy["expires"], created + policy["lease_seconds"]))

    def once(self, seconds=8):
        def consume(item):
            try:
                ticket = self.enqueue(item)
                if ticket:
                    report("reserved", job=ticket["job"], uid=ticket["request"]["uid"])
            except INVALID + TRANSIENT as error:
                report("selection_deferred", error=type(error).__name__)

        list_watch(self.api, base(self.policy) + "/pods", consume, seconds=seconds)


def report(stage, **fields):
    print(json.dumps(dict(stage=stage, unix=int(time.time()), **fields)), flush=True)


def arguments(description):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("policy", type=Path)
    parser.add_argument("--sha384", required=True, help="independently approved canonical policy digest")
    parser.add_argument("--api", type=Path, required=True, help="cluster endpoint, CA and scoped identity")
    parser.add_argument("--control-namespace", required=True)
    parser.add_argument("--state", type=Path)
    parser.add_argument("--inbox", type=Path, help="private Scheduler to Worker enrollment")
    parser.add_argument("--inbox-sha384")
    return parser


def load(args, role):
    from aks_role_access import check_identity

    os.umask(0o077)
    policy = json.loads(args.policy.read_bytes())
    policy_check(policy, args.sha384)
    api = Kubernetes(**json.loads(args.api.read_bytes()))
    check_identity(api, policy, args.control_namespace, role)
    check(bool(args.inbox) == bool(args.inbox_sha384), "incomplete submission profile")
    if role == "scheduler" and args.inbox:
        from aks_submission import RemoteQueue, configuration

        check(args.state is None, "stateless scheduler cannot mount the launch queue")
        return api, policy, RemoteQueue(policy, configuration(args, role))
    check(args.state is not None, "durable Worker queue required")
    args.state.mkdir(mode=0o700, exist_ok=True)
    return api, policy, LaunchQueue(args.state, args.sha384)


def main():
    args = arguments(__doc__).parse_args()
    scheduler = Scheduler(*load(args, "scheduler"))
    report("scheduler_ready", deployment=scheduler.queue.deployment)
    while True:
        try:
            scheduler.once()
        except INVALID + TRANSIENT as error:
            report("relist", error=type(error).__name__)
        time.sleep(1)


if __name__ == "__main__":
    main()
