"""Read the live PeerPod and ARM resources without using an operator's CLI session."""

from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address
import json
import os
import re
import time
from urllib.error import HTTPError
from urllib.parse import urlencode

from aks_api import ApiError
from aks_lifecycle import allocation, instant, retired
from aks_scheduler import base, check, guest_scope, node_check, selected
from aks_worker import arm_data, peer_owner
from arm_identity import ARM, COMPUTE_API_VERSION, _bounded_json, _managed_session, normalize_vm, uuid_text
from caa_binding import PRIVATE_V4

API = {"virtualmachines": COMPUTE_API_VERSION, "disks": "2024-03-02", "networkinterfaces": "2024-05-01"}


def iso(seconds):
    # Rounding up to the nearest microsecond makes a fresh receipt fail
    # its own upper bound when checked against the original clock sample.
    stamp = datetime.fromtimestamp(seconds, timezone.utc)
    if stamp.timestamp() > seconds:
        stamp -= timedelta(microseconds=1)
    return stamp.isoformat().replace("+00:00", "Z")


class ArmReader:
    """A private role gets a read-only managed identity. No general URL or write operation."""

    def __init__(self, scope, client_id, workload=None, *, canary=None):
        self.scope = scope.lower()
        self.canary = canary.lower() if canary else None
        if self.canary:
            from arm_identity import VM_RESOURCE_ID

            match = VM_RESOURCE_ID.fullmatch(self.canary)
            check(match and match["subscription"] == self.scope.split("/")[2], "unexpected ARM canary")
        self.client_id = uuid_text(client_id)
        self.workload = None
        if workload is not None:
            from aks_identity import Workload

            self.workload = Workload(workload, self.client_id)
        elif "AZURE_FEDERATED_TOKEN_FILE" in os.environ:
            raise ValueError("workload requires a dedicated ARM identity")

    def fetch(self, path, query):
        opener, headers = self.workload.session() if self.workload else _managed_session(self.client_id)
        return _bounded_json(opener, ARM + path + "?" + urlencode(query), headers, 8 << 20)

    def resource(self, resource):
        path = resource.lower()
        kind = path.split("/")[-2]
        check(
            (path.startswith(self.scope + "/providers/") or path == self.canary)
            and kind in API
            and re.fullmatch(
                r"microsoft\.(?:compute|network)/[a-z]+/[a-z0-9_.-]+", path.split("/providers/", 1)[1]
            ),
            "unapproved ARM read",
        )
        try:
            result = self.fetch(resource, {"api-version": API[kind]})
        except HTTPError as error:
            with error:
                if error.code != 404:
                    raise
                body = error.read(65537)
                check(
                    len(body) <= 65536 and json.loads(body)["error"]["code"] == "ResourceNotFound",
                    "ambiguous ARM absence",
                )
            return None
        check(result["id"].lower() == path, "ARM returned a different resource")
        return result

    def events(self, resource, start, end):
        subscription, group = self.scope.split("/")[2::2]
        path = f"/subscriptions/{subscription}/providers/Microsoft.Insights/eventtypes/management/values"
        where = f"eventTimestamp ge '{iso(start)}' and eventTimestamp le '{iso(end)}' and resourceGroupName eq '{group}'"
        result = self.fetch(
            path,
            {
                "api-version": "2015-04-01",
                "$filter": where,
                "$select": "eventTimestamp,resourceId,operationName,status,correlationId",
            },
        )
        check(
            not result.get("nextLink") and isinstance(result["value"], list) and len(result["value"]) < 1000,
            "truncated ARM activity",
        )
        return [
            dict(
                id=r["resourceId"],
                t=r["eventTimestamp"],
                op=r["operationName"]["value"],
                s=r["status"]["value"],
                c=r["correlationId"],
            )
            for r in result["value"]
            if (r.get("resourceId") or "").lower() == resource.lower()
        ]


class Observer:
    def __init__(self, policy, api, arm, subnet, clock=time.time):
        self.api, self.arm, self.policy, self.clock = api, arm, policy, clock
        self.subnet = subnet.lower()
        check(
            self.subnet.startswith(policy["scope"].lower() + "/providers/microsoft.network/virtualnetworks/")
            and re.fullmatch("[a-z0-9_.-]+/subnets/[a-z0-9_.-]+", self.subnet.split("/virtualnetworks/")[-1]),
            "unexpected PodVM subnet",
        )

    def slot(self, ticket, sandbox):
        policy = self.policy
        name = ticket["request"]["name"]
        slot = self.api.request(base(policy) + "/configmaps/alloc-" + name)
        check(
            slot["metadata"]["uid"] == policy["slot_uids"][name]
            and not slot["metadata"].get("deletionTimestamp")
            and slot["data"] == dict(arm_data(ticket, guest_scope(policy)), sandbox=sandbox),
            "different CAA allocation",
        )

    def peers(self, ticket):
        request = ticket["request"]
        path = "/apis/confidentialcontainers.org/v1alpha1/namespaces/" + request["namespace"] + "/peerpods"
        result = self.api.request(path, query={"limit": 32})
        check(
            result["kind"] == "PeerPodList" and not result["metadata"].get("continue"),
            "incomplete PeerPod inventory",
        )
        return [
            peer
            for peer in result["items"]
            if peer["metadata"]["name"].startswith(request["name"] + "-resource-")
            or any(r["uid"] == request["uid"] for r in peer["metadata"].get("ownerReferences", []))
        ]

    def observe(self, ticket, sandbox):
        policy, p = self.policy, ticket["request"]
        node_check(self.api, policy)
        pod = selected(self.api, policy, p["name"], p["uid"], opened=True)
        check(pod["spec"].get("nodeName") == policy["node"]["name"], "Pod has not reached the selected worker")
        self.slot(ticket, sandbox)
        rows = self.peers(ticket)
        if not rows:
            return None
        (peer,) = rows
        rid = (
            guest_scope(policy)
            + "/providers/Microsoft.Compute/virtualMachines/podvm-"
            + p["name"]
            + "-"
            + sandbox[:8]
        )
        doc = self.arm.resource(rid)
        if doc is None or doc["properties"]["provisioningState"] != "Succeeded":
            return None
        data, pins = doc["properties"], policy["gallery"]
        vm = normalize_vm(
            {**data, "id": doc["id"], "location": doc["location"]},
            rid.lower(),
            pins[p["profile"]].lower(),
            pins["region"].lower(),
            pins["sku"].lower(),
        )["vm"]
        creator = doc["tags"]["caa-snp-create"]
        check(
            re.fullmatch("[a-f0-9]{32}", creator)
            and peer["metadata"]["name"] == p["name"] + "-resource-" + creator,
            "PeerPod is not the creator of this VM",
        )
        (nic,) = data["networkProfile"]["networkInterfaces"]
        disk = data["storageProfile"]["osDisk"]["managedDisk"]["id"]
        check(not data["storageProfile"].get("dataDisks"), "unexpected guest volumes")
        row = dict(
            **vm,
            state="Succeeded",
            region=pins["region"],
            pod_uid=p["uid"],
            sandbox=sandbox,
            nic=nic["id"],
            disk=disk,
            stop_epoch=ticket["expires"],
        )
        allocation(guest_scope(policy), p["name"], p["uid"], sandbox, row)
        peer_owner(peer, p, row)
        network = self.arm.resource(nic["id"])
        if network is None:
            return None
        properties = network["properties"]
        (ip,) = properties["ipConfigurations"]
        ip = ip["properties"]
        address = IPv4Address(ip["privateIPAddress"])
        check(
            properties["virtualMachine"]["id"].lower() == rid.lower()
            and properties["provisioningState"] == "Succeeded"
            and ip["subnet"]["id"].lower() == self.subnet
            and not ip.get("publicIPAddress")
            and any(address in block for block in PRIVATE_V4),
            "unbound or public guest interface",
        )
        return dict(arm=dict(row, private_ip=str(address), observed_at=iso(self.clock())), peer=peer)

    def retirement(self, ticket, arm):
        policy, p = self.policy, ticket["request"]
        uid, name = p["uid"], p["name"]
        vm = allocation(guest_scope(policy), name, uid, arm["sandbox"], arm)
        node_check(self.api, policy)
        self.slot(ticket, arm["sandbox"])
        if self.peers(ticket):
            return None
        try:
            self.api.request(base(policy) + "/pods/" + name)
        except ApiError as error:
            if error.code != 404:
                raise
        else:
            return None
        canary = policy["controller"]["canary"]
        control = self.arm.resource(canary["id"])
        check(
            control and uuid_text(control["properties"]["vmId"]) == uuid_text(canary["vm_id"]),
            "independent ARM control unavailable",
        )
        if any(self.arm.resource(r) is not None for r in (vm, arm["disk"], arm["nic"])):
            return None
        end = int(self.clock())
        events = self.arm.events(vm, ticket["issued"], end)
        check(all(ticket["issued"] <= instant(e["t"]) <= end for e in events), "unrelated ARM timeline")
        result = dict(
            uid=uid,
            vm=vm,
            vm_id=arm["vm_id"],
            status="PASS",
            checked_utc=iso(end),
            pod_and_peerpod_absent=True,
            exact_events=events,
            **{k: [404, "ResourceNotFound"] for k in ("vm_get", "disk_get", "nic_get")},
        )
        retired(uid, vm, arm["vm_id"], result, after=instant(arm["observed_at"]))
        return result
