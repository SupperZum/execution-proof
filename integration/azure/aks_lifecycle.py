"""Match a single AKS allocation with its owner and terminal ARM evidence."""

from datetime import datetime
import re

from arm_identity import VM_RESOURCE_ID, uuid_text


def instant(raw):
    when = datetime.fromisoformat(raw)
    if when.tzinfo is None:
        raise ValueError("an observation needs an explicit time zone")
    return when.timestamp()


def allocation(scope, name, uid, sandbox, row):
    """Check the exact CAA VM, disk and NIC before allowing a handoff."""
    uuid_text(uid)
    uuid_text(row["vm_id"])
    if (
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", name)
        or not re.fullmatch("[a-f0-9]{64}", sandbox)
        or row["state"] != "Succeeded"
        or row["pod_uid"] != uid
        or row["sandbox"] != sandbox
    ):
        raise ValueError("wrong AKS allocation owner")
    prefix = scope.lower() + "/providers/"
    suffix = "podvm-" + name + "-" + sandbox[:8]
    resource = prefix + "microsoft.compute/virtualmachines/" + suffix
    match = VM_RESOURCE_ID.fullmatch(resource)
    if (
        not match
        or resource != row["resource_id"].lower()
        or row["disk"].lower() != prefix + "microsoft.compute/disks/" + suffix + "-disk"
        or not re.fullmatch(
            re.escape(prefix + "microsoft.network/networkinterfaces/" + suffix)
            + r"-net(?:-[0-9a-z][0-9a-z_.-]*)?",
            row["nic"].lower(),
        )
    ):
        raise ValueError("allocation is outside the PodVM resource set")
    uuid_text(match.group("subscription"))
    return resource


def retired(uid, resource, vm_id, evidence, *, after):
    """Require independent readbacks and one completed write before deletion.

    Authentication of the evidence is the caller's responsibility. Never infer
    deletion from a missing Pod, an elapsed deadline, or a failed GET alone.
    """
    uuid_text(uid)
    uuid_text(vm_id)
    resource = resource.lower()
    if (
        not VM_RESOURCE_ID.fullmatch(resource)
        or evidence["status"] != "PASS"
        or evidence["uid"] != uid
        or evidence["vm"].lower() != resource
        or evidence["vm_id"].lower() != vm_id.lower()
        or evidence["pod_and_peerpod_absent"] is not True
        or any(evidence[key] != [404, "ResourceNotFound"] for key in ("vm_get", "disk_get", "nic_get"))
    ):
        raise ValueError("incomplete AKS retirement or changed incarnation")
    checked = instant(evidence["checked_utc"])
    events = evidence["exact_events"]
    if not isinstance(events, list) or not 0 < len(events) < 1000:
        raise ValueError("missing or truncated ARM activity")
    writes, deletes = {}, {}
    for row in events:
        if row["id"].lower() != resource:
            raise ValueError("foreign ARM activity")
        op = row["op"].lower()
        if op not in ("microsoft.compute/virtualmachines/write", "microsoft.compute/virtualmachines/delete"):
            continue
        groups = deletes if op.endswith("/delete") else writes
        when = instant(row["t"])
        if when > checked or not row["c"]:
            raise ValueError("invalid ARM operation time or correlation")
        groups.setdefault(row["c"], []).append((when, row["s"].lower()))
    if len(writes) != 1 or not deletes:
        raise ValueError("ambiguous ARM write or missing deletion")

    def completion(group):
        latest = max(at for at, _ in group)
        if {state for at, state in group if at == latest} != {"succeeded"}:
            raise ValueError("ARM operation has no successful terminal state")
        return latest

    created = completion(next(iter(writes.values())))
    removed = min(completion(group) for group in deletes.values())
    if removed <= created or removed < after or checked < after:
        raise ValueError("retirement predates the selected VM observation")
    return checked
