"""Permit ordinary Pod retirement only after the original guest confirmed its signed archive."""

import importlib
import time
import json

from aks_api import ApiError
from aks_scheduler import guest_scope, base, check, selected
from archive_delivery import PACK_LIMIT, bounded, check_committed, digest, encode, published_manifest


def confirmed_stop(cfg, out, stored):
    def read(name):
        return json.loads(bounded(out / (name + ".json"), 256 << 10))

    archive, job = cfg["archive"], cfg["pod"]
    binding, result, ack = read("pod-binding"), read("result"), read("archive-ack")
    manifest = published_manifest(archive)
    events = read("timeline")
    phases = [row["stage"] for row in events]
    times = [row["at_unix"] for row in events]
    attempt = binding["attempt_id"]
    cid = binding["caa"]["container_id"]
    selection = job["selection"]
    check(
        manifest
        and manifest["attempt_id"] == attempt
        and stored == result
        and result["status"] == "exec_committed"
        and result["attempt_id"] == attempt
        and result["private_control_closed"] is True
        and result["liveness"] in ("PASS", "FAIL")
        and binding["job_id"] == job["job_id"] == archive["publication"]["job"]
        and all(binding["pod"][k] == v for k, v in selection.items())
        and selection["uid"] == archive["publication"]["uid"]
        and binding["caa"]["vm_id"].lower() == job["initial_observation"]["vm_id"].lower()
        and binding["caa"]["resource_id"].lower() == job["initial_observation"]["resource_id"].lower(),
        "unconfirmed or unrelated controller result",
    )
    final = "same_task_replied" if result["liveness"] == "PASS" else "echo_failed"
    end = ["exec_committed", "cri_pod_verified", "guest_acknowledged", final, "stop_sent"]
    check(
        phases[-5:] == end
        and all(phases.count(p) == 1 for p in end)
        and all(type(t) is int for t in times)
        and sorted(times) == times,
        "unconfirmed stop order",
    )
    check_committed(archive, manifest, encode(ack["receipt"]))
    pack = bounded(out / "pack.json", PACK_LIMIT)
    record = json.loads(pack)["execution"]["record"]
    echo = read("liveness")
    check(
        ack["guest"] == {"attempt_id": attempt, "pack_sha384": digest(pack)}
        and manifest["sha384"]["pack"] == digest(pack)
        and record["task"]["container_id"] == cid == echo["container_id"]
        and echo["status"] == result["liveness"]
        and echo["pod_uid"] == selection["uid"]
        and echo["event_id"] == record["event_id"]
        and (final == "echo_failed" or bool(echo.get("reply")))
        and importlib.import_module("archive-sender").drained(archive),
        "guest ACK or task differs",
    )
    return dict(
        uid=selection["uid"],
        attempt_id=attempt,
        container_id=cid,
        event_id=record["event_id"],
        guest_ack_sha384=digest(encode(ack)),
        liveness=echo["status"],
        stop=times[-1],
    )


def withdraw(api, policy, ticket, clock=time.time):
    """Clean up only a Pod whose unused allocation has been atomically cancelled."""
    from aks_scheduler import verify_ticket
    from aks_worker import arm_data

    now = int(clock())
    verify_ticket(policy, ticket, now, allow_closed=True)
    check(now >= ticket["expires"], "cannot withdraw live reservation")
    request = ticket["request"]
    uid, name = request["uid"], request["name"]
    slot = api.request(base(policy) + "/configmaps/alloc-" + name)
    meta = slot["metadata"]
    check(
        meta["namespace"] == policy["namespace"]
        and meta["name"] == "alloc-" + name
        and meta["uid"] == policy["slot_uids"][name]
        and not meta.get("deletionTimestamp")
        and slot["data"] == dict(arm_data(ticket, guest_scope(policy)), sandbox="cancelled"),
        "unconfirmed cancellation",
    )
    try:
        pod = api.request(base(policy) + "/pods/" + name)
        if pod["metadata"]["uid"] == uid:
            if not pod["metadata"].get("deletionTimestamp"):
                live = selected(api, policy, name, uid, opened=not pod["spec"].get("schedulingGates"))
                api.retire_pod(policy["namespace"], name, uid, live["metadata"]["resourceVersion"])
            return None
    except ApiError as error:
        if error.code != 404:
            raise
    return dict(withdrawn=uid)


def expire_consumed(programs, policy, ticket, arm, dispatched, now):
    """Fence an expired allocation even if the deployment failed before preparation."""
    from aks_scheduler import verify_ticket
    from aks_worker import arm_data

    verify_ticket(policy, ticket, now, allow_closed=True)
    check(now >= ticket["expires"] == arm["stop_epoch"], "cannot expire a live allocation")
    api = programs.retirement
    request = ticket["request"]
    name, uid = request["name"], request["uid"]
    slot = api.request(base(policy) + "/configmaps/alloc-" + name)
    meta = slot["metadata"]
    check(
        meta["namespace"] == policy["namespace"]
        and meta["name"] == "alloc-" + name
        and meta["uid"] == policy["slot_uids"][name]
        and not meta.get("deletionTimestamp")
        and slot["data"] == dict(arm_data(ticket, guest_scope(policy)), sandbox=arm["sandbox"]),
        "different consumed slot",
    )
    if dispatched:
        programs.seal_transport(ticket)
    release(api, policy, ticket)
    return dict(expired=uid)


def release(api, policy, ticket):
    """A successful DELETE request never substitutes for independent ARM retirement."""
    request = ticket["request"]
    uid, name = request["uid"], request["name"]
    try:
        pod = api.request(base(policy) + "/pods/" + name)
        check(pod["metadata"]["uid"] == uid, "Pod was replaced before retirement")
        if pod["metadata"].get("deletionTimestamp"):
            return
        live = selected(api, policy, name, uid, opened=True)
        check(live["spec"].get("nodeName") == policy["node"]["name"], "different node at retirement")
        api.retire_pod(policy["namespace"], name, uid, live["metadata"]["resourceVersion"])
    except ApiError as error:
        if error.code != 404:
            raise
