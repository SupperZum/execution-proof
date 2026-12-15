"""Release a reserved AKS Pod once, then reconcile the original Azure incarnation."""

from datetime import datetime, timezone
import re
import time

from aks_api import ApiError
from aks_guard import check as second_observation, observed
from aks_lifecycle import allocation, instant, retired
from aks_queue import checksum
from aks_readiness import worker_ready
from aks_scheduler import (
    guest_scope,
    INVALID,
    TRANSIENT,
    arguments,
    base,
    check,
    load,
    node_check,
    policy_check,
    report,
    selected,
    verify_ticket,
)
from arm_identity import uuid_text


def test_at(path, value):
    return dict(op="test", path=path, value=value)


def match_resource(metadata):
    return [test_at("/metadata/" + k, metadata[k]) for k in ("uid", "resourceVersion")]


def arm_data(ticket, scope):
    return dict(
        podUID=ticket["request"]["uid"],
        sandbox="armed",
        scope=scope,
        reservation=checksum(ticket),
        start=datetime.fromtimestamp(ticket["issued"], timezone.utc).isoformat(),
        expires=str(ticket["expires"]),
    )


def gate_patch(pod, policy):
    spec = pod["spec"]
    return [
        *match_resource(pod["metadata"]),
        test_at("/spec/schedulingGates", spec["schedulingGates"]),
        test_at("/spec/nodeSelector", spec["nodeSelector"]),
        dict(op="add", path="/spec/nodeSelector/kubernetes.io~1hostname", value=policy["node"]["name"]),
        dict(op="remove", path="/spec/schedulingGates"),
    ]


def peer_owner(peer, request, arm):
    meta = peer["metadata"]
    uuid_text(meta["uid"])
    (owner,) = meta["ownerReferences"]
    check(
        peer["kind"] == "PeerPod"
        and peer["apiVersion"] == "confidentialcontainers.org/v1alpha1"
        and meta["namespace"] == request["namespace"]
        and not meta.get("deletionTimestamp")
        and re.fullmatch(re.escape(request["name"]) + "-resource-[a-f0-9]{32}", meta["name"])
        and owner["kind"] == "Pod"
        and owner["apiVersion"] == "v1"
        and owner["controller"] is True
        and owner["blockOwnerDeletion"] is True
        and meta["finalizers"] == ["peer.pod/finalizer"]
        and owner["uid"] == request["uid"]
        and owner["name"] == request["name"]
        and meta["annotations"]["onb17.azure-snp/vm"].lower() == arm["vm_id"].lower()
        and meta["annotations"]["onb17.azure-snp/sandbox"] == arm["sandbox"]
        and peer["spec"]["cloudProvider"] == "azure"
        and peer["spec"]["instanceID"].lower() == arm["resource_id"].lower(),
        "PeerPod ownership",
    )


def same_allocation(first, second):
    return {k: v for k, v in first.items() if k != "observed_at"} == {
        k: v for k, v in second.items() if k != "observed_at"
    }


class Worker:
    def __init__(self, api, policy, queue, services, clock=time.time):
        policy_check(policy, queue.deployment)
        self.api, self.policy, self.queue, self.services = api, policy, queue, services
        self.clock = clock

    def now(self):
        return int(self.clock())

    def valid(self, ticket):
        verify_ticket(self.policy, ticket, self.now())

    def read_slot(self, name):
        path = base(self.policy) + "/configmaps/alloc-" + name
        slot = self.api.request(path)
        meta = slot["metadata"]
        check(
            meta["namespace"] == self.policy["namespace"]
            and meta["name"] == "alloc-" + name
            and meta["uid"] == self.policy["slot_uids"][name]
            and not meta.get("deletionTimestamp")
            and slot["data"]["scope"] == guest_scope(self.policy),
            "foreign allocation slot",
        )
        return path, slot

    def available(self, data):
        if data == {"scope": guest_scope(self.policy), "sandbox": "vacant"}:
            return
        previous = self.queue.get(data["podUID"])
        if previous and previous["phase"] == "expired":
            check(
                data == dict(arm_data(previous["ticket"], guest_scope(self.policy)), sandbox="cancelled")
                and previous["state"].get("fence") == checksum(data),
                "wrong cancellation",
            )
            return
        check(
            previous
            and previous["phase"] == "retired"
            and self.consumed(previous, data) == previous["state"]["sandbox"],
            "previous VM not retired",
        )

    def consumed(self, job, data):
        expected = arm_data(job["ticket"], guest_scope(self.policy))
        sid = data["sandbox"]
        check(
            (sid == "armed" or re.fullmatch("[0-9a-f]{64}", sid)) and data == dict(expected, sandbox=sid),
            "allocation slot differs from reservation",
        )
        return sid

    def expire_unconsumed(self, job):
        ticket = job["ticket"]
        name, uid = (ticket["request"][key] for key in ("name", "uid"))
        path, slot = self.read_slot(name)
        data = slot["data"]
        cancelled = dict(arm_data(ticket, guest_scope(self.policy)), sandbox="cancelled")
        if data != cancelled:
            if data.get("podUID") == uid:
                # A consumed reservation always needs independent retirement,
                # even if its lease has already expired.
                if self.consumed(job, data) != "armed":
                    return None
            else:
                check(job["phase"] in ("claimed", "arming"), "reservation disappeared")
                self.available(data)
            # This competes with the CAA's compare-and-swap. Whichever side
            # loses must read the authoritative slot before deciding again.
            patch = [
                *match_resource(slot["metadata"]),
                test_at("/data", data),
                dict(op="replace", path="/data", value=cancelled),
            ]
            self.api.request(path, patch=patch)
            check(self.read_slot(name)[1]["data"] == cancelled, "cancellation not confirmed")
        result = self.services.call("withdraw", ticket)
        if result is None:
            return job
        check(result == {"withdrawn": uid}, "wrong Pod withdrawal")
        return self.queue.step(job, "expired", self.now(), fence=checksum(cancelled))

    def once(self):
        with self.queue.worker():
            job = self.queue.next_job(self.now())
            if not job:
                return None
            current = self.reconcile(job)
            if current["phase"] != job["phase"]:
                report(current["phase"], job=job["ticket"]["job"], uid=job["ticket"]["request"]["uid"])
            return current["phase"]

    def reconcile(self, job):
        ticket, phase, state = job["ticket"], job["phase"], job["state"]
        request = ticket["request"]
        name, uid = request["name"], request["uid"]
        policy, api = self.policy, self.api
        verify_ticket(policy, ticket, self.now(), allow_closed=True)

        def advance(to, **updates):
            return self.queue.step(job, to, self.now(), **updates)

        if phase in ("claimed", "arming", "armed", "opening", "opened") and self.now() >= ticket["expires"]:
            outcome = self.expire_unconsumed(job)
            if outcome is not None:
                return outcome
        if phase == "claimed":
            self.valid(ticket)
            try:
                selected(api, policy, name, uid)
            except ApiError as exc:
                if exc.code != 404:
                    raise
                return advance("expired")
            node_check(api, policy)
            path, slot = self.read_slot(name)
            self.available(slot["data"])
            desired = arm_data(ticket, guest_scope(policy))
            patch = [
                *match_resource(slot["metadata"]),
                test_at("/data", slot["data"]),
                dict(op="replace", path="/data", value=desired),
            ]
            self.valid(ticket)
            job = advance("arming", arm_patch_sha384=checksum(patch))
            result = api.request(path, patch=patch)
            check(result["data"] == desired, "allocation response differs")
            return advance("armed")

        if phase in ("arming", "armed", "opening", "opened"):
            path, slot = self.read_slot(name)
            if phase == "arming" and slot["data"].get("podUID") != uid:
                # If the first request never reached the API, only the original
                # compare-and-swap on the unchanged vacant slot may be retried.
                self.available(slot["data"])
                desired = arm_data(ticket, guest_scope(policy))
                patch = [
                    *match_resource(slot["metadata"]),
                    test_at("/data", slot["data"]),
                    dict(op="replace", path="/data", value=desired),
                ]
                check(checksum(patch) == state["arm_patch_sha384"], "slot changed during recovery")
                selected(api, policy, name, uid)
                node_check(api, policy)
                self.valid(ticket)
                slot = api.request(path, patch=patch)
            sid = self.consumed(job, slot["data"])
            if phase == "opening":
                current = api.request(base(policy) + "/pods/" + name)
                if not current["spec"].get("schedulingGates"):
                    selected(api, policy, name, uid, opened=True)
                    return advance("opened")
            if phase in ("arming", "armed", "opening"):
                check(sid == "armed", "allocation consumed before gate release")
                if phase == "arming":
                    return advance("armed")
                self.valid(ticket)
                selected(api, policy, name, uid)
                evidence = self.services.call("ready", ticket)
                if evidence is None:
                    return job
                worker_ready(api, policy, ticket, evidence, self.clock())
                node_check(api, policy)
                check(self.read_slot(name)[1]["data"] == slot["data"], "allocation changed during probe")
                pod = selected(api, policy, name, uid)
                self.valid(ticket)
                patch = gate_patch(pod, policy)
                if phase == "opening":
                    # Retry only the original compare-and-swap after another
                    # successful probe. A changed resourceVersion invalidates it.
                    check(checksum(patch) == state["patch_sha384"], "gate changed during recovery")
                else:
                    job = advance("opening", ready_sha384=checksum(evidence), patch_sha384=checksum(patch))
                api.request(base(policy) + "/pods/" + name, patch=patch)
                # Never infer success from a PATCH response alone.
                selected(api, policy, name, uid, opened=True)
                return advance("opened")
            pod = selected(api, policy, name, uid, opened=True)
            if sid == "armed":
                return job
            check(pod["spec"].get("nodeName") == policy["node"]["name"], "unexpected scheduled node")
            return advance("consumed", sandbox=sid)

        if phase == "consumed":
            fresh = self.services.call("observe", ticket, sandbox=state["sandbox"])
            if fresh is None:
                return job
            arm = fresh["arm"]
            retirement_only = self.now() >= ticket["expires"]
            observed(arm, self.clock(), retirement_only=retirement_only)
            allocation(guest_scope(policy), name, uid, state["sandbox"], arm)
            peer_owner(fresh["peer"], request, arm)
            check(
                arm["region"].lower() == policy["gallery"]["region"].lower()
                and arm["stop_epoch"] == ticket["expires"],
                "wrong Azure region or lease",
            )
            witness = self.services.call("witness", ticket, sandbox=state["sandbox"])
            if witness is None:
                return job
            independent = witness["arm"]
            observed(independent, self.clock(), retirement_only=retirement_only)
            peer_owner(witness["peer"], request, independent)
            peer_uid = fresh["peer"]["metadata"]["uid"]
            check(
                same_allocation(arm, independent) and witness["peer"]["metadata"]["uid"] == peer_uid,
                "auditor saw a different allocation",
            )
            return advance("observed", arm=arm, peer_uid=peer_uid, witness_sha384=checksum(witness))

        arm = state["arm"]
        if phase == "retiring":
            done = self.services.call("finish", ticket, arm=arm, retirement_sha384=state["retirement_sha384"])
            if not done:
                return job
            check(
                done["packages"] == policy["packages"] and done["profile_sha384"] == request["profile_sha384"],
                "different role at retirement",
            )
            return advance("retired")
        if phase == "observed" and self.now() < min(ticket["expires"], arm["stop_epoch"]):
            prepared = self.services.call("prepare", ticket, arm=arm)
            if prepared is None:
                return job
            check(
                prepared["packages"] == policy["packages"]
                and prepared["profile_sha384"] == request["profile_sha384"],
                "wrong role packages or deployment",
            )
            latest = self.services.call("observe", ticket, sandbox=state["sandbox"])
            if latest is None:
                return job
            current = latest["arm"]
            allocation(guest_scope(policy), name, uid, state["sandbox"], current)
            peer_owner(latest["peer"], request, current)
            check(
                latest["peer"]["metadata"]["uid"] == state["peer_uid"]
                and all(current[k].lower() == arm[k].lower() for k in ("disk", "nic")),
                "replacement resources",
            )
            node_check(api, policy)
            pod = selected(api, policy, name, uid, opened=True)
            check(
                pod["spec"].get("nodeName") == request["node"]["name"]
                and self.consumed(job, self.read_slot(name)[1]["data"]) == state["sandbox"],
                "changed allocation",
            )
            self.valid(ticket)
            second_observation(arm, current, self.clock())
            job = advance("activating", activation=current, activation_sha384=checksum(current))
            self.services.call("activate", ticket, arm=current)
            return job

        if phase == "activating":
            result = self.services.call("session", ticket, arm=arm)
            if result and result["state"] in ("running", "complete", "failed", "lost"):
                return advance("active", session=result["state"])
            # Only the enrolled controller may affirm a missing handoff. A
            # timeout or a missing reply is never enough to retry dispatch.
            original = state.get("activation")
            if (
                original
                and result
                and result["state"] in ("prepared", "dispatching", "requested")
                and self.clock() < min(ticket["expires"], instant(original["observed_at"]) + 120)
            ):
                check(checksum(original) == state["activation_sha384"], "activation data changed")
                latest = self.services.call("observe", ticket, sandbox=state["sandbox"])
                if latest is None:
                    return job
                current = latest["arm"]
                second_observation(arm, current, self.clock())
                peer_owner(latest["peer"], request, current)
                check(
                    same_allocation(original, current)
                    and latest["peer"]["metadata"]["uid"] == state["peer_uid"],
                    "changed allocation before delivery",
                )
                node_check(api, policy)
                pod = selected(api, policy, name, uid, opened=True)
                check(
                    pod["spec"].get("nodeName") == request["node"]["name"]
                    and self.consumed(job, self.read_slot(name)[1]["data"]) == state["sandbox"],
                    "changed sandbox before delivery",
                )
                self.valid(ticket)
                second_observation(arm, original, self.clock())
                self.services.call("activate", ticket, arm=original)
                return job
        if phase == "active" and state["session"] == "running":
            self.services.call("session", ticket, arm=arm)
        check(phase in ("observed", "activating", "active"), "unexpected launch phase")
        evidence = self.services.call("retirement", ticket, arm=arm)
        if evidence is None:
            if self.now() >= ticket["expires"]:
                # Only the controller can fence its own transport. A lease
                # deadline never substitutes for the independent ARM readback.
                result = self.services.call("expire", ticket, arm=arm)
                check(result is None or result == {"expired": uid}, "different expired Pod")
            return job
        # A retired slot carries no claim about execution or receipt delivery.
        retired(uid, arm["resource_id"], arm["vm_id"], evidence, after=instant(arm["observed_at"]))
        return advance("retiring", retirement_sha384=checksum(evidence))


def main():
    from aks_services import Services
    from aks_submission import submissions
    from pathlib import Path
    import json

    cli = arguments(__doc__)
    cli.add_argument("--services", required=True, help="deployment-owned private mTLS routes")
    cli.add_argument("--services-sha384", required=True)
    args = cli.parse_args()
    check(
        checksum(json.loads(Path(args.services).read_bytes())) == args.services_sha384,
        "changed Worker service configuration",
    )
    worker = Worker(*load(args, "worker"), Services(args.services))
    with submissions(worker, args) as inbox:
        report("worker_ready", deployment=worker.queue.deployment)
        while True:
            check(inbox is None or inbox.is_alive(), "submission service stopped")
            try:
                worker.once()
            except INVALID + TRANSIENT as error:
                report("reconciliation_deferred", error=type(error).__name__)
            time.sleep(1)


if __name__ == "__main__":
    main()
