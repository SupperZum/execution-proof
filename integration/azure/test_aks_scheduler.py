"""AKS reservation, readiness, allocation and authoritative readback fixtures."""

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from importlib import import_module
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock
from uuid import uuid4

from aks_api import ApiError, list_watch
from aks_queue import LaunchQueue, checksum
from aks_readiness import GALLERY_READER
from aks_scheduler import Scheduler, base, guest_scope, verify_ticket
from aks_worker import Worker
from test_aks_lifecycle import iso, retirement


def uid():
    return str(uuid4())


def fixture(now):
    scope = "/subscriptions/" + uid() + "/resourceGroups/cloud"
    image = "fixture.azurecr.io/team/workload@sha256:" + "1" * 64
    node = dict(name="worker", uid=uid(), bootID=uid())
    selector = {"agentpool": "isolated", "onb17.azure-snp/ready": "true"}
    request = import_module("acceptance-pods").manifest("jobs", "app", "kata-remote", image)
    gate = "proof.example/allocation"
    request["spec"].update(activeDeadlineSeconds=300, schedulingGates=[dict(name=gate)])
    spec = dict(deepcopy(request["spec"]), nodeSelector=selector, schedulerName="default-scheduler")
    gallery = scope + "/providers/Microsoft.Compute/galleries/approved/images/os"
    pins = dict(
        client=uid(),
        tenant=uid(),
        object=uid(),
        scope=scope,
        active_profile="stock",
        stock=gallery + "/versions/1.0.0",
        outside=gallery.replace("/cloud/", "/external/") + "/versions/1.0.0",
        image="fixture.azurecr.io/team/caa@sha256:" + "2" * 64,
        region="eastus",
        sku="Standard_DC2as_v5",
        namespace="system",
        daemonset="adaptor",
        daemonset_uid=uid(),
    )
    pins["assignments"] = dict(
        stock=dict(
            principal=pins["object"],
            role=GALLERY_READER,
            id=gallery + "/providers/microsoft.authorization/roleassignments/" + uid(),
        )
    )
    controller = dict(identity=dict(client=uid(), object=uid(), tenant=pins["tenant"]))
    for key in ("controller", "canary"):
        controller[key] = dict(id=scope + "/providers/Microsoft.Compute/virtualMachines/" + key, vm_id=uid())
    policy = dict(
        version=1,
        namespace="jobs",
        namespace_uid=uid(),
        scope=scope,
        names=["app"],
        slot_uids={"app": uid()},
        runtime="kata-remote",
        runtime_uid=uid(),
        gate=gate,
        node=node,
        spec=spec,
        annotations=request["metadata"]["annotations"],
        labels={},
        config_sha256="3" * 64,
        cluster_id=scope + "/providers/Microsoft.ContainerService/managedClusters/proofs",
        lease_seconds=300,
        not_before=now - 30,
        expires=now + 900,
        profile_sha384="4" * 96,
        packages={
            k: str(n) * 96
            for n, k in enumerate(("controller", "collector", "pod-issuer", "authority", "verifier"), 1)
        },
        gallery=pins,
        controller=controller,
    )
    return policy, request


def caa_pod(pins, name):
    env = dict(
        CLOUD_PROVIDER="azure",
        AZURE_SNP_EXECUTION_PROOF="true",
        AZURE_SNP_MANAGED_IDENTITY="true",
        ENABLE_SECURE_BOOT="true",
        DISABLECVM="false",
        USE_PUBLIC_IP="false",
        AZURE_CLIENT_ID=pins["client"],
        AZURE_TENANT_ID=pins["tenant"],
        AZURE_IMAGE_ID=pins["stock"],
        AZURE_REGION=pins["region"],
        AZURE_INSTANCE_SIZE=pins["sku"],
    )
    owner = dict(
        apiVersion="apps/v1",
        kind="DaemonSet",
        name=pins["daemonset"],
        uid=pins["daemonset_uid"],
        controller=True,
    )
    container = dict(name="caa", image=pins["image"], env=[dict(name=k, value=v) for k, v in env.items()])
    status = dict(
        name="caa",
        image=pins["image"],
        imageID=pins["image"].split("@")[1],
        containerID="containerd://" + "a" * 64,
        ready=True,
        restartCount=0,
        state=dict(running=dict(startedAt=iso(1000))),
    )
    return dict(
        apiVersion="v1",
        kind="Pod",
        metadata=dict(namespace=pins["namespace"], name=pins["daemonset"] + "-x7k2p", ownerReferences=[owner]),
        spec=dict(nodeName=name, containers=[container]),
        status=dict(containerStatuses=[status]),
    )


def probes(policy, ticket, caa, now):
    pins = policy["gallery"]
    actual = caa["status"]["containerStatuses"][0]
    scope = dict(
        pod_uid=ticket["request"]["uid"], node_uid=policy["node"]["uid"], boot_id=policy["node"]["bootID"]
    )
    time = dict(started_utc=iso(now - 1), checked_utc=iso(now))
    facts = dict(
        **scope,
        checked_utc=iso(now),
        caa_readback="PASS",
        private_transport="PASS",
        vxlan_rollback="PASS",
        collector_environment="PASS",
        controller_environment="PASS",
        collector_sender_mtls={"verdict": 404, "pack": 403},
        signing={"authority": ["authority", "policy"], "collector": ["collector"], "pod-issuer": ["tenant"]},
    )
    results = dict(
        stock=dict(
            request_id=uid(),
            requested_id=pins["stock"],
            returned_id=pins["stock"],
            http=200,
            provisioned="Succeeded",
            replication="Completed",
            region_state="Completed",
        ),
        outside=dict(request_id=uid(), requested_id=pins["outside"], http=403, code="AuthorizationFailed"),
    )
    probe = dict(
        **time,
        active=pins["stock"],
        results=results,
        identity=dict(
            aud="https://management.azure.com", appid=pins["client"], oid=pins["object"], tid=pins["tenant"]
        ),
    )
    gallery = dict(
        **scope,
        probe=probe,
        profile="stock",
        caa=dict(
            uid=caa["metadata"]["uid"],
            container_id=actual["containerID"],
            image_id=actual["imageID"],
            restart_count=actual["restartCount"],
        ),
        outside_exists=dict(checked_utc=iso(now), http=200, returned_id=pins["outside"]),
    )
    controller = dict(**policy["controller"], **time, pod_uid=scope["pod_uid"], scope=policy["scope"])
    controller["reads"] = {
        k: dict(requested_id=controller["canary"]["id"] + suffix, request_id=uid(), http=200)
        for k, suffix in (("vm_get", ""), ("instance_view_get", "/instanceView"))
    }
    return dict(environment=facts, gallery=gallery, controller=controller)


def observed_vm(policy, ticket, sandbox, now):
    request = ticket["request"]
    name = request["name"]
    suffix = "podvm-" + name + "-" + sandbox[:8]
    prefix = guest_scope(policy) + "/providers/"
    resource = prefix + "Microsoft.Compute/virtualMachines/" + suffix
    arm = dict(
        pod_uid=request["uid"],
        vm_id=uid(),
        state="Succeeded",
        sandbox=sandbox,
        region="eastus",
        private_ip="10.0.0.5",
        observed_at=iso(now - 2),
        stop_epoch=ticket["expires"],
        resource_id=resource,
        disk=prefix + "Microsoft.Compute/disks/" + suffix + "-disk",
        nic=prefix + "Microsoft.Network/networkInterfaces/" + suffix + "-net-0",
    )
    owner = dict(
        kind="Pod", apiVersion="v1", controller=True, blockOwnerDeletion=True, name=name, uid=request["uid"]
    )
    peer = dict(
        kind="PeerPod",
        apiVersion="confidentialcontainers.org/v1alpha1",
        metadata=dict(
            namespace=request["namespace"],
            uid=uid(),
            ownerReferences=[owner],
            name=name + "-resource-" + "d" * 32,
            finalizers=["peer.pod/finalizer"],
            annotations={"onb17.azure-snp/vm": arm["vm_id"], "onb17.azure-snp/sandbox": sandbox},
        ),
        spec=dict(instanceID=resource, cloudProvider="azure"),
    )
    return dict(arm=arm, peer=peer)


class Api:
    def __init__(self, policy, now):
        node = policy["node"]
        caa = caa_pod(policy["gallery"], node["name"])
        caa["metadata"]["uid"] = uid()
        pod = dict(
            kind="Pod",
            apiVersion="v1",
            metadata=dict(
                name="app",
                namespace="jobs",
                uid=uid(),
                resourceVersion="3",
                annotations=policy["annotations"],
                creationTimestamp=iso(now),
            ),
            spec=deepcopy(policy["spec"]),
        )
        slot = dict(
            metadata=dict(
                name="alloc-app", namespace="jobs", resourceVersion="1", uid=policy["slot_uids"]["app"]
            ),
            data=dict(scope=policy["scope"], sandbox="vacant"),
        )
        self.rows = {
            base(policy): dict(metadata=dict(uid=policy["namespace_uid"])),
            "/api/v1/nodes/worker": dict(
                metadata=dict(
                    name="worker",
                    uid=node["uid"],
                    labels={"kubernetes.io/hostname": "worker", **policy["spec"]["nodeSelector"]},
                ),
                status=dict(
                    nodeInfo=dict(bootID=node["bootID"]), conditions=[dict(type="Ready", status="True")]
                ),
            ),
            "/apis/node.k8s.io/v1/runtimeclasses/kata-remote": dict(
                metadata=dict(uid=policy["runtime_uid"]),
                handler="kata-remote",
                scheduling=dict(nodeSelector=policy["spec"]["nodeSelector"]),
            ),
            base(policy) + "/configmaps/alloc-app": slot,
            base(policy) + "/pods/app": pod,
        }
        self.pod, self.slot, self.caa = pod, slot, caa
        self.caa_pods = lambda: [self.caa]
        self.writes, self.disconnect = [], set()
        self.before_patch = set()

    def request(self, path, patch=None, query=None):
        if path == "/api/v1/namespaces/system/pods":
            pins = self.caa["metadata"]["ownerReferences"][0]
            assert query == {
                "labelSelector": "app.kubernetes.io/name=" + pins["name"],
                "fieldSelector": "spec.nodeName=worker",
                "limit": 4,
            }
            return dict(metadata={}, items=[deepcopy(pod) for pod in self.caa_pods()])
        row = self.rows[path]
        if patch:
            if path in self.before_patch:
                self.before_patch.remove(path)
                raise ConnectionResetError()
            for op in patch:
                keys = [k.replace("~1", "/") for k in op["path"].split("/")[1:]]
                item = row
                for key in keys[:-1]:
                    item = item[key]
                if op["op"] == "test":
                    if item[keys[-1]] != op["value"]:
                        raise ApiError(409)
                elif op["op"] == "remove":
                    item.pop(keys[-1])
                else:
                    item[keys[-1]] = deepcopy(op["value"])
            row["metadata"]["resourceVersion"] = str(int(row["metadata"]["resourceVersion"]) + 1)
            self.writes.append(path)
            if path in self.disconnect:
                raise ConnectionResetError()
        return deepcopy(row)


class Reservations(unittest.TestCase):
    def setUp(self):
        self.now = 1000
        self.policy, _ = fixture(self.now)
        self.api = Api(self.policy, self.now)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.queue = LaunchQueue(self.root, checksum(self.policy))
        self.scheduler = Scheduler(self.api, self.policy, self.queue, lambda: self.now)
        self.services = Mock()
        self.ticket = self.scheduler.enqueue(self.api.pod)
        self.ready = probes(self.policy, self.ticket, self.api.caa, self.now)
        self.services.call.return_value = self.ready

    def worker(self):
        return Worker(
            self.api,
            self.policy,
            LaunchQueue(self.root, checksum(self.policy)),
            self.services,
            lambda: self.now,
        )

    def test_restart_preserves_reservation_and_mutex(self):
        with ThreadPoolExecutor(4) as threads:
            tickets = list(threads.map(lambda _: self.scheduler.enqueue(self.api.pod), range(8)))
        self.assertEqual(tickets, [self.ticket] * 8)
        self.assertNotIn("attempt_id", self.ticket)
        self.assertNotIn("vm_id", self.ticket["request"])
        with self.assertRaises(ValueError):
            self.queue.issue_once(dict(self.ticket["request"], image="wrong"), 1000, 1300)
        with self.queue.worker(), self.assertRaises(BlockingIOError):
            self.worker().once()
        self.assertEqual(self.queue.next_job(self.now)["ticket"], self.ticket)
        self.assertEqual(self.worker().once(), "armed")
        other = self.queue.issue_once(dict(self.ticket["request"], uid=uid()), 1000, 1300)
        self.assertEqual(self.queue.next_job(self.now)["ticket"], self.ticket)
        self.assertEqual(self.queue.get(other["request"]["uid"])["phase"], "queued")
        with self.assertRaises(ValueError):
            LaunchQueue(self.root, "0" * 96)

    def test_lost_patch_replies_do_not_duplicate_allocation_or_launch(self):
        self.api.disconnect = {base(self.policy) + "/configmaps/alloc-app", base(self.policy) + "/pods/app"}
        for stage in ("armed", "opened"):
            with self.assertRaises(ConnectionResetError):
                self.worker().once()
            self.assertEqual(self.worker().once(), stage)
        self.assertEqual(self.api.pod["spec"]["nodeSelector"]["kubernetes.io/hostname"], "worker")
        self.assertEqual(len(self.api.writes), 2)
        self.assertEqual(self.worker().once(), "opened")
        self.assertEqual(self.services.call.call_count, 1)

    def test_stale_or_substituted_observations(self):
        self.worker().once()
        for section, changes in (
            ("environment", {"collector_sender_mtls": {"verdict": 404, "pack": 200}}),
            ("environment", {"caa_readback": "unknown"}),
            ("environment", {"signing": {"authority": ["kbs"]}}),
            ("controller", {"pod_uid": uid()}),
            ("gallery", {"boot_id": uid()}),
            ("gallery", {"profile": "fault"}),
            ("controller", {"checked_utc": iso(850)}),
        ):
            bad = deepcopy(self.ready)
            bad[section].update(changes)
            self.services.call.return_value = bad
            with self.assertRaises(ValueError):
                self.worker().once()
        self.services.call.return_value = self.ready
        self.api.caa["status"]["containerStatuses"][0]["restartCount"] += 1
        with self.assertRaises(ValueError):
            self.worker().once()
        self.assertEqual(len(self.api.writes), 1)
        self.now = 1300
        with self.assertRaisesRegex(ValueError, "wrong Pod withdrawal"):
            self.worker().once()
        self.assertEqual(self.api.slot["data"]["sandbox"], "cancelled")
        self.assertEqual(self.api.writes, [base(self.policy) + "/configmaps/alloc-app"] * 2)
        self.assertTrue(self.api.pod["spec"]["schedulingGates"])

    def test_interrupted_calls_before_write_repeat_only_identical_cas(self):
        slot = base(self.policy) + "/configmaps/alloc-app"
        pod = base(self.policy) + "/pods/app"
        self.api.before_patch.update([slot, pod])
        with self.assertRaises(ConnectionResetError):
            self.worker().once()
        self.assertEqual(self.api.writes, [])
        self.assertEqual(self.worker().once(), "armed")
        with self.assertRaises(ConnectionResetError):
            self.worker().once()
        self.services.call.return_value = None
        self.assertEqual(self.worker().once(), "opening")
        self.assertEqual(self.api.writes, [slot])
        self.services.call.return_value = self.ready
        self.assertEqual(self.worker().once(), "opened")
        self.assertEqual(self.api.writes, [slot, pod])

    def test_gate_changed_before_restart(self):
        self.worker().once()
        self.api.before_patch.add(base(self.policy) + "/pods/app")
        with self.assertRaises(ConnectionResetError):
            self.worker().once()
        self.api.pod["metadata"]["resourceVersion"] = "998"
        with self.assertRaisesRegex(ValueError, "gate changed"):
            self.worker().once()
        self.assertEqual(len(self.api.writes), 1)

    def test_expiry_before_consumption_with_lost_fence_reply(self):
        self.worker().once()
        self.worker().once()
        self.now = self.ticket["expires"]
        self.api.disconnect.add(base(self.policy) + "/configmaps/alloc-app")
        with self.assertRaises(ConnectionResetError):
            self.worker().once()
        self.assertEqual(self.api.slot["data"]["sandbox"], "cancelled")
        self.services.call.return_value = None
        self.assertEqual(self.worker().once(), "opened")
        self.services.call.return_value = {"withdrawn": self.ticket["request"]["uid"]}
        self.assertEqual(self.worker().once(), "expired")
        self.assertIsNone(self.worker().once())
        self.worker().available(self.api.slot["data"])
        self.assertEqual(
            [c.args[0] for c in self.services.call.call_args_list], ["ready", "withdraw", "withdraw"]
        )
        with self.assertRaises(ValueError):
            self.worker().available(dict(self.api.slot["data"], reservation="b" * 96))
        self.assertEqual(len(self.api.writes), 3)

    def test_expired_unknown_arm_request_is_fenced_once(self):
        self.api.before_patch.add(base(self.policy) + "/configmaps/alloc-app")
        with self.assertRaises(ConnectionResetError):
            self.worker().once()
        self.now = self.ticket["expires"]
        self.services.call.return_value = {"withdrawn": self.ticket["request"]["uid"]}
        self.assertEqual(self.worker().once(), "expired")
        self.assertEqual(self.api.slot["data"]["sandbox"], "cancelled")
        self.assertEqual(len(self.api.writes), 1)

    def test_expired_consumed_job_can_retire_but_cannot_activate(self):
        worker = self.worker()
        worker.once()
        worker.once()
        self.api.pod["spec"]["nodeName"] = "worker"
        self.api.slot["data"]["sandbox"] = "a" * 64
        self.now = self.ticket["expires"] + 10
        self.assertEqual(worker.once(), "consumed")
        obs = observed_vm(self.policy, self.ticket, "a" * 64, self.now)
        arm = obs["arm"]
        self.services.call.reset_mock()
        self.services.call.side_effect = [
            obs,
            obs,
            None,
            dict(expired=arm["pod_uid"]),
            retirement(arm["pod_uid"], arm["resource_id"], arm["vm_id"], self.now),
            dict(packages=self.policy["packages"], profile_sha384=self.policy["profile_sha384"]),
        ]
        self.assertEqual(worker.once(), "observed")
        self.assertEqual(worker.once(), "observed")
        self.assertEqual(worker.once(), "retiring")
        self.assertEqual(worker.once(), "retired")
        self.assertEqual(
            [call.args[0] for call in self.services.call.call_args_list],
            ["observe", "witness", "retirement", "expire", "retirement", "finish"],
        )

    def test_service_recomputes_request_even_if_job_digest_is_consistent(self):
        for key, value in (
            ("image", "different"),
            ("config_sha256", "f" * 64),
            ("cluster_id", "other"),
            ("namespace", "other"),
            ("created", self.now + 1),
            ("name", "unapproved"),
        ):
            other = deepcopy(self.ticket)
            other["request"][key] = value
            other["job"] = "aks-" + checksum(other["request"])[:28]
            with self.assertRaises(ValueError):
                verify_ticket(self.policy, other, self.now)
        for key, value in (("issued", True), ("expires", self.ticket["expires"] + 60), ("job", "aks-other")):
            with self.assertRaises(ValueError):
                verify_ticket(self.policy, dict(self.ticket, **{key: value}), self.now)
        with self.assertRaises(ValueError):
            verify_ticket(self.policy, self.ticket, self.ticket["expires"])

    def test_old_hint_and_admission_drift(self):
        hint = deepcopy(self.api.pod)
        for k, v in (("uid", uid()), ("deletionTimestamp", iso(999)), ("annotations", {})):
            with self.subTest(field=k):
                self.api.pod["metadata"][k] = v
                with self.assertRaises(ValueError):
                    self.scheduler.enqueue(hint)
                self.api.pod["metadata"] = deepcopy(hint["metadata"])
        for k, v in (
            ("hostNetwork", True),
            ("initContainers", [{}]),
            ("nodeName", "worker"),
            ("schedulingGates", []),
            ("restartPolicy", "Always"),
            ("containers", []),
        ):
            self.api.pod["spec"][k] = v
            with self.assertRaises(ValueError):
                self.scheduler.enqueue(hint)
            self.api.pod["spec"] = deepcopy(hint["spec"])
        self.api.rows["/api/v1/nodes/worker"]["status"]["nodeInfo"]["bootID"] = uid()
        with self.assertRaises(ValueError):
            self.worker().once()
        self.assertFalse(self.api.writes)

    def test_activation_lost_before_delivery_uses_one_frozen_request(self):
        self.worker().once()
        self.worker().once()
        self.api.pod["spec"]["nodeName"] = "worker"
        sid = self.api.slot["data"]["sandbox"] = "5" * 64
        self.assertEqual(self.worker().once(), "consumed")
        first = observed_vm(self.policy, self.ticket, sid, self.now)
        self.services.call.return_value = first
        self.assertEqual(self.worker().once(), "observed")
        latest = dict(first, arm=dict(first["arm"], observed_at=iso(self.now - 1)))
        packages = dict(packages=self.policy["packages"], profile_sha384=self.policy["profile_sha384"])
        self.services.call.side_effect = [packages, latest, ConnectionResetError()]
        with self.assertRaises(ConnectionResetError):
            self.worker().once()
        changed = dict(latest, arm=dict(latest["arm"], vm_id=uid()))
        self.services.call.side_effect = [{"state": "prepared"}, changed]
        with self.assertRaises(ValueError):
            self.worker().once()
        self.services.call.side_effect = [{"state": "prepared"}, latest, None]
        self.assertEqual(self.worker().once(), "activating")
        self.now += 121
        self.services.call.side_effect = [{"state": "dispatching"}, None]
        self.assertEqual(self.worker().once(), "activating")
        self.services.call.side_effect = [{"state": "running"}]
        self.assertEqual(self.worker().once(), "active")
        requests = [c for c in self.services.call.call_args_list if c.args[0] == "activate"]
        self.assertEqual(len(requests), 2)
        self.assertEqual(requests[0], requests[1])

    def test_replacement_vm_lost_start_and_retirement(self):
        worker = self.worker()
        worker.once()
        worker.once()
        self.api.pod["spec"]["nodeName"] = "worker"
        sid = "5" * 64
        self.api.slot["data"]["sandbox"] = sid
        self.assertEqual(worker.once(), "consumed")
        observed = observed_vm(self.policy, self.ticket, sid, self.now)
        different = deepcopy(observed)
        different["peer"]["metadata"]["uid"] = uid()
        self.services.call.side_effect = [observed, different]
        with self.assertRaisesRegex(ValueError, "different allocation"):
            worker.once()
        self.services.call.side_effect = None
        self.services.call.return_value = observed
        self.assertEqual(worker.once(), "observed")
        prepared = dict(packages=self.policy["packages"], profile_sha384=self.policy["profile_sha384"])
        fresh = deepcopy(observed)
        arm = fresh["arm"]
        arm["observed_at"] = iso(self.now - 1)
        for k, v in (("vm_id", uid()), ("private_ip", "10.0.0.8"), ("nic", arm["nic"] + "a")):
            self.services.call.side_effect = [prepared, dict(fresh, arm=dict(arm, **{k: v}))]
            with self.assertRaises(ValueError):
                worker.once()
        self.services.call.side_effect = [prepared, fresh, ConnectionResetError()]
        with self.assertRaises(ConnectionResetError):
            worker.once()
        self.services.call.side_effect = [
            {"state": "lost"},
            retirement(arm["pod_uid"], arm["resource_id"], arm["vm_id"], self.now),
            None,
            prepared,
        ]
        self.assertEqual(self.worker().once(), "active")
        self.assertEqual(self.worker().once(), "retiring")
        self.assertEqual(self.worker().once(), "retiring")
        self.assertEqual(self.worker().once(), "retired")
        self.assertIsNone(self.worker().once())
        self.assertEqual([c.args[0] for c in self.services.call.call_args_list].count("activate"), 1)

    def test_paginated_list_watch_expiry_and_relist(self):
        pod = deepcopy(self.api.pod)
        del pod["kind"]
        paged = Mock()
        page = dict(kind="PodList", metadata={"resourceVersion": "3", "continue": "more"}, items=[pod])
        last = dict(page, metadata={"resourceVersion": "3"}, items=[])
        paged.request.side_effect = [page, last, last]
        paged.watch.side_effect = [
            iter([{"type": "ERROR", "object": {"code": 410}}]),
            iter([{"type": "ADDED", "object": self.api.pod}]),
        ]
        received = []
        for _ in range(2):
            list_watch(paged, "/names", lambda hint: received.append(self.scheduler.enqueue(hint)))
        self.assertEqual(received, [self.ticket, self.ticket])
        self.assertEqual(paged.request.call_args_list[1].kwargs["query"]["continue"], "more")
        self.assertNotIn("continue", paged.request.call_args_list[-1].kwargs["query"])
