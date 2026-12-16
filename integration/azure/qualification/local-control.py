"""Real scheduling, role channels and archive recovery with modeled Azure and guest."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
import traceback
from unittest.mock import patch

from cryptography.hazmat.primitives.serialization import Encoding

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aks_workloads import build as services_for_cluster
from test_aks_workloads import complete as configure_cluster
from aks_node import resources
from test_aks_node import inputs as node_inputs
from aks_api import ApiError, Kubernetes
from aks_queue import LaunchQueue, checksum, encode
from aks_scheduler import Scheduler, base, check, guest_scope
from aks_services import READBACK, READBACK_ROLES, ROLES, ROUTES, Services, server
from aks_agent import RoleAgent
from aks_observer import Observer
from aks_programs import Programs
from aks_role_access import install as install_access
from aks_retirement import withdraw
from aks_witness import Witness
import test_aks_config
import test_aks_delivery
from test_aks_observer import ModelArm
from aks_worker import Worker, test_at
from test_aks_scheduler import caa_pod, fixture, probes
from test_tls_api import issue
from qualification.local_guest import LocalExecution, relocate, tenant_fixture

root = Path(sys.argv[1])


def kubectl(*args, body=None, role="admin", denied=None):
    command = ["kubectl", "--request-timeout=8s", "--kubeconfig", root / (role + ".config"), *args]
    deadline = time.monotonic() + 12
    while True:
        output = subprocess.run(command, input=encode(body) if body else None, capture_output=True, timeout=12)
        if not denied:
            break
        if output.returncode:
            check(denied.encode() in output.stderr, "unexpected rejection: " + output.stderr.decode()[:450])
            return
        # The API server loads admission policies asynchronously.
        check("--dry-run=server" in args and time.monotonic() < deadline, "missing expected denial: " + denied)
        time.sleep(0.2)
    if output.returncode:
        raise ValueError("kubectl " + args[0] + " failed: " + output.stderr.decode()[:450])
    return json.loads(output.stdout) if args[0] != "delete" and output.stdout.strip() else None


def create(body, *options, **kwargs):
    return kubectl("create", *options, "-f", "-", "-o", "json", body=body, **kwargs)


def api(role):
    return Kubernetes(**json.loads((root / (role + ".json")).read_bytes()))


def reserve(policy, uid, sid, name="app"):
    # Exercise the production Go claim with exactly the CAA role. No admin fallback.
    cfg = json.loads((root / "caa.json").read_bytes())
    path = root / "reservation.json"
    path.write_bytes(
        encode(
            dict(cfg, namespace=policy["namespace"], name=name, scope=guest_scope(policy), uid=uid, sandbox=sid)
        )
    )
    result = subprocess.run(
        [os.environ["AZURE_AKS_RESERVATION_TEST"], "-test.run=^TestAzureSNPLocalReservation$", "-test.v"],
        env={"AZURE_AKS_LOCAL_RESERVATION": str(path)},
        timeout=12,
        capture_output=True,
    )
    check(
        result.returncode == 0 and b"--- PASS: TestAzureSNPLocalReservation" in result.stdout,
        "Go CAA reservation or second claim denial failed",
    )


def bootstrap(inputs):
    policy, request = fixture(int(time.time()))
    policy["gallery"].update(guest_scope=policy["scope"] + "-guests", federated_account="adaptor")
    request["spec"]["containers"][0]["image"] = inputs.cfg["selection"]["image"]
    policy["gallery"]["image"] = "testacr.azurecr.io/acceptance/aks-caa@sha256:" + "3" * 64
    request["spec"]["terminationGracePeriodSeconds"] = 0
    kubectl("create", "-f", os.environ["AZURE_AKS_PEERPOD_CRD"], "-o", "json")
    for ns in ("jobs", "control", "system"):
        uid = create(dict(apiVersion="v1", kind="Namespace", metadata=dict(name=ns)))["metadata"]["uid"]
        if ns == "jobs":
            policy["namespace_uid"] = uid
    selector = policy["spec"]["nodeSelector"]
    node = policy["node"]
    labels = {**selector, "kubernetes.io/hostname": node["name"]}
    obj = create(dict(apiVersion="v1", kind="Node", metadata=dict(name=node["name"], labels=labels)))
    node["uid"] = obj["metadata"]["uid"]
    kubectl("patch", "node", node["name"], "--type=merge", "-p", '{"spec":{"taints":[]}}', "-o", "json")
    capacity = dict(cpu="4", memory="8Gi", pods="30")
    status = dict(
        capacity=capacity,
        allocatable=capacity,
        nodeInfo=dict(bootID=node["bootID"]),
        conditions=[dict(type="Ready", status="True")],
    )
    kubectl(
        "patch",
        "node",
        node["name"],
        "--type=merge",
        "--subresource=status",
        "-p",
        json.dumps({"status": status}),
        "-o",
        "json",
    )
    manifests = resources(node_inputs(policy))["objects"]["items"]
    deployed = [create(item, "--validate=strict") for item in manifests]
    runtime, daemon, reader = deployed[-3:]
    check(
        runtime["scheduling"]["nodeSelector"] == selector
        and reader["spec"]["template"]["spec"]["automountServiceAccountToken"] is False,
        "node resources were changed during admission",
    )
    policy["runtime_uid"] = runtime["metadata"]["uid"]
    policy["gallery"]["daemonset_uid"] = daemon["metadata"]["uid"]
    caa = caa_pod(policy["gallery"], node["name"])
    caa["spec"] = dict(daemon["spec"]["template"]["spec"], nodeName=node["name"])
    caa["metadata"]["labels"] = daemon["spec"]["template"]["metadata"]["labels"]
    status = caa.pop("status")
    create(caa)
    fresh = kubectl(
        "patch",
        "-n",
        "system",
        "pod",
        caa["metadata"]["name"],
        "--subresource=status",
        "--type=merge",
        "-p",
        json.dumps({"status": dict(status, phase="Running")}),
        "-o",
        "json",
    )
    policy["spec"] = create(request, "--dry-run=server", "--validate=strict")["spec"]
    policy["names"] = ["app", "second"]
    for name in policy["names"]:
        slot = create(
            dict(
                apiVersion="v1",
                kind="ConfigMap",
                metadata=dict(name="alloc-" + name, namespace="jobs"),
                data=dict(sandbox="vacant", scope=guest_scope(policy)),
            )
        )
        policy["slot_uids"][name] = slot["metadata"]["uid"]
    policy, _ = test_aks_config.populate(inputs.root, inputs.cfg, policy["not_before"] + 30, policy)
    layout, pin, rollout = configure_cluster(inputs.root, policy)
    service_objects = 0
    for resource in services_for_cluster(inputs.root, layout, rollout)["items"]:
        if resource["kind"] in {"ConfigMap", "PersistentVolumeClaim", "Service", "NetworkPolicy", "Deployment"}:
            create(resource, "--dry-run=server", "--validate=strict")
            service_objects += 1
        else:
            create(resource, "--validate=strict")
    check(service_objects == 25, "incomplete compact deployment")
    create(
        dict(
            apiVersion="rbac.authorization.k8s.io/v1",
            kind="Role",
            metadata=dict(name="submit", namespace="jobs"),
            rules=[dict(apiGroups=[""], resources=["pods"], verbs=["create"])],
        )
    )
    create(
        dict(
            apiVersion="rbac.authorization.k8s.io/v1",
            kind="RoleBinding",
            metadata=dict(name="submit", namespace="jobs"),
            subjects=[dict(kind="User", name="submitter")],
            roleRef=dict(kind="Role", name="submit", apiGroup="rbac.authorization.k8s.io"),
        )
    )
    deadline = time.monotonic() + 15
    while True:
        try:
            api("scheduler").request(base(policy) + "/pods")
            api("worker").request(base(policy) + "/configmaps/alloc-app")
            break
        except ApiError as exc:
            if exc.code != 403 or time.monotonic() >= deadline:
                raise
            time.sleep(0.2)
    for admission in ("proof-jobs-pod", "proof-jobs-slot"):
        path = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/" + admission
        check(
            not api("admin").request(path).get("status", {}).get("typeChecking", {}).get("expressionWarnings"),
            "admission type mismatch",
        )
    return policy, request, fresh, pin


def routes(stack, policy, handle):
    ca = issue(root, "ca")
    client, _ = issue(root, "worker", ca)
    reader, _ = issue(root, "reader", ca)
    read_routes = {}
    mapping = {}
    for role in (*ROLES, "auditor"):
        cert, _ = issue(root, "server", ca)
        opts = dict(
            cert=str(root / "server.crt"),
            key=str(root / "server.key"),
            client_ca=str(root / "ca.crt"),
            host="127.0.0.1",
            port=0,
            role=role,
            deployment=checksum(policy),
            worker_der_sha256=sha256(client.public_bytes(Encoding.DER)).hexdigest(),
        )
        if role in READBACK_ROLES:
            opts["auditor_der_sha256"] = sha256(reader.public_bytes(Encoding.DER)).hexdigest()
        listener = server(opts, policy, handle)
        thread = threading.Thread(target=listener.serve_forever, args=(0.02,))
        thread.start()
        stack.callback(listener.server_close)
        stack.callback(thread.join)
        stack.callback(listener.shutdown)
        path = root / (role + ".tls")
        path.write_bytes(
            encode(
                dict(
                    url="https://127.0.0.1:" + str(listener.server_port),
                    ca=str(root / "ca.crt"),
                    cert=str(root / "worker.crt"),
                    key=str(root / "worker.key"),
                )
            )
        )
        mapping[role] = dict(
            tls=str(path), server_der_sha256=sha256(cert.public_bytes(Encoding.DER)).hexdigest()
        )
        if role in READBACK_ROLES:
            personal = root / (role + ".reader.tls")
            personal.write_bytes(
                encode(
                    dict(
                        json.loads(path.read_bytes()),
                        cert=str(root / "reader.crt"),
                        key=str(root / "reader.key"),
                    )
                )
            )
            read_routes[role] = dict(mapping[role], tls=str(personal))
    (root / "reader-routes.json").write_bytes(encode(read_routes))
    path = root / "routes.json"
    path.write_bytes(encode(mapping))
    return Services(path)


class LostReply:
    def __init__(self):
        self.client = api("worker")
        self.applied = []

    def request(self, path, **args):
        result = self.client.request(path, **args)
        if "patch" in args:
            self.applied.append(path)
            raise ConnectionResetError()
        return result


def denied(call, expected):
    try:
        call()
    except ApiError as error:
        if error.code == expected:
            return
        raise
    raise ValueError("unexpected permission")


def eventually(predicate, message, seconds=20):
    until = time.monotonic() + seconds
    while not predicate():
        check(time.monotonic() < until, message)
        time.sleep(0.1)


def autonomous(stack, policy, request, queue, state, submitted, activated):
    """Start both actual CLI loops first, remove the client, and restart the worker after dispatch."""
    file = root / "policy.json"
    file.write_bytes(encode(policy))
    directory = Path(__file__).resolve().parents[1]
    pin = checksum(policy)
    running = []
    routes_file = root / "routes.json"
    route_pin = checksum(json.loads(routes_file.read_bytes()))
    separate = root / "submission"
    separate.mkdir()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    ca = issue(separate, "ca")
    server_pin = sha256(issue(separate, "server", ca)[0].public_bytes(Encoding.DER)).hexdigest()
    client_pin = sha256(issue(separate, "watcher", ca)[0].public_bytes(Encoding.DER)).hexdigest()
    tls = str(separate / "ca.crt")
    endpoint = dict(
        url="https://127.0.0.1:" + str(port),
        ca=tls,
        cert=str(separate / "watcher.crt"),
        key=str(separate / "watcher.key"),
    )
    (separate / "endpoint.json").write_bytes(encode(endpoint))
    configs = {
        "scheduler": dict(
            endpoint=str(separate / "endpoint.json"),
            endpoint_sha384=checksum(endpoint),
            peer_der_sha256=server_pin,
        ),
        "worker": dict(
            host="127.0.0.1",
            port=port,
            ca=tls,
            cert=str(separate / "server.crt"),
            key=str(separate / "server.key"),
            peer_der_sha256=client_pin,
        ),
    }
    for role, cfg in configs.items():
        cfg.update(deployment=pin, role=role)
        (separate / (role + ".json")).write_bytes(encode(cfg))

    def stop(proc):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)

    def start(role, *extra):
        log = root / (role + str(len(running)) + ".log")
        args = [
            sys.executable,
            "-B",
            directory / ("aks_" + role + ".py"),
            file,
            "--sha384",
            pin,
            "--inbox",
            separate / (role + ".json"),
            "--inbox-sha384",
            checksum(configs[role]),
            *(["--state", state, "--services-sha384", route_pin] if role == "worker" else []),
            "--api",
            root / (role + ".json"),
            "--control-namespace",
            "control",
            *extra,
        ]
        with log.open("xb") as out:
            proc = subprocess.Popen(
                args, env={"PATH": os.environ["PATH"]}, stdout=out, stderr=out, stdin=subprocess.DEVNULL
            )
        running.append((proc, log))
        stack.callback(stop, proc)
        eventually(lambda: proc.poll() is not None or b"\n" in log.read_bytes(), role + " startup")
        check(
            proc.poll() is None and json.loads(log.read_bytes().splitlines()[0])["stage"] == role + "_ready",
            role + " process failed during startup",
        )
        return proc

    worker = start("worker", "--services", root / "routes.json")
    scheduler = start("scheduler")
    created = create(request, role="client")
    uid = created["metadata"]["uid"]
    for suffix in ("identity", "config", "json"):
        (root / ("client." + suffix)).unlink()
    eventually(lambda: queue.get(uid) is not None, "no durable scheduler submission")
    ticket = queue.get(uid)["ticket"]
    stop(scheduler)
    scheduler = start("scheduler")
    eventually(
        lambda: b'"reserved"' in running[-1][1].read_bytes(), "stateless Scheduler did not relist", seconds=5
    )
    check(queue.get(uid)["ticket"] == ticket, "scheduler restart changed ticket")
    submitted.set()
    admin = api("admin")
    prefix = base(policy)
    path = prefix + "/pods/app"
    slot = prefix + "/configmaps/alloc-app"
    eventually(
        lambda: admin.request(path)["spec"].get("nodeName") == policy["node"]["name"], "Pod was not scheduled"
    )
    check(admin.request(slot)["data"]["podUID"] == uid, "wrong reserved UID")
    reserve(policy, uid, "3" * 64)
    check(activated.wait(20), "no activation after standalone submission")
    stop(worker)
    check(queue.get(uid)["phase"] == "activating", "activation intent not committed before dispatch")
    replacement = start("worker", "--services", root / "routes.json")
    eventually(lambda: queue.get(uid)["phase"] == "retired", "worker did not recover after dispatch")
    check(scheduler.poll() is None and replacement.poll() is None, "control process stopped unexpectedly")
    stop(replacement)
    stop(scheduler)
    job = queue.get(uid)
    events = []
    for _, log in running:
        events.extend(json.loads(row)["stage"] for row in log.read_bytes().splitlines())
    check(not any("deferred" in value for value in events), "control service failed")
    return dict(
        uid=uid,
        job=job["ticket"]["job"],
        phase=job["phase"],
        client_removed_before_ready=True,
        activation_dispatches=1,
        scheduler_restarts=1,
        scheduler_storage="none",
        recovered_ticket_sha384=checksum(ticket),
        worker_restarts=1,
        standalone_process_events=events,
    )


def exercise(inputs):
    tenant = tenant_fixture(inputs)
    policy, pod, caa, pin = bootstrap(inputs)
    admin = api("admin")
    prefix = base(policy)
    slot = prefix + "/configmaps/alloc-app"
    path = prefix + "/pods/app"
    denied(lambda: api("client").request(prefix + "/pods"), 403)
    denied(lambda: api("scheduler").request(slot), 403)
    denied(lambda: api("worker").request(prefix + "/pods"), 403)
    denied(lambda: api("worker").request(prefix + "/secrets"), 403)
    denied(lambda: api("caa").request(slot), 403)
    ungated = json.loads(encode(pod))
    del ungated["spec"]["schedulingGates"]
    create(ungated, "--dry-run=server", role="client", denied="allocation gate")
    state = root / "state"
    state.mkdir(mode=0o700)
    queue = LaunchQueue(state, checksum(policy))
    scheduler = Scheduler(api("scheduler"), policy, queue)
    arm = None
    activations, receipts = [], []
    submitted, activated = threading.Event(), threading.Event()
    standalone = False
    configured = []
    grants = {}
    scoped_gets = []
    agents = {}
    peerpods = []
    retired_uids = []

    class LocalPrograms(Programs):
        def controller(self, ticket):
            return relocate(self, super().controller(ticket))

        def readback(self, ticket):
            if self.role == "pod-issuer":
                with patch("pod_issuer.Issuer", return_value=execution.issuers[ticket["job"]]):
                    return super().readback(ticket)
            return super().readback(ticket)

        def prepare(self, ticket, arm):
            result = super().prepare(ticket, arm)
            if self.role in grants:
                access = self.config / "acceptance/tls/kubeconfig"
                p = ticket["request"]
                response = subprocess.run(
                    [
                        "kubectl",
                        "--kubeconfig",
                        access,
                        "-n",
                        p["namespace"],
                        "get",
                        "pod",
                        p["name"],
                        "-o",
                        "json",
                    ],
                    timeout=10,
                    capture_output=True,
                    check=True,
                )
                check(json.loads(response.stdout)["metadata"]["uid"] == p["uid"], "wrong Pod readback")
                scoped_gets.append((self.role, p["uid"]))
            configured.append((self.role, ticket["job"]))
            return result

        def confirm(self, ticket, current):
            check(
                current["vm_id"] == self.controller(ticket)["pod"]["initial_observation"]["vm_id"],
                "different simulated VM",
            )

        def activate(self, ticket, current):
            self.first = True
            activations.append(ticket["job"])
            execution.run(ticket)
            if standalone:
                activated.set()

        def session(self, ticket):
            if self.first:
                self.first = False
                return None
            result = super().session(ticket)
            check(result["state"] == "complete", "missing confirmed guest stop")
            retired_uids.append(ticket["request"]["uid"])
            return result

        def finish(self, ticket, arm, dispatched):
            if self.role == "controller":
                return super().finish(ticket, arm, dispatched)
            return True

    for role in ROLES:
        directory = inputs.root / role
        for subdir in ("private-state", "installed"):
            (directory / subdir).mkdir(mode=0o700)
        (directory / "persistent" / ("onb17-" + role)).mkdir(mode=0o700, parents=True)
        programs = LocalPrograms(
            role,
            policy,
            directory,
            directory / "tls",
            pin,
            inputs.root / (role + ".package"),
            config=directory / "installed",
            persistent=directory / "persistent",
            retirement=api("retirement") if role == "controller" else None,
        )
        agents[role] = RoleAgent(role, policy, checksum(policy), directory / "private-state", programs)
        if role in ("pod-issuer", "controller"):
            grants[role] = install_access(
                programs.config, policy, "control", role, json.loads((root / (role + ".json")).read_bytes())
            )

    witness_state = root / "auditor-state"
    witness_state.mkdir(mode=0o700)

    def respond(action, ticket, **fields):
        nonlocal arm
        now = int(time.time())
        if action == "withdraw":
            return withdraw(api("retirement"), policy, ticket, clock=lambda: ticket["expires"])
        if action.startswith("signer-"):
            role = action.removeprefix("signer-")
            facts = probes(policy, ticket, caa, now)["environment"]
            return dict(
                pod_uid=facts["pod_uid"],
                checked_utc=facts["checked_utc"],
                role=role,
                keys=facts["signing"][role],
            )
        if action in ("ready", "ready-controller", "ready-collector"):
            if standalone:
                check(submitted.wait(5), "client still present at readiness")
            result = probes(policy, ticket, caa, now)
            facts = result["environment"]
            if action == "ready":
                return dict(
                    gallery=result["gallery"],
                    **{
                        k: facts[k]
                        for k in (
                            "checked_utc",
                            "pod_uid",
                            "node_uid",
                            "boot_id",
                            "caa_readback",
                            "vxlan_rollback",
                        )
                    },
                )
            if action == "ready-collector":
                return {k: facts[k] for k in ("checked_utc", "pod_uid", "collector_environment")}
            return dict(
                controller=result["controller"],
                **{
                    k: facts[k]
                    for k in (
                        "checked_utc",
                        "pod_uid",
                        "controller_environment",
                        "private_transport",
                        "collector_sender_mtls",
                    )
                },
            )
        if action == "observe":
            if arm is None:
                arm = ModelArm(policy, ticket, fields["sandbox"], now)
                arm.peer["metadata"].pop("uid")
                arm.peer = create(arm.peer)
                peerpods.append(arm.peer["metadata"]["uid"])
            return Observer(policy, api("verifier"), arm, arm.subnet).observe(ticket, fields["sandbox"])
        if action in READBACK:
            return agents[READBACK[action]].readback(ticket)
        if action not in ("witness", "retirement"):
            return agents[ROUTES[action]](action, ticket, **fields)
        independent = Witness(
            Observer(policy, api("auditor"), arm, arm.subnet), witness_state, capture=execution.capture
        )
        if action == "witness":
            return independent(action, ticket, **fields)
        check(action == "retirement", "unexpected service")
        denied(lambda: admin.request(prefix + "/pods/" + ticket["request"]["name"]), 404)
        if not arm.deleted:
            # Emulate the external PeerPod controller's finalizer, using the actual CRD.
            meta = arm.peer["metadata"]
            resource = "/apis/confidentialcontainers.org/v1alpha1/namespaces/jobs/peerpods/" + meta["name"]
            admin.request(
                resource,
                patch=[test_at("/metadata/uid", meta["uid"]), dict(op="remove", path="/metadata/finalizers")],
            )
            kubectl(
                "delete",
                "-n",
                "jobs",
                "peerpods.confidentialcontainers.org",
                meta["name"],
                "--wait=true",
                "-o",
                "name",
            )
            arm.deleted = True
        return independent(action, ticket, **fields)

    with ExitStack() as stack, ThreadPoolExecutor(1) as threads:

        def unit(op, service):
            if service.startswith(("onb17-pod-session@", "onb17-pod-controller@", "onb17-outbox@")):
                return "inactive"
            return "active"

        stack.enter_context(patch("aks_programs.unit", side_effect=unit))

        def handle(action, ticket, **fields):
            try:
                return respond(action, ticket, **fields)
            except Exception:
                # Only synthetic qualification data is ever used by this test.
                traceback.print_exc()
                raise

        services = routes(stack, policy, handle)
        execution = LocalExecution(stack, inputs, policy, agents, root / "reader-routes.json", tenant, kubectl)
        stale = scheduler.enqueue(create(pod, role="client"))
        expiry = Worker(api("worker"), policy, queue, services)
        check(expiry.once() == "armed", "test reservation not armed")
        expiry.clock = lambda: stale["expires"]
        check(expiry.once() == "armed", "expected pending withdrawal")
        check(admin.request(slot)["data"]["sandbox"] == "cancelled", "slot not fenced")
        denied(
            lambda: api("caa").request(slot, patch=[dict(op="replace", path="/data/sandbox", value="d" * 64)]),
            422,
        )
        check(expiry.once() == "expired", "unused lease not cancelled")
        denied(lambda: admin.request(path), 404)
        check(not configured and not activations, "unused lease reached services")
        for index, name in enumerate(policy["names"], 1):
            worker_api = LostReply()
            arm = None
            slot = prefix + "/configmaps/alloc-" + name
            path = prefix + "/pods/" + name
            watch = threads.submit(scheduler.once, 3)
            time.sleep(0.3)
            request = json.loads(encode(pod))
            request["metadata"]["name"] = name
            created = create(request, role="client")
            uid = created["metadata"]["uid"]
            watch.result(timeout=15)
            job = queue.get(uid)
            check(
                job and job["phase"] == "queued" and "nodeName" not in admin.request(path)["spec"], "missed Pod"
            )
            denied(
                lambda uid=uid, path=path: api("scheduler").request(
                    path, patch=[test_at("/metadata/uid", uid)]
                ),
                403,
            )
            denied(
                lambda uid=uid, path=path: api("client").request(path, patch=[test_at("/metadata/uid", uid)]),
                403,
            )
            denied(
                lambda created=created, name=name: api("retirement").retire_pod(
                    "jobs", name, policy["node"]["uid"], created["metadata"]["resourceVersion"]
                ),
                409,
            )
            denied(
                lambda uid=uid, path=path: api("auditor").request(path, patch=[test_at("/metadata/uid", uid)]),
                403,
            )

            def step(worker_api=worker_api):
                return Worker(worker_api, policy, LaunchQueue(state, checksum(policy)), services).once()

            for phase in ("armed", "opened"):
                try:
                    step()
                except ConnectionResetError:
                    pass
                else:
                    raise ValueError("lost response was not exercised")
                check(step() == phase, "failed to reconcile applied patch")
            deadline = time.monotonic() + 25
            while admin.request(path)["spec"].get("nodeName") != policy["node"]["name"]:
                check(time.monotonic() < deadline, "real scheduler did not bind the released Pod")
                time.sleep(0.2)
            sid = str(index) * 64
            consume = [
                test_at("/data/podUID", uid),
                test_at("/data/sandbox", "armed"),
                dict(op="replace", path="/data/sandbox", value=sid),
            ]
            reserve(policy, uid, sid, name)
            denied(lambda consume=consume, slot=slot: api("caa").request(slot, patch=consume), 422)
            for phase in ("consumed", "observed", "activating", "active"):
                check(step() == phase, "wrong worker phase")
            check(step() == "retiring" and step() == "retired" and step() is None, "slot not retired")
            check(worker_api.applied == [slot, path], "duplicate mutation")
            receipts.append(
                dict(
                    uid=uid,
                    job=job["ticket"]["job"],
                    phase=queue.get(uid)["phase"],
                    applied_patches=2,
                    lost_patch_replies=2,
                    double_consume="denied",
                )
            )
        arm, standalone = None, True
        receipts.append(autonomous(stack, policy, pod, queue, state, submitted, activated))
        result = execution.matrix(witness_state, activations)
    check(
        [item["job"] for item in receipts] == activations and len(set(activations)) == 3, "duplicate activation"
    )
    check(configured == [(role, job) for job in activations for role in ROLES], "wrong role preparation")
    check(
        scoped_gets == [(r, row["uid"]) for row in receipts for r in ("pod-issuer", "controller")],
        "incomplete Pod readbacks",
    )
    witness_jobs = [p.parent.name for p in witness_state.glob("*/retirement.json")]
    check(set(witness_jobs) == set(activations) and len(witness_jobs) == 3, "incomplete witness log")
    check(len(set(peerpods)) == 3 and retired_uids == [item["uid"] for item in receipts], "wrong retired Pod")
    print(
        json.dumps(
            dict(
                status="PASS",
                components=["etcd", "kube-apiserver", "kube-scheduler"],
                node_objects=8,
                compact_server_dry_run=25,
                caa_identity="projected service account, exchange not run",
                guest_group_isolated=guest_scope(policy) != policy["scope"],
                kubectl_gets=scoped_gets,
                access_reviews=grants,
                scope="Actual API, scheduler, RBAC, admission, mTLS, CAA slot, role decisions, issuer, delivery, signed archive, PeerPod CRD and UID deletion. Modeled ARM, CRI, PeerPod finalizer, packages, systemd, guest, signer, Blob and SNP appraisal.",
                modeled_matrix=result,
                configurations=len(configured),
                expired=dict(
                    uid=stale["request"]["uid"],
                    phase="expired",
                    fence="cancelled",
                    late_caa=422,
                    pod=404,
                    clock="modeled",
                ),
                peer_uids=peerpods,
                uid_delete_conflicts=2,
                witnessed_retirements=len(witness_jobs),
                cases=receipts,
                pod_creates=len(receipts) + 1,
                activations=len(activations),
                rbac_denials=11,
                cloud="NOT RUN",
            )
        )
    )


if __name__ == "__main__":
    inputs = test_aks_delivery.Delivery()
    inputs.setUp()
    try:
        exercise(inputs)
    finally:
        inputs.doCleanups()
