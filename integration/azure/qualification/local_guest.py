"""Loopback qualification for the post-scheduling path. No Azure or real guest here."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from importlib import import_module
import json
import os
from pathlib import Path
import socket
import ssl
import threading
import time
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aks_audit import audit
from aks_capture import Capture
from aks_scheduler import check
from aks_trust import public_policy
from archive_delivery import Outbox, checkpoint, deliver_archive, enrollment, write_once
from azure_verifier import AzureVerifier, CLI, WORKER
from collector import digest, encode
from journal_collector import JournalStore
import pod_binding
import pod_issuer
import pod_session
import registration_service
from test_aks_ack import pair, command, frame
from test_aks_audit import simulated_snp
from test_authority_service import ImmutableObjects
from tls_api import PrivateServer, service

sender = import_module("archive-sender")


def read(path):
    return json.loads(Path(path).read_bytes())


def tenant_fixture(inputs):
    key = Ed25519PrivateKey.generate()
    raw = list(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    for name, field in (("aks/snp-role.json", "tenant_public_key"), ("signer-keys.json", "tenant")):
        path = inputs.root / name
        path.write_bytes(encode(dict(read(path), **{field: raw})))
    return key


def relocate(programs, value):
    # Keep the signed selection and trust untouched. Only paths are local to this process.
    raw = encode(value).decode()
    for prefix, local in (("/etc/onb17", programs.config), ("/var/lib", programs.persistent)):
        raw = raw.replace('"' + prefix + "/", '"' + str(local) + "/")
    return json.loads(raw)


def listen(stack, listener):
    stack.callback(listener.server_close)
    thread = threading.Thread(target=listener.serve_forever, args=(0.01,))
    thread.start()
    stack.callback(thread.join, 5)
    stack.callback(listener.shutdown)
    return listener.server_port


class LocalExecution:
    def __init__(self, stack, inputs, policy, agents, routes, tenant, kubectl):
        self.stack, self.inputs, self.policy, self.agents = stack, inputs, policy, agents
        self.routes, self.tenant, self.kubectl = routes, tenant, kubectl
        self.root = inputs.root
        self.journal, self.verdicts, self.calls = ImmutableObjects(), {}, []
        self.issuers = {}
        self.hardware = Path(os.environ.get("AZURE_OFFLINE_RUNTIME", self.root / "runtime"))
        self.manifest = self.hardware.with_name(self.hardware.name + "-files.sha384")
        if not os.environ.get("AZURE_OFFLINE_RUNTIME"):
            # CI has no real VM bundle. Appraisal is explicitly simulated in both environments.
            for target in (CLI, WORKER):
                path = self.hardware / target
                path.parent.mkdir(mode=0o700, exist_ok=True, parents=True)
                path.write_bytes(b"simulated")
            self.manifest.write_text(
                "".join(digest(b"simulated") + " " + name + "\n" for name in (CLI, WORKER))
            )
        self.base = self.root / "reader-policy.json"
        self.base.write_bytes(encode(public_policy(self.root)))
        self.repo = read(self.root / "preparation.json")["registry_repository"]
        dns = socket.getaddrinfo

        def loopback(host, *args, **kwargs):
            if host in ("pod-issuer", "collector", "verifier", "proof-collector.control.svc"):
                host = "127.0.0.1"
            return dns(host, *args, **kwargs)

        stack.enter_context(patch("socket.getaddrinfo", loopback))
        stack.enter_context(patch.object(AzureVerifier, "replay", side_effect=self.model_appraisal))
        self.capture = None

    def model_appraisal(self, pack, trust, intent, expected):
        # Let the native AzureVerifier.__call__ enforce the cross-attempt checks.
        # A simulated hardware result alone gives no assurance of real SNP execution.
        return self.verdicts[digest(pack)]

    def config(self, role, section, job):
        programs = self.agents[role].programs
        return relocate(programs, read(programs.config / section / (job + ".json")))

    def route(self, role, source, target, port, job):
        config = relocate(self.agents[role].programs, read(source))
        expected = {"pod-issuer": 17442, "verifier": 17443, "collector": 17444}[target]
        if (role, target) == ("verifier", "collector"):
            target = "proof-collector.control.svc"
        check(config["url"] == f"https://{target}:{expected}", "unapproved route")
        config.update(url=f"https://{target}:{port}")
        path = self.root / (job + "." + Path(source).name)
        path.write_bytes(encode(config))
        return str(path)

    def archive(self, job):
        if self.capture:
            return self.archive_port
        cfg = self.config("collector", "collector", job)
        check(read(cfg["policy"]) == read(self.base), "unexpected archive policy")
        tls = relocate(self.agents["collector"].programs, read(cfg["tls"]))
        tls.update(host="127.0.0.1", port=0)
        listener = self.root / "collector.json"
        listener.write_bytes(encode(tls))
        self.store = JournalStore(self.journal, self.root)
        self.store.bind_signer(self.inputs.signer)
        replay = AzureVerifier(self.hardware, self.manifest, self.base)
        self.archive_port = listen(self.stack, service(listener, self.store, self.inputs.signer, replay))
        pki = self.root / "separate"
        endpoint = self.root / "archive-endpoint.json"
        endpoint.write_bytes(
            encode(
                dict(
                    url=f"https://collector:{self.archive_port}",
                    ca=str(pki / "ca.crt"),
                    cert=str(pki / "independent-reader.crt"),
                    key=str(pki / "independent-reader.key"),
                )
            )
        )
        tls_pin = read(self.root / "pki-pins.json")["roles"]["collector"]["der_sha256"]
        options = dict(
            registry_repository=self.repo,
            runtime=str(self.hardware),
            manifest=str(self.manifest),
            runtime_manifest_sha384=digest(self.manifest.read_bytes()),
            server_der_sha256=tls_pin,
        )
        for key, path in (
            ("policy", self.base),
            ("routes", self.routes),
            ("endpoint", endpoint),
            ("public_key", self.root / "collector.pem"),
        ):
            options[key] = str(path)
            options[key + "_sha384"] = digest(path.read_bytes())
        self.capture = Capture(options, self.policy)
        return self.archive_port

    def issuer(self, stack, cfg, binding, readback, arm, job):
        issuer = pod_issuer.Issuer(cfg, ImmutableObjects())
        self.issuers[job] = issuer
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(cfg["cert"], cfg["tls_key"])
        ctx.load_verify_locations(cfg["client_ca"])
        ctx.verify_mode = ssl.CERT_REQUIRED
        listener = PrivateServer(("127.0.0.1", 0), pod_issuer.Handler)
        listener.context, listener.issuer = ctx, issuer
        port = listen(stack, listener)

        def observed(role, path, cid=None, nonce=None):
            pod = self.pod(binding["pod"])
            if cid is not None:
                check(cid == binding["caa"]["container_id"], "issuer saw a different task")
                return pod, readback
            check(nonce == binding["caa"]["nonce"], "stale evidence")
            return pod, dict(readback, nonce=nonce)

        def sign(statement):
            return dict(statement=statement, signature=self.tenant.sign(encode(statement)).hex())

        stack.enter_context(patch.object(issuer, "sign", side_effect=sign))
        stack.enter_context(patch("pod_issuer.observe", side_effect=observed))
        stack.enter_context(patch("pod_issuer.readback", return_value=arm))
        return port

    def pod(self, scope):
        return self.kubectl(
            "get", "-n", scope["namespace"], "pod", scope["name"], "-o", "json", role="pod-issuer"
        )

    def execution(self, stack, cfg, out):
        job = cfg["pod"]["job_id"]
        selection = cfg["pod"]["selection"]
        uid = selection["uid"]
        check(uid not in self.calls, "second guest operation")
        self.calls.append(uid)
        n = len(self.calls)
        sid, cid = selection["sandbox_id"], str(n + 3) * 64
        out.mkdir(mode=0o700)
        issuer = self.config("pod-issuer", "pod-issuer", job)
        sender_config = self.config("controller", "outbox", job)
        verifier = self.config("verifier", "verifier", job)
        trusted = read(verifier["trust"])
        vm = issuer["vm"]
        now = int(time.time())
        caa = dict(
            vm,
            location="eastus",
            size=self.policy["gallery"]["sku"],
            readback_unix=now,
            sandbox_id=sid,
            private_ip=cfg["pod"]["initial_observation"]["private_ip"],
            image_version_id=self.policy["gallery"]["stock"].lower(),
            forwarder_sha384="ab" * 48,
        )
        arm = dict(caa, vm=vm)
        pod = self.pod(selection)
        sandbox = dict(status=dict(id=sid, metadata={k: selection[k] for k in ("name", "namespace", "uid")}))
        binding = pod_binding.enroll(
            cfg["pod"]["state"], job, selection, pod, sandbox, caa, arm, cid, caa["private_ip"], now
        )
        task = dict(
            id=cid,
            image=dict(image=selection["image"]),
            imageRef=selection["image"],
            imageId="sha256:" + selection["config_sha256"],
            state="CONTAINER_RUNNING",
            metadata=dict(name=selection["container_name"], attempt=0),
            labels={"io.kubernetes.pod.uid": uid},
        )
        observations = dict(
            caa=caa,
            sandbox=sandbox,
            container=dict(status=task),
            node=self.policy["node"],
            listed=dict(containers=[dict(task, podSandboxId=sid, imageRef=task["imageId"])]),
        )
        port = self.issuer(stack, issuer, binding, observations, arm, job)
        client = self.route("controller", cfg["pod"]["tenant_issuer_tls"], "pod-issuer", port, job)
        signed = pod_issuer.remote(client, binding)
        check(signed == pod_issuer.remote(client, binding), "issuer repeated enrollment")
        intent = signed["intent"]
        self.tenant.public_key().verify(bytes.fromhex(intent["signature"]), encode(intent["statement"]))
        pack, verdict = simulated_snp(n, intent, cid)
        self.verdicts[digest(pack)] = verdict
        expected = dict(container_id=cid)
        context = enrollment(intent, expected, verdict)
        write_once(out, "pack.json", pack)
        attempt = binding["attempt_id"]
        status = dict(
            phase="Running",
            containerStatuses=[
                dict(
                    name=selection["container_name"],
                    ready=True,
                    image=selection["image"],
                    imageID=task["imageId"],
                    restartCount=0,
                    containerID="containerd://" + cid,
                    state=dict(running={}),
                )
            ],
        )
        self.kubectl(
            "patch",
            "-n",
            selection["namespace"],
            "pod",
            selection["name"],
            "--subresource=status",
            "--type=merge",
            "-p",
            json.dumps(dict(status=status)),
            "-o",
            "json",
        )
        pod_binding.confirm(binding, selection, self.pod(selection), observations, arm, now)
        verifier["tenant_issuer_tls"] = self.route(
            "verifier", verifier["tenant_issuer_tls"], "pod-issuer", port, job
        )
        self.deliver(
            stack, job, cfg, out, sender_config, verifier, expected, trusted, context, pack, binding, verdict
        )
        result = dict(attempt_id=attempt, status="exec_committed", liveness="PASS", private_control_closed=True)
        return result

    def deliver(
        self, stack, job, cfg, out, queue_config, verifier, expected, trust, context, pack, binding, verdict
    ):
        port = self.archive(job)
        stack.enter_context(patch("registration_service.authority_values", return_value=expected))
        verifier["registrar_tls"] = self.route("verifier", verifier["registrar_tls"], "collector", port, job)
        verifier.update(host="127.0.0.1", port=0, runtime=str(self.hardware), manifest=str(self.manifest))
        verifier_port = listen(stack, registration_service.server(verifier))
        for key, target, endpoint in (
            ("sender_tls", "collector", port),
            ("verifier_tls", "verifier", verifier_port),
        ):
            queue_config[key] = self.route("controller", queue_config[key], target, endpoint, job)
        archive = cfg["archive"]
        folder = Path(archive["outbox"])
        folder.mkdir(mode=0o700)
        Outbox(folder)
        checkpoint(archive, out, pack, encode(trust), encode(context))
        check(not sender.drained(archive), "premature drain")
        queue, verify, remote, key = sender.ready(queue_config, cfg, job)
        attempt = binding["attempt_id"]
        check(queue.status(attempt)["delivery"] == "pending", "not recovered")
        submit = self.store.submit

        def drop(*args):
            submit(*args)
            raise OSError("simulated interrupted response")

        with patch.object(self.store, "submit", side_effect=drop):
            check(sender.flush(queue, verify, remote, key) == 1, "delivery already committed")
        original = self.store.fetch(attempt, "receipt")
        check(original and not sender.drained(archive), "no retained receipt after interruption")
        queue, verify, remote, key = sender.ready(queue_config, cfg, job)
        check(
            sender.flush(queue, verify, remote, key) == 0 and sender.drained(archive),
            "sender failed to reconcile",
        )
        serial, guest, stream = pair(stack)

        def live_guest():
            check(command(stream) == {"request_archive_status": True}, "guest status request")
            guest.sendall(frame("archive-pending", {"attempt_id": attempt}))
            for _ in range(2):
                message = command(stream)
                check(message == {"archive_receipt": json.loads(original)}, "changed receipt on redelivery")
                check(not (out / "archive-ack.json").exists(), "early acknowledgment")
            guest.sendall(frame("archive-acknowledged", {"attempt_id": attempt, "pack_sha384": digest(pack)}))

        with ThreadPoolExecutor(1) as peers:
            confirm = peers.submit(live_guest)
            ack = deliver_archive(archive, out, trust, context, serial)
            confirm.result(timeout=2)
        check(encode(ack["receipt"]) == original, "receipt replaced")
        live = dict(
            pod_uid=binding["pod"]["uid"],
            container_id=expected["container_id"],
            event_id=verdict["event_id"],
            status="PASS",
            reply="simulated",
        )
        timeline = [
            dict(stage=stage, at_unix=int(time.time()))
            for stage in (
                "exec_committed",
                "cri_pod_verified",
                "guest_acknowledged",
                "same_task_replied",
                "stop_sent",
            )
        ]
        result = dict(attempt_id=attempt, status="exec_committed", liveness="PASS", private_control_closed=True)
        for name, value in (
            ("result", result),
            ("timeline", timeline),
            ("pod-binding", binding),
            ("archive-ack", ack),
            ("liveness", live),
        ):
            write_once(out, name + ".json", encode(value))

    def run(self, ticket):
        from contextlib import ExitStack

        controller = self.agents["controller"].programs
        cfg = controller.controller(ticket)
        out = Path(cfg["archive"]["origin"])
        # Exercise the real SQLite transport owner. Re-entry after completion
        # must not contact an already stopped guest.
        with ExitStack() as stack, ThreadPoolExecutor(1) as pool:

            def operation(config, directory):
                return self.execution(stack, config, directory)

            pod_session.check_selection(cfg)
            with closing(pod_session.connect(cfg["pod"]["session_database"])) as db, db:
                db.execute(
                    "INSERT INTO session VALUES(1,?,'requested',NULL)", (pod_session.identity(cfg, out),)
                )
            work = pool.submit(pod_session.serve, cfg, out, operation)
            work.result(timeout=60)
            check(pod_session.reconcile(cfg, out) == read(out / "result.json"), "controller readback")
            pod_session.serve(cfg, out, operation)

    def matrix(self, state, jobs):
        paths = [state / job for job in jobs]
        decisions = [read(p / "audit.json") for p in paths]
        check(all(r["status"] == "PASS" for r in decisions), "incomplete independent readback")
        result = audit(paths, [r["pins_sha384"] for r in decisions], self.hardware, self.manifest)
        check(result["claims"] == 3 and result["rejected_cross_attempt"] == 6, "wrong audit matrix")
        check(self.calls == [r["uid"] for r in result["results"]], "mixed execution")
        return dict(
            mode="SYNTHETIC",
            includes_hardware=False,
            executions=len(self.calls),
            rejected_cross_attempt=result["rejected_cross_attempt"],
            witnesses=[
                dict(
                    uid=r["uid"],
                    job=r["job"],
                    attempt_id=r["attempt_id"],
                    cid=r["container_id"],
                    event_id=r["event_id"],
                    vm_id=r["vm_id"],
                    archive_objects=5,
                    lost_delivery_response=True,
                    lost_guest_ack=True,
                )
                for r in result["results"]
            ],
        )
