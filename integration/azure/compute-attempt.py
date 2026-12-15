"""Run one measured Azure Compute attempt from the private controller."""

import argparse
import base64
from contextlib import ExitStack, contextmanager
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import struct
import subprocess
import tempfile
import time
from types import SimpleNamespace

from arm_identity import readback, start_enrolled_vm, wait_for_stopped_vm
from caa_binding import bind_caa, check_execution, recheck_arm
import pod_binding
from control import RelayBridge, Serial, child, read, require, save, wire


def run_json(args, *, timeout=25):
    result = subprocess.run(args, capture_output=True, timeout=timeout)
    # Treat subprocess output as private. stdout from an unsuccessful invocation
    # may be a partial package and must not reach the service journal.
    require(result.returncode == 0, f"{Path(args[0]).name} {args[1]} failed ({result.returncode})")
    return json.loads(result.stdout)


def wait_bridge_ready(stream):
    deadline = time.monotonic() + 15
    diagnostics = bytearray()
    while b"AZURE_SNP_CONTROL_LISTENING" not in diagnostics.split(b"\n")[:-1]:
        remaining = deadline - time.monotonic()
        require(remaining > 0 and select.select([stream], [], [], remaining)[0],
                "bootstrap bridge did not start")
        block = os.read(stream.fileno(), 4096)
        require(block, "bootstrap bridge did not start")
        require(len(diagnostics) + len(block) <= 16384, "bootstrap bridge diagnostic limit")
        diagnostics.extend(block)


def boot_connection(listener, bridge, deadline, refresh):
    refresh_at = time.monotonic() + 25
    while time.monotonic() < deadline:
        if bridge.poll() is not None:
            error = bridge.stderr.read(4096)
            reason = re.search(rb"\bazure_snp_[a-z_]+\b", error)
            if reason is not None:
                raise RuntimeError("bootstrap bridge " + reason.group().decode())
            raise RuntimeError("verified bootstrap bridge exited before handoff")
        if time.monotonic() >= refresh_at:
            refresh()
            refresh_at = time.monotonic() + 25
        if not select.select([listener], [], [], 0.25)[0]:
            continue
        connection, _ = listener.accept()
        pid, uid, _ = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if (pid, uid) == (bridge.pid, os.getuid()):
            return connection
        connection.close()
    raise TimeoutError("verified bootstrap handoff timeout")


@contextmanager
def channel(config, out):
    policy = read(Path(config["authority_config"]))["trust"]["hardware"]
    azure = config["azure"]
    caa = config.get("caa")
    binding = None
    bridge = read(Path(config["bridge_config"]))
    peer = ipaddress.IPv4Address(bridge["peer"])
    require(any(peer in ipaddress.IPv4Network(block) for block in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")), "guest address is not private")

    def refresh():
        observed = readback(policy["vm"]["resource_id"], azure["image_id"], azure["location"],
                            azure["sku"], managed_identity=True, client_id=azure.get("client_id"))
        require(observed["vm"] == policy["vm"], "ARM readback differs from the enrolled VM")
        if binding is not None:
            recheck_arm(binding, observed, int(time.time()))
        temporary = out / "arm-readback.next"
        save(temporary, observed)
        temporary.replace(out / "arm-readback.json")
        return observed

    already_booting = caa is not None and caa.get("already_booting") is True
    if not already_booting:
        wait_for_stopped_vm(policy["vm"]["resource_id"], client_id=azure.get("lifecycle_client_id", azure.get("client_id")))
    observed = refresh()
    if caa is not None and config.get("pod") is None:
        binding = bind_caa(read(Path(caa["readback"])), observed, sandbox_id=caa["sandbox_id"],
                           container_id=caa["container_id"], peer=str(peer), nonce=caa["nonce"],
                           now=int(time.time()))
        save(out / "caa-binding.json", binding)
    with tempfile.TemporaryDirectory(prefix="onb17-attempt-", dir=config["socket_dir"]) as scratch:
        sockets = Path(scratch)
        with ExitStack() as scope:
            if (config.get("pod") or {}).get("job_id", "").startswith("aks-"):
                from aks_maa import relay
                scope.enter_context(relay(config["pod"], policy, bridge))
            listener = scope.enter_context(socket.socket(socket.AF_UNIX))
            listener.bind(str(sockets / "boot.sock"))
            listener.listen(2)
            bridge.update(controller_socket=str(sockets / "boot.sock"), controller_uid=os.getuid())
            save(out / "bridge.json", bridge)
            invocation = [config["authority"], "control-bridge", config["authority_config"],
                          out / "bridge.json", out / "arm-readback.json"]
            process = scope.enter_context(child(invocation, stdout=subprocess.DEVNULL,
                                                stderr=subprocess.PIPE))
            scope.enter_context(process.stderr)
            wait_bridge_ready(process.stderr)
            save(out / "listener-ready.json", {"vm": observed["vm"], "at_unix": int(time.time())})
            if not already_booting:
                start_enrolled_vm(observed["vm"]["resource_id"], client_id=azure.get("lifecycle_client_id", azure.get("client_id")))
            connection = scope.enter_context(boot_connection(listener, process,
                                                            time.monotonic() + 160, refresh))
            connection.settimeout(45)
            stream = scope.enter_context(connection.makefile("wb"))
            serial = Serial(SimpleNamespace(stdout=connection, stdin=stream))
            yield serial, sockets / "rpc.sock", str(peer)
            connection.shutdown(socket.SHUT_WR)
            status = process.wait(timeout=15)
            close_reason = "clean"
            if status != 0:
                error = process.stderr.read(4096).lower()
                if b"close_notify" in error:
                    close_reason = "missing_tls_close_notify"
                elif b"connection reset by peer" in error:
                    close_reason = "peer_reset_at_stop"
                else:
                    save(out / "control-close.json", {"status": status, "reason": "other"})
                    raise RuntimeError("bootstrap bridge did not close cleanly")
            # CAA deletes an AKS PodVM as soon as its Pod ends; only there does ARM 404 end the guest.
            arm_state = wait_for_stopped_vm(
                observed["vm"]["resource_id"], client_id=azure.get("lifecycle_client_id", azure.get("client_id")),
                deletion_ends_guest=(config.get("pod") or {}).get("job_id", "").startswith("aks-"))
            save(out / "control-close.json", {"status": status, "reason": close_reason,
                                              "arm_confirmed_guest_stopped": True, "arm_state": arm_state})


def wait_running(job, scope, cid, deadline):
    prefix = ["kubectl", "--kubeconfig", job["kubeconfig"], "-n", scope["namespace"]]
    while True:
        left = deadline - time.monotonic()
        require(left > 0, "Pod Running deadline")
        pod = run_json([*prefix, "get", "pod", scope["name"], "-o", "json"], timeout=min(10, left))
        status = pod["status"]
        require(pod["metadata"]["uid"] == scope["uid"] and not pod["metadata"].get("deletionTimestamp")
                and status["phase"] in ("Pending", "Running"), "selected Pod changed or ended")
        for row in status.get("containerStatuses", []):
            if row["name"] == scope["container_name"]:
                require(row["restartCount"] == 0 and row.get("containerID", "") in ("", "containerd://" + cid)
                        and "terminated" not in row["state"], "selected task changed or ended")
        if status["phase"] == "Running":
            pod_binding.running(scope, pod, cid)
            return prefix
        time.sleep(min(0.25, left))


def echo(job, scope, cid):
    deadline = time.monotonic() + 45
    prefix = wait_running(job, scope, cid, deadline)
    fresh = secrets.token_bytes(32)
    with child([*prefix, "attach", "-i", "-c", scope["container_name"], scope["name"]],
               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as attach:
        with attach.stdin, attach.stdout:
            attach.stdin.write(fresh)
            attach.stdin.flush()
            reply = bytearray()
            while len(reply) < len(fresh):
                left = deadline - time.monotonic()
                require(left > 0 and select.select([attach.stdout], [], [], left)[0],
                        "Pod echo probe timed out")
                chunk = os.read(attach.stdout.fileno(), len(fresh) - len(reply))
                require(chunk, "Pod echo probe ended early")
                reply.extend(chunk)
            require(reply == fresh, "Pod echo probe failed")
    wait_running(job, scope, cid, deadline)
    return fresh.hex()


def delivery_window(stage, job, intent, challenge, grant, statement=None):
    windows = [intent["statement"]["validity"], challenge["statement"]["validity"], grant["validity"]]
    if statement and "validity" in statement:
        windows.append(statement["validity"])
    first = max(w["not_before"] for w in windows)
    if statement:
        first = max(first, statement["appraised_at"])
    last = min(job["initial_observation"]["stop_epoch"], *(w["expires"] for w in windows))
    now = time.time()
    pod_binding.audit(stage, job=job["job_id"], not_before=first, expires=last, remaining_s=int(last-now))
    require(first < last and first - now <= 5 and now < last, stage + " outside signed window")
    if first > now:
        time.sleep(first - now)
    sent = time.time()
    require(first <= sent < last, stage + " expired before delivery")
    # Leave a full second before the earliest signature or observer deadline.
    return min(5, max(0, int(last - sent) - 1))


def clock_receipt(sample, attempt_id, window):
    require(isinstance(sample, dict), "missing guest clock")
    first, checked = sample.get("first"), sample.get("checked")
    require(all(type(value) is int and 0 <= value < 2**63 for value in (first, checked)),
            "invalid guest clock")
    start, end = window["not_before"], window["expires"]
    status = ("invalid_time" if start >= end else "future" if checked < start
              else "expired" if checked >= end else "valid")
    return dict(attempt_id=attempt_id, first=first, checked=checked, not_before=start,
                expires=end, status=status)


def receive_preparation(serial, out, attempt_id, window, wait):
    # A diagnostic is not proof of preparation. Only a key-release request can
    # proceed to the independent authority, within the original receive budget.
    phases = ("azure-snp-key-release", "azure-snp-rejected")
    deadline = time.monotonic() + 45
    if wait is not None:
        phase, data = serial.receive(("azure-snp-challenge-clock", "azure-snp-rejected"), timeout=45)
        if phase == "azure-snp-challenge-clock":
            receipt = clock_receipt(data, attempt_id, window)
            first, checked = receipt["first"], receipt["checked"]
            start = receipt["not_before"]
            require(receipt["status"] == "valid" and
                    (first == checked or 0 < start - first <= wait <= 5),
                    "guest clock outside challenge window")
            save(out / "challenge-clock.json", receipt)
            # Diagnostic only: guest clock against this controller when the
            # sample arrived. Positive means the guest is behind (plus transit).
            observed = int(time.time())
            save(out / "guest-clock.json", dict(attempt_id=attempt_id, guest_checked=checked,
                                                controller_unix=observed, guest_behind_s=observed - checked))
            left = deadline - time.monotonic()
            require(left > 0, "guest preparation deadline")
            phase, data = serial.receive(phases, timeout=left)
    else:
        phase, data = serial.receive(phases, timeout=45)
    if phase == "azure-snp-rejected":
        stage = data.get("stage") if isinstance(data, dict) else None
        require(isinstance(stage, str) and re.fullmatch(r"[a-z_]{1,64}", stage),
                "invalid Azure guest rejection stage")
        rejection = {"stage": stage}
        if wait is not None and stage.startswith("capsule_challenge_") and "clock" in data:
            try:
                rejection["clock"] = clock_receipt(data["clock"], attempt_id, window)
            except RuntimeError:
                rejection["clock_invalid"] = True
        try:
            save(out / "guest-rejection.json", rejection)
        except OSError as error:
            pod_binding.audit("guest.rejection_write_failed", errno=error.errno, stage=stage)
        raise RuntimeError("early Azure guest rejection: " + stage)
    require(phase == "azure-snp-key-release" and time.monotonic() < deadline, "guest preparation deadline")
    return data


def run_attempt(config, out, serial, rpc_socket, guest_address):
    timeline = []

    def mark(stage):
        timeline.append({"stage": stage, "at_unix": int(time.time())})
        save(out / "timeline.json", timeline)

    def authority(action, *arguments):
        if config.get("authority_tls") and action in ("begin", "accept-encrypted", "authorize-key-release"):
            from archive_delivery import authority_call
            return authority_call(config["authority_tls"], action, arguments[2:])
        return run_json([config["authority"], action, config["authority_config"], *arguments])

    work = Path(config["work"])
    template = Path(config["template"]) if "template" in config else None
    keys = work / "keys"
    auth_state = (config.get("authority_store"), config.get("authority_key"))
    fixture = config.get("fixture")
    pod_job = config.get("pod")
    binding = None
    network = None
    if pod_job is not None:
        serial.receive("azure-snp-sandbox")
        serial.send({"management_tls_private_key_pem": (keys / "server.key").read_text()})
        serial.receive("sandbox-ready")
        candidate = serial.receive("sandbox-candidate")
        candidate_container = candidate["container_id"]
        require(isinstance(candidate_container, str)
                and len(candidate_container) == 64
                and all(c in "0123456789abcdef" for c in candidate_container),
                "invalid guest container candidate")
        print(f"sandbox-candidate uid={pod_job['selection']['uid']} container={candidate_container}", flush=True)
        pod, observed = pod_binding.observe(pod_job, config["caa"].get("readback"))
        caa, sandbox = observed["caa"], observed["sandbox"]
        azure = config["azure"]
        arm = readback(caa["resource_id"], azure["image_id"], azure["location"], azure["sku"],
                       managed_identity=True, client_id=azure["client_id"])
        require(arm["vm"] == read(out / "arm-readback.json")["vm"],
                "Pod incarnation changed since authenticated bootstrap")
        network = pod_binding.enroll(pod_job["state"], pod_job["job_id"], pod_job["selection"],
                                     pod, sandbox, caa, arm, candidate_container, guest_address,
                                     int(time.time()))
        save(out / "pod-binding.json", network)
        pod_binding.audit("controller.enrolled", job=pod_job["job_id"], attempt=network["attempt_id"],
                          cid=candidate_container, nonce=network["caa"].get("nonce"), vm=caa["vm_id"])
    elif config.get("caa") is not None:
        binding = read(out / "caa-binding.json")
    enrollment_binding = network or binding
    attempt_id = enrollment_binding["attempt_id"] if enrollment_binding else config["attempt_id"]
    trust = read(Path(config["authority_config"]))["trust"]
    encrypted = trust.get("key_release") is not None
    verifier = config["verifier"] if encrypted else config["authority"]
    verifier_policy = config["verifier_config"] if encrypted else config["authority_config"]
    serial.receive("azure-snp-capsule")
    mark("attested_control")
    if config.get("authority_tls"):
        if network and pod_job.get("tenant_issuer_tls"):
            from pod_issuer import remote
            enrolled = remote(pod_job["tenant_issuer_tls"], network)
            require(enrolled["binding"] == network, "issuer enrolled a different Pod")
            intent = enrolled["intent"]
        else:
            intent = read(Path(config["registered_intent"]))
        require(intent["statement"]["attempt_id"] == attempt_id, "intent differs from enrolled attempt")
    else:
        intent = run_json([fixture, "intent", work, template, attempt_id])
    save(out / "intent.json", intent)
    challenge = authority("begin", *auth_state, out / "intent.json")
    save(out / "challenge.json", challenge)
    save(out / "hardware.json", read(Path(config["authority_config"]))["trust"]["hardware"])
    if config.get("authority_tls"):
        from archive_delivery import authority_values
        capsule = authority_values(config["authority_tls"], "issue-launch", [])
    else:
        capsule = run_json([fixture, "capsule", work, template, out / "hardware.json",
                            out / "intent.json", out / "challenge.json"])
    launch = capsule["launch"]
    private = {}
    if network:
        require(launch["container_id"] == network["caa"]["container_id"],
                "signed launch selects another CRI container")
        launch["pod_enrollment"], private["forwarder_config"] = pod_binding.capsule_inputs(
            network, pod_job.get("forwarder"), supplied=observed.pop("forwarder", None))
    else:
        private["management_tls_private_key_pem"] = (keys / "server.key").read_text()
    save(out / "capsule.json", capsule)
    require(launch["signed_intent"] == intent and launch["challenge"] == challenge,
            "capsule differs from the independently issued challenge")
    require(launch["expected_grant"]["binding"]["attempt_id"] == attempt_id,
            "capsule has a different attempt binding")
    if binding is not None:
        require(launch["container_id"] == binding["container_id"], "capsule has a different CAA container")
    # The guest checks the signed window against its own boot clock.
    wait = None
    if network:
        budget = delivery_window("capsule", pod_job, intent, challenge, launch["expected_grant"])
        if encrypted:
            wait = budget
            private["challenge_wait_seconds"] = wait
    else:
        time.sleep(3)
    serial.send(dict(capsule, **private))
    private.clear()
    mark("capsule_sent")
    challenge_id = challenge["statement"]["challenge_id"]
    if encrypted:
        preparation = receive_preparation(serial, out, attempt_id,
                                          challenge["statement"].get("validity"), wait)
        if network:
            delivery_window("key_release", pod_job, intent, challenge, launch["expected_grant"])
        save(out / "preparation.json", preparation)
        permit = authority("authorize-key-release", *auth_state, challenge_id, out / "preparation.json")
        save(out / "key-release.json", permit)
        if network:
            delivery_window("permit", pod_job, intent, challenge, launch["expected_grant"],
                            permit["authorization"]["statement"])
        serial.send(permit)
        mark("preparation_verified")
    phase, enrollment = serial.receive(("admission_request", "azure-snp-rejected"))
    expected_rejection = config.get("expected_rejection")
    if phase == "azure-snp-rejected":
        stage = enrollment.get("stage") if isinstance(enrollment, dict) else None
        require(isinstance(stage, str) and re.fullmatch(r"[a-z_]{1,64}", stage),
                "invalid Azure guest rejection stage")
        save(out / "guest-rejection.json", {"stage": stage})
        require(expected_rejection and stage in expected_rejection, "unexpected Azure guest rejection")
        mark("unproven")
        return "unproven"
    require(not expected_rejection, "negative unexpectedly reached admission")
    if config.get("authority_tls"):
        admission = authority_values(config["authority_tls"], "admit", [enrollment["guest_nonce"]])
    else:
        admission = run_json([fixture, "receipt", work, template, out / "capsule.json",
                              enrollment["guest_nonce"]])
    save(out / "admission.json", admission)
    serial.send(admission)
    serial.receive("ready")
    mark("custody_ready")
    cid = launch["container_id"]
    (out / "spec.json").write_bytes(bytes(launch["effective_spec"]))

    def rpc(method, *arguments):
        return [config["rpc"], rpc_socket, cid, out / "spec.json", method, *arguments]

    with ExitStack() as scope:
        creating = None
        if not network:
            scope.enter_context(RelayBridge(rpc_socket, 15150, keys, host=guest_address))
        serial.send("collect")
        if not network:
            rpc_log = scope.enter_context((out / "rpc-create.log").open("wb"))
            creating = scope.enter_context(child(rpc("create"), stdout=rpc_log, stderr=rpc_log))
        if encrypted:
            publication = serial.receive("azure-snp-encrypted-bootstrap", timeout=45)
            bootstrap, proof = publication["capture"], publication["proof"]
            require(proof["authorization"] == permit["authorization"],
                    "recorder proof carries a different key authorization")
            save(out / "key-delivery.json", proof)
            accept = ("accept-encrypted", *auth_state, challenge_id, out / "bootstrap.json",
                      out / "key-delivery.json")
        else:
            bootstrap = serial.receive("azure-snp-bootstrap", timeout=45)
            accept = ("accept", *auth_state, challenge_id, out / "bootstrap.json")
        save(out / "bootstrap.json", bootstrap)
        receipt = authority(*accept)
        require(receipt == authority(*accept), "exact bootstrap retry changed the receipt")
        save(out / "receipt.json", receipt)
        run_json([verifier, "replay", verifier_policy, out / "intent.json", out / "challenge.json",
                  out / "bootstrap.json", out / "receipt.json"])
        mark("bootstrap_verified_and_replayed")
        if network:
            delivery_window("receipt", pod_job, intent, challenge, launch["expected_grant"], receipt["statement"])
        else:
            time.sleep(4)
        receipt_sent = int(time.time())
        serial.send({"signed_receipt": list(wire(receipt))})
        mark("receipt_sent")
        if creating is not None and creating.wait(timeout=25) != 0:
            phase, _ = serial.receive(("unproven",), timeout=8)
            mark("receipt_rejected_" + phase)
            serial.send({"stop": True})
            raise RuntimeError("Kata CreateContainer rejected the bootstrap receipt")
        start = None
        if not network:
            mark("container_created")
            with (out / "rpc-start.log").open("wb") as log:
                start = subprocess.run(rpc("start"), stdout=log, stderr=log, timeout=45)
        phase, export = serial.receive(("azure-snp-export", "unproven"), timeout=45)
        if phase == "unproven":
            # Diagnostic only: when the guest gave up relative to the receipt.
            save(out / "guest-unproven.json", dict(
                after="receipt", appraised_at=receipt["statement"]["appraised_at"],
                receipt_sent_unix=receipt_sent, controller_unix=int(time.time()),
                reported=sorted(export) if isinstance(export, dict) else None))
            require(start is None or start.returncode != 0, "Kata accepted StartContainer without an exec record")
            if config.get("qualification_exec_errno") and not network:
                require(encrypted, "exec denial requires encrypted preparation")
                save(out / "guest-errno.json", run_json(rpc("qualification-errno"), timeout=45))
            if config.get("qualification_exec_errno") and network and encrypted:
                expected_fault = {
                    "attempt_id": attempt_id, "container_id": cid, "syscall": "execveat",
                    "errno": 1, "frame_hex": "4558455201000000",
                }
                require(export == {"guest_errno": expected_fault} and type(export["guest_errno"]["errno"]) is int,
                        "invalid guest fault publication")
                save(out / "guest-errno.json", expected_fault)
                mark("container_created")
            serial.send({"stop": True})
            mark("unproven")
            return "unproven"
        require(not config.get("qualification_exec_errno"), "qualification fault unexpectedly executed")
        require(start is None or start.returncode == 0, "Kata StartContainer failed")
        archive = config.get("archive")
        if archive is not None:
            require(set(export) == {"export_json_base64"}, "guest did not select exact archive delivery")
            raw = base64.b64decode(export["export_json_base64"], validate=True)
            export = json.loads(raw)
        require(export["bootstrap"] == bootstrap and export["receipt"] == receipt
                and export["challenge"] == challenge and export["signed_intent"] == intent,
                "execution export substituted an accepted statement")
        if encrypted:
            require(export["key_release"] == {"preparation": preparation, "proof": proof},
                    "execution export substituted preparation or KBS delivery")
        if binding is not None:
            check_execution(binding, export)
        if archive is None:
            save(out / "pack.json", export)
        elif "origin" in archive:
            from archive_delivery import write_once
            write_once(out, "pack.json", raw)
        else:
            (out / "pack.json").write_bytes(raw)
        authorization = json.loads(bytes(admission["signed_authorization"]))["statement"]
        expected = {"appraisal_at": int(time.time()), "container_id": cid,
                    "grant_sha384": authorization["grant_sha384"],
                    "admission_context_sha384": authorization["context_sha384"]}
        if config.get("authority_tls"):
            selected = (read(Path(config["expected_execution"])) if config.get("expected_execution")
                        else authority_values(config["authority_tls"], "execution-expectations", [attempt_id]))
            require(all(expected[field] == selected[field] for field in
                        ("container_id", "grant_sha384", "admission_context_sha384")),
                    "independent expectations differ from admission")
            expected = selected
        save(out / "expected-exec.json", expected)
        record = run_json([verifier, "replay-execution", verifier_policy, out / "intent.json",
                           out / "expected-exec.json", out / "pack.json"])
        require(record == export["execution"]["record"], "verifier returned a different record")
        save(out / "verdict.json", record)
        mark("exec_committed")
        if not network:
            fresh = secrets.token_hex(32)
            reply = run_json(rpc("challenge", fresh), timeout=45)
            require(reply["response"] == fresh and reply["container_id"] == cid,
                    "post-verdict response differs from the verified task")
            save(out / "liveness.json", {"reply": reply, "task": record["task"],
                                        "event_id": record["event_id"]})
            mark("same_task_replied")
        else:
            require(archive is not None, "Pod execution requires durable delivery")
        if archive is not None:
            from archive_delivery import deliver_archive, enrollment
            verified = run_json([verifier, "replay-archive", verifier_policy, out / "intent.json",
                                 out / "expected-exec.json", out / "pack.json"])
            if network:
                wait_running(pod_job, network["pod"], cid, time.monotonic() + 30)
                pod, observations = pod_binding.observe(pod_job, config["caa"].get("readback"), cid)
                caa, sandbox = observations["caa"], observations["sandbox"]
                arm = readback(caa["resource_id"], azure["image_id"], azure["location"], azure["sku"],
                               managed_identity=True, client_id=azure["client_id"])
                current, listed = observations["container"], observations["listed"]
                pod_binding.confirm(network, pod_job["selection"], pod, observations, arm, int(time.time()))
                pod_binding.check(network, pod_job["selection"], pod, sandbox, current, listed,
                                  arm, export, verified, int(time.time()))
                mark("cri_pod_verified")
            registered = enrollment(intent, expected, verified)
            ack = deliver_archive(archive, out, read(Path(verifier_policy))["trust"], registered, serial)
            save(out / "archive-ack.json", ack)
            mark("guest_acknowledged")
        if network:
            try:
                if pod_job.get("echo_probe", False):
                    probe = {"pod_uid": network["pod"]["uid"], "container_id": cid,
                             "event_id": record["event_id"]}
                    try:
                        reply = echo(pod_job, network["pod"], cid)
                    except (RuntimeError, ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
                        save(out / "liveness.json", dict(probe, status="FAIL"))
                        mark("echo_failed")
                    else:
                        save(out / "liveness.json", dict(probe, reply=reply, status="PASS"))
                        mark("same_task_replied")
            finally:
                pod_binding.audit("stop.request", attempt=attempt_id)
                serial.send({"stop": True})
                pod_binding.audit("stop.sent", attempt=attempt_id)
                mark("stop_sent")
            return "exec_committed"
        if not network:
            subprocess.run(rpc("remove"), check=True, capture_output=True, timeout=45)
        serial.send({"stop": True})
        mark("stop_sent")
    return "exec_committed"


def execute(config, out):
    require(os.getuid() > 0, "controller must use an unprivileged service UID")
    if config.get("pod"):
        require(config.get("caa", {}).get("already_booting") is True and config.get("archive", {}).get("publication")
                and config.get("authority_tls"), "AKS requires a CAA-created VM and private archive services")
    if config.get("caa") is None:
        require(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,39}", config["attempt_id"]), "invalid attempt ID")
    if config.get("authority_tls"):
        require(config.get("archive")
                and not ({"registrar_tls", "sender_tls"} & config["archive"].keys())
                and not config.get("authority_key") and not config.get("authority_store")
                and read(Path(config["authority_config"]))["trust"].get("key_release"),
                "remote Authority requires an encrypted archive deployment")
    else:
        require(Path(config["authority_store"]).is_file(), "Authority has no initialized state")
    out.mkdir(mode=0o700)
    with channel(config, out) as (serial, rpc_socket, peer):
        verdict = run_attempt(config, out, serial, rpc_socket, peer)
    attempt_id = (read(out / ("pod-binding.json" if config.get("pod") else "caa-binding.json"))["attempt_id"]
                  if config.get("caa") is not None else config["attempt_id"])
    result = {"attempt_id": attempt_id, "status": verdict, "private_control_closed": True}
    if config.get("pod", {}).get("echo_probe") and verdict == "exec_committed":
        result["liveness"] = read(out / "liveness.json")["status"]
    save(out / "result.json", result)
    return result


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("job", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    config = read(args.job)
    if config.get("pod"):
        from pod_session import reconcile
        result = reconcile(config, args.out)
        require(result.get("liveness") != "FAIL", "AKS echo failed after confirmed delivery")
    else:
        execute(config, args.out)


if __name__ == "__main__":
    main()
