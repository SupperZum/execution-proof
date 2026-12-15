"""Pod-bound encrypted GCP SNP launch and durable collector delivery."""
import base64
from contextlib import closing
import http.client
import json
from hashlib import sha384
import os
import tempfile
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from attempt_driver import require
import archive_delivery
import kubernetes_gcp_serial as cloud
import kubernetes_serial as kube
import serial_gateway as serial
from collector import PREFIX, encode
from outbox import Outbox
from snp_verifier import PROFILE


class Gateway(cloud.GceSerial):
    _SANDBOX_PHASES = frozenset({
        "snp-key-release", "admission_request", "ready", "snp-bootstrap",
        "snp-export", "archive-pending", "archive-acknowledged",
    })

    def _write(self, raw, *, deadline=float("inf")):
        if self._buffer:
            self._reject_control_output(min(deadline, self._deadline()))
        super()._write(raw, deadline=deadline)

    def _control_writable(self, until):
        writable = self._io(until, writable=True)
        if self._buffer:
            self._reject_control_output(until)
        serial._require(time.monotonic() < until, "phase_deadline")
        return writable

    def _reject_control_output(self, until):
        # A supervised guest can terminate while the controller prepares its reply.
        if self._stage in self._SANDBOX_PHASES or self._stage == "unproven":
            magic = serial.PUBLIC_MAGIC
            if magic.startswith(self._buffer[:len(magic)]):
                self._public({"unproven"}, deadline=until)
        self._failure = "unsolicited_serial_output"
        raise serial.GatewayError(self._failure)

    def _decode_public(self, raw, phases, ready_diagnostics):
        fields = {
            "snp-sandbox": [],
            "snp-capsule": [],
            "snp-key-release": ["binding", "recorder_public_key", "possession_signature", "evidence"],
            "admission_request": ["guest_nonce", "delivery"],
            "snp-bootstrap": ["capture", "delivery"],
            "snp-export": ["export_json_base64"],
        }
        guarded = phases == {"unproven"} or bool(phases & self._SANDBOX_PHASES)
        if not guarded and not fields.keys() & phases:
            return super()._decode_public(raw, phases, ready_diagnostics)
        wire_phases = phases | {"unproven"} if guarded else phases
        value = kube._publication(raw, wire_phases)
        serial._no_secret(value)
        phase = value["phase"]
        publication = value["publication"]
        if phase == "unproven":
            if guarded and publication != {}:
                serial._keys(publication, ["stage", "error_class"])
                stage, error_class = publication["stage"], publication["error_class"]
                reasons = {
                    "sandbox_lifetime": "guest_sandbox_lifetime_failed",
                    "management_relay": "guest_management_relay_failed",
                }
                if phases == {"ready"}:
                    reasons["sandbox_attach"] = "guest_sandbox_attach_failed"
                serial._require(type(stage) is str and stage in reasons and error_class == "rejected",
                                "public_schema")
                error = serial.GatewayError(reasons[stage])
                error.guest_stage = stage
                error.error_class = error_class
                self._stage = "unproven"
                raise error
            serial._require("unproven" in phases, "unexpected_phase")
            serial._keys(publication, [])
        elif phase in fields:
            serial._keys(publication, fields[phase])
        else:
            return super()._decode_public(raw, phases, ready_diagnostics)
        return value

    def send_management_key(self, key, deadline):
        serial._require(self._stage == "snp-sandbox", "operation_order")
        serial._management_key(key)
        escaped = serial.escaped_pem(key)
        wire = bytearray(b'{"version":1,"purpose":"' + serial.CONTROL.encode()
                         + b'","request":{"management_tls_private_key_pem":"')
        try:
            wire.extend(escaped)
            wire.extend(b'"}}')
            self._write(wire, deadline=deadline)
        finally:
            escaped[:] = b"\0" * len(escaped)
            wire[:] = b"\0" * len(wire)


def save_original(path, raw):
    with tempfile.NamedTemporaryFile(dir=path.parent) as staging:
        staging.write(raw)
        staging.flush()
        os.fsync(staging.fileno())
        try:
            os.link(staging.name, path)
        except FileExistsError:
            require(serial._regular(path, 8 << 20) == raw, "snp_archive_conflict")
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def archive(gateway, directory, destination, collector_key, context, trust, pack, deadline):
    trust_bytes, context_bytes = encode(trust), encode(context)
    save_original(directory / "trust.json", trust_bytes)
    save_original(directory / "challenge.json", context_bytes)
    save_original(directory / "pack.json", pack)
    queue = Outbox(directory)
    attempt = queue.enqueue(directory)
    request = encode({"trust": base64.b64encode(trust_bytes).decode(),
                      "challenge": base64.b64encode(context_bytes).decode()})
    while time.monotonic() < deadline:
        try:
            with closing(destination.connection()) as connection:
                connection.timeout = min(4, max(0.01, deadline - time.monotonic()))
                connection.request("PUT", PREFIX + attempt + "/context", request)
                response = connection.getresponse()
                if response.status not in (502, 503, 504):
                    require(response.status == 200 and json.loads(response.read(8192)) == {"attempt_id": attempt},
                            "snp_collector_context")
                    if queue.flush(destination, collector_key) == 0:
                        break
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(min(0.5, max(0, deadline - time.monotonic())))
    else:
        raise serial.GatewayError("archive_deadline")
    acknowledgment = archive_delivery.Relay(destination, attempt)(gateway, deadline)
    require(acknowledgment["receipt"] == queue.status(attempt)["receipt"], "snp_collector_receipt")
    save_original(directory / "archive-ack.json", encode(acknowledgment))
    return acknowledgment


def drive(gateway, authority, expected, read_worker, management_key, trust, ak, signed_intent,
          spec, directory, collector, collector_key, deadline, before_stop):
    def receive(*phases):
        return gateway._public(set(phases), deadline=deadline)

    def send(value):
        gateway._control(value, deadline=deadline)

    def stop_unproven():
        before_stop()
        send({"stop": True})
        return {"attempt_id": attempt, "protected_export_available": False}

    begin = authority("begin", signed_intent=signed_intent)["challenge"]
    challenge = begin["statement"]
    challenge_id = challenge["challenge_id"]
    attempt = signed_intent["statement"]["attempt_id"]
    require(attempt == "pod-" + expected.pod_uid and challenge["attempt_id"] == attempt,
            "snp_pod_intent")
    gateway._wait_startup_marker()
    receive("snp-sandbox")
    gateway.send_management_key(management_key, deadline)
    receive("sandbox-ready")
    candidate = receive("sandbox-candidate")
    kube._candidate(candidate)
    container_id = kube.match_candidate(candidate, expected, read_worker(deadline))
    receive("snp-capsule")
    send({"launch": {"profile": PROFILE, "container_id": container_id, "effective_spec": list(spec),
                     "session": {"trust": trust, "signed_intent": signed_intent, "challenge": begin,
                                 "keywrap_sha384": "0" * 96, "ak_intermediate_der": list(ak)}}})
    preparation = receive("snp-key-release")
    permit = authority("authorize_key_release", challenge_id=challenge_id, capture=preparation)["authorization"]
    send({"authorization": permit})
    request = receive("admission_request")
    serial._hex(request["guest_nonce"], 32)
    delivery = request["delivery"]
    admitted = authority("admit_pod", challenge_id=challenge_id, container_id=container_id,
                         guest_nonce=request["guest_nonce"], delivery=delivery)["authorization"]
    send({"signed_authorization": list(encode(admitted))})
    receive("ready")
    send("collect")
    bootstrap = receive("snp-bootstrap", "unproven")
    if not bootstrap:
        return stop_unproven()
    require(bootstrap["delivery"] == delivery, "snp_delivery_binding")
    receipt = authority("accept_bootstrap", challenge_id=challenge_id, **bootstrap)["receipt"]
    send({"signed_receipt": list(encode(receipt))})
    exported = receive("snp-export", "unproven")
    if not exported:
        return stop_unproven()
    pack = base64.b64decode(exported["export_json_base64"], validate=True)
    document = serial._json(pack)
    require(document["signed_intent"] == signed_intent and document["challenge"] == begin
            and document["bootstrap"] == bootstrap["capture"] and document["receipt"] == receipt
            and document["pod_admission"] == admitted
            and document["key_release"] == {"preparation": preparation, "authorization": permit,
                                            "delivery": delivery}
            and document["execution"]["record"]["task"]["container_id"] == container_id,
            "snp_export_binding")
    verdict = authority("appraise_execution", challenge_id=challenge_id,
                        capture=document["execution"])["appraisal"]
    require(verdict["status"] == "hardware_verified" and verdict["attempt_id"] == attempt, "snp_verdict")
    context = {"profile": PROFILE, "attempt_id": attempt, "intent_sha384": challenge["intent_sha384"],
               "record_sha384": verdict["record_sha384"], "appraised_at": verdict["execution_appraised_at"]}
    save_original(directory / "online-verdict.json", encode(verdict))
    acknowledged = archive(gateway, directory, collector, collector_key, context, trust, pack, deadline)
    before_stop()
    send({"stop": True})
    return {"attempt_id": attempt, "pod_uid": expected.pod_uid, "container_id": container_id,
            "protected_export_available": True, "verdict": verdict,
            "archive": acknowledged["guest"], "pack_sha384": sha384(pack).hexdigest()}


def collector_public_key(path):
    key = serialization.load_pem_public_key(serial._regular(path, 4096))
    require(isinstance(key, Ed25519PublicKey), "snp_collector_key")
    return key
