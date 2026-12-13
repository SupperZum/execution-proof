"""Register independently selected context and persist the guest's exact archive bytes."""
import base64
from contextlib import closing
import json
from pathlib import Path
import sys
import time

from cryptography.hazmat.primitives import serialization

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))
from azure_verifier import PROFILE
from collector import digest, encode
from outbox import Outbox
from tls_api import Endpoint


def enrollment(intent, expected, verified):
    attempt = intent["statement"]["attempt_id"]
    if (verified["profile"] != PROFILE or verified["attempt_id"] != attempt
            or verified["claim"] != "exec_committed" or verified["status"] != "verified_exec"):
        raise ValueError("verifier returned a different attempt")
    return {"profile": PROFILE, "attempt_id": attempt, "signed_intent": intent,
            "expected": expected, "record_sha384": verified["record_sha384"]}


def deliver_archive(config, directory, trust, registered, control):
    attempt = registered["attempt_id"]
    trust, challenge = encode(trust), encode(registered)
    # Keep the Authority's bootstrap challenge beside the legacy replay inputs.
    bundle = directory / "archive"
    bundle.mkdir(mode=0o700, exist_ok=True)
    (bundle / "pack.json").write_bytes((directory / "pack.json").read_bytes())
    (bundle / "trust.json").write_bytes(trust)
    (bundle / "challenge.json").write_bytes(challenge)
    Path(config["outbox"]).mkdir(mode=0o700, exist_ok=True)
    queue = Outbox(Path(config["outbox"]))
    queue.enqueue(bundle)
    # A separate sender may keep retrying the durable outbox after the controller exits.
    public = serialization.load_pem_public_key(Path(config["public_key"]).read_bytes())
    sender = Endpoint(Path(config["sender_tls"])) if "sender_tls" in config else None
    if "registrar_tls" in config:
        register_context(config["registrar_tls"], attempt, trust, challenge)
    expected = {"attempt_id": attempt, "pack_sha384": digest((directory / "pack.json").read_bytes())}
    deadline = time.monotonic() + config["timeout_seconds"]
    while time.monotonic() < deadline:
        control.send({"request_archive_status": True})
        if control.receive("archive-pending") != {"attempt_id": attempt}:
            raise ValueError("different pending guest attempt")
        if sender is not None:
            queue.flush(sender, public)
        receipt = queue.status(attempt)["receipt"]
        if receipt is not None:
            control.send({"archive_receipt": receipt})
            if control.receive("archive-acknowledged") != expected:
                raise ValueError("guest did not confirm the submitted bytes")
            return {"receipt": receipt, "guest": expected}
        time.sleep(0.25)
    raise TimeoutError("guest archive acknowledgement deadline")


def register_context(endpoint, attempt, trust, challenge):
    payload = {key: base64.b64encode(raw).decode("ascii") for key, raw in
               (("trust", trust), ("challenge", challenge))}
    with closing(Endpoint(Path(endpoint)).connection()) as conn:
        conn.request("PUT", "/v1/attempts/" + attempt + "/context", encode(payload))
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError(f"collector registration returned HTTP {response.status}")


def authority_call(endpoint, action, arguments):
    values = [arg if i == 0 and action != "begin" else json.loads(Path(arg).read_bytes())
              for i, arg in enumerate(arguments)]
    return authority_values(endpoint, action, values)


def authority_values(endpoint, action, values):
    with closing(Endpoint(Path(endpoint)).connection()) as conn:
        conn.request("POST", "/v1/" + action, encode(values), {"Content-Type": "application/json"})
        response = conn.getresponse()
        wire = response.read((2 << 20) + 1)
        if response.status != 200 or len(wire) > 2 << 20:
            raise ValueError("remote Authority decision unavailable")
        return json.loads(wire)
