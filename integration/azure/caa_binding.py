"""Join a CAA provisioned SNP guest to a measured execution attempt."""
from hashlib import sha256
import ipaddress
import json
import re

from arm_identity import GALLERY_VERSION_ID, VM_RESOURCE_ID, uuid_text

MAX_READBACK_AGE = 120
PRIVATE_V4 = tuple(ipaddress.IPv4Network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value):
        raise ValueError("invalid launch identifier")
    return value


def digest_syntax(value, length):
    if not isinstance(value, str) or not re.fullmatch(rf"[0-9a-f]{{{length}}}", value) or not int(value, 16):
        raise ValueError("invalid launch digest")
    return value


def _fresh(readback, now):
    timestamp = readback["readback_unix"]
    if type(timestamp) is not int or not 0 <= now - timestamp <= MAX_READBACK_AGE:
        raise ValueError("ARM readback is stale or from the future")


def _readback_scope(observed):
    return {
        "resource_id": observed["vm"]["resource_id"],
        "vm_id": observed["vm"]["vm_id"],
        "image_version_id": observed["image_version_id"].lower(),
        "location": observed["location"].lower(),
        "size": observed["size"].lower(),
    }


def recheck_arm(binding, observed, now):
    _fresh(observed, now)
    if any(binding[key] != value for key, value in _readback_scope(observed).items()):
        raise ValueError("ARM readback differs from the CAA incarnation or image")


def _attempt_id(purpose, binding):
    wire = json.dumps(binding, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return "az-" + sha256(purpose + b"\0" + wire).hexdigest()[:32]


def bind_caa(caa, observed, *, sandbox_id, container_id, peer, nonce, now):
    _fresh(caa, now)
    if identifier(caa["sandbox_id"]) != identifier(sandbox_id):
        raise ValueError("CAA readback belongs to a different sandbox")
    address = ipaddress.IPv4Address(caa["private_ip"])
    if str(address) != peer or not any(address in subnet for subnet in PRIVATE_V4):
        raise ValueError("CAA address differs from the private management peer")
    vm = VM_RESOURCE_ID.fullmatch(caa["resource_id"])
    if not vm or not GALLERY_VERSION_ID.fullmatch(caa["image_version_id"]):
        raise ValueError("CAA readback requires an ARM VM and a fixed Gallery version")
    uuid_text(vm.group("subscription"))
    binding = {
        "resource_id": caa["resource_id"],
        "vm_id": uuid_text(caa["vm_id"]),
        "image_version_id": caa["image_version_id"],
        "location": identifier(caa["location"].lower()),
        "size": identifier(caa["size"].lower()),
        "sandbox_id": sandbox_id,
        "container_id": identifier(container_id),
        "private_ip": str(address),
        "nonce": digest_syntax(nonce, 64),
    }
    recheck_arm(binding, observed, now)
    return {**binding, "attempt_id": _attempt_id(b"qlad.azure-snp.caa-attempt.v1", binding)}


def check_execution(binding, pack):
    # The relying party retains the scope from before launch and subsequently
    # runs the normal signed intent, admission and kernel record verifier.
    fields = {key: value for key, value in binding.items() if key != "attempt_id"}
    attempt = _attempt_id(b"qlad.azure-snp.caa-attempt.v1", fields)
    if (attempt != binding["attempt_id"]
            or pack["signed_intent"]["statement"]["attempt_id"] != attempt
            or pack["execution"]["record"]["task"]["container_id"] != binding["container_id"]):
        raise ValueError("execution does not belong to the enrolled CAA attempt")
