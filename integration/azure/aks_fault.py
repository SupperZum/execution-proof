"""Check an AKS fault after retirement with independent pins and a signed release replay."""

import argparse
import json
from pathlib import Path
import stat
from tempfile import TemporaryDirectory

from aks_lifecycle import allocation, retired
from aks_release import BASE, DELIVERY, bounded, digest, encode, replay_release
from caa_binding import _attempt_id, digest_syntax
from arm_identity import uuid_text

PHASES = ("attested_control", "capsule_sent", "preparation_verified")
DELIVERED = ("custody_ready", "bootstrap_verified_and_replayed", "receipt_sent", "container_created")
COMMON = BASE + ("timeline", "result", "pod-binding", "launch")
SCENARIOS = {
    "kbs-denial": ("authorization", ("guest-rejection",)),
    "post-pull-eperm": ("delivery", DELIVERY + ("guest-errno",)),
}


# sha256 of "{}": the empty config of a Cosign signature manifest. image-rs only
# reads the signature payload layer, so it never asks the registry for this blob.
EMPTY_CONFIG = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def isolated_log(rows, permit, delivery, pins):
    (kbs,) = [row for row in rows if row["kind"] == "kbs"]
    expected = dict(
        kind="kbs",
        authorization_sha384=digest(encode(permit)),
        recipient_sha384=permit["statement"]["keywrap_sha384"],
    )
    if delivery is None:
        require(
            rows == [kbs]
            and encode(kbs) == encode(dict(expected, status=403, response_bytes=0, receipt_sha384=None)),
            "denial did not stop at KBS",
        )
        return
    size = kbs["response_bytes"]
    require(
        type(size) is int
        and 0 < size <= 128 << 10
        and encode(kbs)
        == encode(dict(expected, status=200, response_bytes=size, receipt_sha384=digest(encode(delivery)))),
        "KBS response does not match signed delivery",
    )
    # The signed stand pins the whole registry closure: the image manifest, the
    # Cosign artifact, and every blob either of them references.
    manifest = digest_syntax(pins["manifest_sha256"], 64)
    signature = digest_syntax(pins["signature_artifact_sha256"], 64)
    closure = {digest_syntax(value, 64) for value in pins["registry_objects"]}
    blobs = closure - {manifest, signature}
    require(
        len(pins["registry_objects"]) == len(closure)
        and {manifest, signature} <= closure
        and pins["scope"]["config_sha256"] in blobs - {EMPTY_CONFIG}
        and len(blobs - {EMPTY_CONFIG}) >= 3,
        "missing signature, config or encrypted layer",
    )
    pinned = {("manifests", manifest), ("manifests", signature)}
    pinned.update(("blobs", value) for value in blobs)
    # Every pinned object except the empty config must be fetched, and nothing else.
    required = pinned - {("blobs", EMPTY_CONFIG)}
    require(
        rows[0] == kbs
        and all(set(row) == {"kind", "namespace", "sha256"} and row["kind"] == "registry" for row in rows[1:])
        and required <= {(row["namespace"], row["sha256"]) for row in rows[1:]} <= pinned,
        "different or incomplete OCI pull",
    )


def check_binding(docs, pins, trust):
    b = docs["pod-binding"]
    pod, caa = b["pod"], b["caa"]
    fields = {k: v for k, v in b.items() if k != "attempt_id"}
    attempt = _attempt_id(b"qlad.azure-snp.pod-attempt.v1", fields)
    manifest = digest_syntax(pins["manifest_sha256"], 64)
    digest_syntax(pod["config_sha256"], 64)
    uid = uuid_text(pod["uid"])
    vm = pins["allocation"]
    resource = allocation(pins["resource_group"], pod["name"], uid, pod["sandbox_id"], vm)
    cid = digest_syntax(caa["container_id"], 64)
    hw = trust["hardware"]
    node = pins["node"]
    uuid_text(node["uid"])
    uuid_text(node["bootID"])
    require(
        encode(pod) == encode(pins["scope"])
        and pod["node"] == node["name"]
        and pod["manifest_sha256"] == manifest
        and all(pod[k].endswith("@sha256:" + manifest) for k in ("image", "internal_image"))
        and b["attempt_id"] == pins["attempt_id"] == attempt == docs["intent"]["statement"]["attempt_id"]
        and b["job_id"] == pins["job"]
        and caa["sandbox_id"] == pod["sandbox_id"]
        and resource == caa["resource_id"].lower() == hw["vm"]["resource_id"].lower()
        and caa["vm_id"] == vm["vm_id"] == hw["vm"]["vm_id"]
        and caa["private_ip"] == vm["private_ip"]
        and caa["image_version_id"] == pins["image_version_id"]
        and cid == pins["container_id"]
        and docs["intent"]["statement"]["selected_manifest_sha256"] == manifest,
        "foreign AKS fault",
    )
    # Only this public projection is exported. Never copy a full capsule or a forwarder.
    require(
        encode(docs["launch"])
        == encode(
            dict(
                signed_intent=docs["intent"],
                challenge=docs["challenge"],
                container_id=cid,
                pod_enrollment=encode(fields).decode(),
                grant_attempt_id=attempt,
            )
        ),
        "launch differs from tenant selection",
    )
    require(
        encode(docs["result"])
        == encode(dict(status="unproven", private_control_closed=True, attempt_id=attempt)),
        "unexpected execution outcome",
    )


def check_observations(docs, rows, pins, trust):
    mode, extra = SCENARIOS[pins["scenario"]]
    require(set(docs) == set(COMMON + extra), "unexpected or missing fault object")
    check_binding(docs, pins, trust)
    events = docs["timeline"]
    times = [row["at_unix"] for row in events]
    phases = PHASES + (() if mode == "authorization" else DELIVERED) + ("unproven",)
    require(
        tuple(row["stage"] for row in events) == phases
        and all(type(t) is int for t in times)
        and sorted(times) == times
        and times[0] >= pins["not_before"]
        and times[-1] < pins["expires"],
        "invalid fault sequence",
    )
    pod, vm = pins["scope"], pins["allocation"]
    retired(pod["uid"], vm["resource_id"], vm["vm_id"], pins["retirement"], after=times[-1])
    permit = docs["key-release"]["authorization"]
    if mode == "authorization":
        require(docs["guest-rejection"] == {"stage": "kbs_key_release"}, "guest denial missing")
        isolated_log(rows, permit, None, pins)
    else:
        require(
            encode(docs["guest-errno"])
            == encode(
                dict(
                    syscall="execveat",
                    errno=1,
                    frame_hex="4558455201000000",
                    container_id=pins["container_id"],
                    attempt_id=pins["attempt_id"],
                )
            ),
            "incorrect guest errno",
        )
        isolated_log(rows, permit, docs["key-delivery"]["delivery"], pins)
    return mode


def observe(case, pins, snap=None):
    """Check the exported objects against independent pins. No signature is verified here."""
    _, extra = SCENARIOS[pins["scenario"]]
    selected = {name + ".json" for name in COMMON + extra} | {"service.jsonl"}
    require({p.name for p in case.iterdir()} == set(pins["objects"]) == selected, "fault inventory")
    docs = {}
    for name in selected:
        src = case / name
        require(stat.S_ISREG(src.lstat().st_mode), "unexpected fault input type")
        raw = bounded(src, 4 << 20)
        require(digest(raw) == pins["objects"][name], "changed observation")
        if name == "service.jsonl":
            rows = [json.loads(row) for row in raw.splitlines()]
        else:
            docs[src.stem] = json.loads(raw)
            if snap is not None:
                (snap / name).write_bytes(raw)
    return check_observations(docs, rows, pins, pins["trust"])


def audit(case, trusted, expected, runtime, manifest, binary):
    raw = bounded(trusted, 2 << 20)
    require(digest(raw) == expected, "different auditor context")
    pins = json.loads(raw)
    with TemporaryDirectory() as temp:
        snap = Path(temp)
        mode = observe(case, pins, snap)
        proof = replay_release(mode, snap, pins["trust"], runtime, manifest, binary, pins)
    return dict(
        status="PASS",
        scenario=pins["scenario"],
        signed_checkpoint=proof,
        uid=pins["scope"]["uid"],
        vm_id=pins["allocation"]["vm_id"],
        container_id=pins["container_id"],
        execution="unproven",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("case", "trusted", "runtime", "manifest", "binary"):
        parser.add_argument(key, type=Path)
    parser.add_argument("--expected", required=True, help="SHA-384 of auditor-owned context")
    print(json.dumps(audit(**vars(parser.parse_args()))))
