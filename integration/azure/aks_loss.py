"""Require independent retirement and a sealed, empty controller before declaring export loss."""

import argparse
from contextlib import closing
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import ssl
import stat
import time

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from aks_lifecycle import allocation, instant, retired
from aks_queue import checksum, encode
from aks_scheduler import check
from archive_delivery import Endpoint, bounded, digest, origin, private_dir
from caa_binding import _attempt_id, digest_syntax
from pod_session import identity

PRE_EXPORT = {
    "listener-ready.json",
    "arm-readback.json",
    "bridge.json",
    "hardware.json",
    "pod-binding.json",
    "intent.json",
    "challenge.json",
    "capsule.json",
    "challenge-clock.json",
    "guest-clock.json",
    "guest-unproven.json",
    "preparation.json",
    "admission.json",
    "spec.json",
    "rpc-create.log",
    "bootstrap.json",
    "key-release.json",
    "key-delivery.json",
    "receipt.json",
    "rpc-start.log",
    "timeline.json",
    "control-close.json",
}


def terminal(path, query):
    check(stat.S_ISREG(path.lstat().st_mode) and path.resolve() == path, "unexpected state file")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        check(db.execute("PRAGMA quick_check").fetchall() == [("ok",)], "unreadable controller database")
        return db.execute(query).fetchall()


def observation(controller, evidence, now):
    """Run under the original controller UID. This function has no recovery certificate."""
    check_context(evidence, now)
    expected, arm = evidence["binding"], evidence["arm"]
    archive, pod = controller["archive"], controller["pod"]
    out, queue = origin(archive), Path(archive["outbox"])
    private_dir(out)
    private_dir(queue)
    db = Path(pod["session_database"])
    check(
        db == out.with_suffix(".session.sqlite")
        and identity(controller, out) == evidence["session_sha384"]
        and pod["job_id"] == expected["job_id"] == out.name
        and all(expected["pod"][k] == v for k, v in pod["selection"].items())
        and all(pod["initial_observation"][k] == v for k, v in arm.items() if k != "observed_at"),
        "controller belongs to a different attempt",
    )
    lock = db.with_name(db.name + ".lock")
    check(stat.S_ISREG(lock.lstat().st_mode), "session was never started")
    with lock.open("rb") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        (owner,) = terminal(db, "SELECT job,state,result FROM session")
        check(
            owner[0] == evidence["session_sha384"] and owner[1] in ("failed", "lost") and owner[2] is None,
            "guest session is not terminal",
        )
        check(
            all(p.name in PRE_EXPORT and stat.S_ISREG(p.lstat().st_mode) for p in out.iterdir())
            and json.loads(bounded(out / "pod-binding.json", 128 << 10)) == expected
            and json.loads(bounded(out / "intent.json", 64 << 10)) == evidence["intent"],
            "remaining or foreign export",
        )
        check(
            {p.name for p in queue.iterdir()} == {"outbox.sqlite"}
            and not terminal(
                queue / "outbox.sqlite",
                "SELECT attempt FROM deliveries UNION ALL SELECT attempt FROM failures LIMIT 1",
            ),
            "recoverable outbox",
        )
        return dict(
            attempt_id=expected["attempt_id"],
            session_sha384=owner[0],
            state=owner[1],
            binding_sha384=checksum(expected),
            checked_at=now,
            empty=True,
        )


def check_context(evidence, now):
    binding, arm = evidence["binding"], evidence["arm"]
    pod, caa = binding["pod"], binding["caa"]
    resource = allocation(evidence["scope"], pod["name"], pod["uid"], pod["sandbox_id"], arm)
    end = retired(pod["uid"], resource, arm["vm_id"], evidence["retirement"], after=instant(arm["observed_at"]))
    attempt = _attempt_id(
        b"qlad.azure-snp.pod-attempt.v1", {k: v for k, v in binding.items() if k != "attempt_id"}
    )
    statement = evidence["intent"]["statement"]
    check(
        attempt == binding["attempt_id"] == statement["attempt_id"]
        and caa["resource_id"].lower() == resource
        and caa["vm_id"] == arm["vm_id"]
        and caa["sandbox_id"] == arm["sandbox"]
        and pod["manifest_sha256"] == statement["selected_manifest_sha256"]
        and end <= now,
        "unrelated or incomplete retirement",
    )
    for name in ("session_sha384", "trust_sha384", "challenge_sha384"):
        digest_syntax(evidence[name], 96)
    return attempt, end


def client(config):
    opts = json.loads(bounded(config, 8192))
    cert = x509.load_pem_x509_certificate(bounded(opts["cert"], 16384))
    key = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    endpoint = Endpoint(config)
    endpoint.context.minimum_version = ssl.TLSVersion.TLSv1_3
    return endpoint, sha256(key).hexdigest()


def decide(context, expected, reader_config, recovery_config, now):
    """Only an independent recovery service receives both authenticated readbacks.

    The approved context contains the auditor's ARM receipt, tenant binding and
    the separately obtained local absence observation. Never derive the pin
    from files delivered by the sender.
    """
    check(checksum(context) == expected, "unapproved loss context")
    attempt, end = check_context(context, now)
    local = context["controller"]
    check(
        local["attempt_id"] == attempt
        and local["binding_sha384"] == checksum(context["binding"])
        and local["session_sha384"] == context["session_sha384"]
        and local["empty"] is True
        and local["state"] in ("lost", "failed")
        and end <= local["checked_at"] <= now,
        "missing post-retirement controller observation",
    )
    reader, rkey = client(reader_config)
    recovery, wkey = client(recovery_config)
    check(
        rkey != wkey
        and rkey == context["reader_spki"]
        and wkey == context["recovery_spki"]
        and (reader.host, reader.port) == (recovery.host, recovery.port),
        "recovery identity",
    )
    path = "/v1/attempts/" + attempt

    def request(field, status=200, body=None):
        with closing((recovery if body else reader).connection()) as conn:
            conn.timeout = 10
            conn.request("PUT" if body else "GET", path + field, body, {"Content-Type": "application/json"})
            response = conn.getresponse()
            check(response.status == status, "unconfirmed collector state")
            raw = response.read((2 << 20) + 1)
            check(len(raw) <= 2 << 20, "oversized loss evidence")
            return raw

    def check_empty():
        for field in ("pack", "receipt", "verdict"):
            request("/" + field, 404)
        for field in ("trust", "challenge"):
            raw = request("/" + field)
            check(digest(raw) == context[field + "_sha384"], "different registration")
            document = json.loads(raw)
            if field == "challenge":
                check(
                    document["attempt_id"] == attempt and document["signed_intent"] == context["intent"],
                    "different issuer intent",
                )
            else:
                vm = document["hardware"]["vm"]
                check(
                    all(vm[k].lower() == context["arm"][k].lower() for k in ("vm_id", "resource_id")),
                    "different VM in collector registration",
                )

    result = dict(attempt_id=attempt, delivery="unproven", reason="export_lost")
    current = json.loads(request(""))
    check_empty()
    if current != result:
        check(current == dict(attempt_id=attempt, delivery="pending"), "not a pending attempt")
        claim = request("/loss", body=encode({"reason": "export_lost"}))
        check(json.loads(claim) == {"attempt_id": attempt}, "wrong loss response")
    check(json.loads(request("")) == result, "loss not recorded")
    check_empty()
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("context", type=Path)
    parser.add_argument("--sha384", required=True)
    mode = parser.add_subparsers(dest="action", required=True)
    mode.add_parser("observe").add_argument("controller", type=Path)
    decision = mode.add_parser("decide")
    decision.add_argument("reader", type=Path)
    decision.add_argument("recovery", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    evidence = json.loads(bounded(args.context, 2 << 20))
    check(checksum(evidence) == args.sha384, "wrong independent recovery pin")
    now = int(time.time())
    check_context(evidence, now)
    if args.action == "observe":
        outcome = observation(json.loads(bounded(args.controller, 2 << 20)), evidence, now)
    else:
        outcome = decide(evidence, args.sha384, args.reader, args.recovery, now)
    print(json.dumps(outcome))
