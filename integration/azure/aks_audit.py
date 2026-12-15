"""Audit one retired AKS Pod or an ordered A, B, A-prime series offline."""

import argparse
from itertools import permutations
import json
from pathlib import Path
import re

from aks_reader import LIMITS, verify_pod
from aks_lifecycle import instant
from arm_identity import uuid_text
from azure_verifier import AzureVerifier
from collector import CHALLENGE_LIMIT, PACK_LIMIT, TRUST_LIMIT, Rejected, bounded, digest


def unique(rows):
    if not rows or any(set(x) != set(rows[0]) for x in rows):
        raise ValueError("incomplete isolation evidence")
    for name in rows[0]:
        if not all(r[name] for r in rows) or len({r[name] for r in rows}) != len(rows):
            raise ValueError("missing or reused " + name)


def crypto_ids(document):
    """Extract public bindings only after successful hardware appraisal."""
    intent = document["signed_intent"]["statement"]
    challenge = document["challenge"]["statement"]
    release = document["key_release"]
    authorization = release["proof"]["authorization"]["statement"]
    delivery = release["proof"]["delivery"]["statement"]
    prep = release["preparation"]
    record = document["execution"]["record"]
    recorder = bytes(document["bootstrap"]["recorder_public_key"])
    if (
        len(recorder) != 32
        or not any(recorder)
        or challenge["attempt_id"] != intent["attempt_id"]
        or authorization["attempt_id"] != intent["attempt_id"]
        or any(authorization[k] != prep[k] for k in ("boot_id", "keywrap_sha384"))
    ):
        raise ValueError("unbound encrypted release")
    values = dict(
        event_id=record["event_id"],
        challenge_id=challenge["challenge_id"],
        challenge_nonce=challenge["nonce_hex"],
        report_id=authorization["report_id"],
        keywrap_sha384=authorization["keywrap_sha384"],
        delivery_sha384=delivery["ciphertext_sha384"],
        authorization_sha384=delivery["authorization_sha384"],
        recorder_sha384=digest(recorder),
    )
    for name, value in values.items():
        length = 96 if name.endswith("sha384") else 64
        if len(value) != length or not re.fullmatch("[0-9a-f]+", value):
            raise ValueError("invalid " + name)
    return dict(values, boot_id=uuid_text(authorization["boot_id"]), attempt_id=intent["attempt_id"])


def reject_foreign(entries):
    """Count only explicit verifier rejection. Unavailability aborts the audit."""
    rejected = []
    for (owner, verifier, trust, challenge, _), (other, _, _, _, pack) in permutations(entries, 2):
        try:
            verifier(pack, trust, challenge)
        except Rejected:
            rejected.append({"context": owner, "pack": other})
        else:
            raise ValueError("accepted a foreign execution proof")
    return rejected


def audit(cases, hashes, runtime, manifest, *, sidecar=False):
    engine = AzureVerifier
    if sidecar:
        from aks_replay import ArchiveVerifier

        engine = ArchiveVerifier
    if len(cases) not in (1, 3) or len(cases) != len(hashes):
        raise ValueError("expected an independent pin for one case or all three")
    results, identities, entries, workloads = [], [], [], []
    previous = None
    for directory, expected in zip(cases, hashes, strict=True):
        inputs, out = directory / "independent", directory / "collector"
        raw = bounded(inputs / "pins.json", 1 << 20)
        if digest(raw) != expected:
            raise ValueError("untrusted auditor inputs")
        if (
            out.is_symlink()
            or inputs.is_symlink()
            or any(p.is_symlink() or not p.is_file() for p in out.iterdir())
            or {p.name for p in out.iterdir()} != {name + ".json" for name in LIMITS}
        ):
            raise ValueError("expected exactly five Collector objects")
        pins = json.loads(raw)

        def read(name, inputs=inputs):
            return json.loads(bounded(inputs / (name + ".json"), 2 << 20))

        confirmed = read("issuer-confirmed")
        binding = confirmed["binding"]
        attempt = binding["attempt_id"]
        retirement = read("retirement-proven")
        ack = read("guest")
        result = verify_pod(
            out, inputs, runtime, manifest, pins, attempt, ack, confirmed, retirement, sidecar=sidecar
        )
        if previous is not None:
            started = min(
                instant(row["t"])
                for row in retirement["exact_events"]
                if row["op"].lower() == "microsoft.compute/virtualmachines/write"
            )
            if started <= previous:
                raise ValueError("overlapping or reordered PodVM incarnations")
        previous = instant(retirement["checked_utc"])
        pod, caa = binding["pod"], binding["caa"]
        pack = bounded(out / "pack.json", PACK_LIMIT)
        ids = crypto_ids(json.loads(pack))
        if (
            not re.fullmatch("az-[a-f0-9]{32}", attempt)
            or ids["attempt_id"] != attempt
            or digest(pack) != ack["guest"]["pack_sha384"]
            or ids["event_id"] != result["event_id"]
        ):
            raise ValueError("wrong Azure attempt")
        identities.append(
            dict(
                ids,
                uid=pod["uid"],
                sandbox=pod["sandbox_id"],
                cid=caa["container_id"],
                vm_id=caa["vm_id"],
                job=binding["job_id"],
            )
        )
        workloads.append(
            (
                pod["name"],
                pod["namespace"],
                pod["image"],
                pod["manifest_sha256"],
                pod["config_sha256"],
                pins["collector.pem"],
                pins["policy.json"],
                pins["runtime_manifest_sha384"],
            )
        )
        entries.append(
            (
                attempt,
                engine(runtime, manifest, inputs / "policy.json"),
                bounded(inputs / "trust.json", TRUST_LIMIT),
                bounded(inputs / "challenge.json", CHALLENGE_LIMIT),
                pack,
            )
        )
        results.append(
            dict(
                result,
                job=binding["job_id"],
                sandbox_id=pod["sandbox_id"],
                node=pins["node_identity"],
                container_id=caa["container_id"],
                resource_id=caa["resource_id"],
                pack_sha384=digest(pack),
            )
        )
    unique(identities)
    if len(cases) == 3:
        a, b, recreated = workloads
        if a != recreated or a[1:] != b[1:] or a[0] == b[0]:
            raise ValueError("expected one deployment, same image, A, B and same-name A-prime")
    rejected = reject_foreign(entries)
    return dict(
        status="PASS",
        claims=len(results),
        results=results,
        rejected_cross_attempt=len(rejected),
        substitutions=rejected,
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("cases", nargs="+", type=Path)
    cli.add_argument(
        "--pins-sha384",
        action="append",
        required=True,
        help="digest supplied separately by the auditor, in case order",
    )
    cli.add_argument("--runtime", type=Path, required=True)
    cli.add_argument("--manifest", type=Path, required=True)
    options = cli.parse_args()
    print(json.dumps(audit(options.cases, options.pins_sha384, options.runtime, options.manifest)))
