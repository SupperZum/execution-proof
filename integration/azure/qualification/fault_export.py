"""Project a closed qualification attempt onto the public fault evidence allowlist."""

import argparse
import json
from pathlib import Path
import stat
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aks_fault import COMMON, SCENARIOS, bounded, digest, encode, require
from qualification.release_log import attempt_rows, canonical_digest, unique


def objects(attempt, log, scenario):
    """Public projection only. The auditor independently supplies all policy and identity pins."""
    _, extra = SCENARIOS[scenario]
    files = set(COMMON + extra) - {"launch"}
    positive = {"pack", "verdict", "archive-ack", "liveness", "export", "event", "record"}
    possible = set().union(*(values for _, values in SCENARIOS.values())) | positive
    if scenario == "kbs-denial":
        possible.add("admission")
    require(not {p.stem for p in attempt.iterdir()}.intersection(possible - files), "mixed outcomes")
    require(not log.is_symlink() and stat.S_ISREG(log.stat().st_mode), "service log")
    permit = json.loads(bounded(attempt / "key-release.json", 4 << 20), object_pairs_hook=unique)
    records = attempt_rows(bounded(log, 4 << 20), canonical_digest(permit["authorization"]))
    obj = {"service.jsonl": b"".join(encode(row) + b"\n" for row in records)}
    for name in files | {"capsule"}:
        path = attempt / (name + ".json")
        require(stat.S_ISREG(path.lstat().st_mode), "unexpected attempt input")
        raw = bounded(path, 4 << 20)
        if name == "capsule":
            launch = json.loads(raw, object_pairs_hook=unique)["launch"]
            raw = encode(
                dict(
                    {
                        key: launch[key]
                        for key in ("signed_intent", "challenge", "container_id", "pod_enrollment")
                    },
                    grant_attempt_id=launch["expected_grant"]["binding"]["attempt_id"],
                )
            )
            name = "launch"
        obj[name + ".json"] = raw
    return obj


def collect(attempt, log, scenario, destination):
    """Return inventory only."""
    obj = objects(attempt, log, scenario)
    destination.mkdir(mode=0o700)
    for name, raw in obj.items():
        (destination / name).write_bytes(raw)
    return {key: digest(value) for key, value in obj.items()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("attempt", "log", "destination"):
        parser.add_argument(key, type=Path)
    parser.add_argument("scenario", choices=SCENARIOS)
    print(json.dumps(collect(**vars(parser.parse_args())), sort_keys=True))
