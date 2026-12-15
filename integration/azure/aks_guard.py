"""Validate the verifier's independent second ARM observation immediately before activation."""
from datetime import datetime
import json
from pathlib import Path
import sys
import time


def observed(row, now, *, retirement_only=False):
    when = datetime.fromisoformat(row["observed_at"])
    if (when.tzinfo is None or not 0 <= now - when.timestamp() <= 120
            or row["state"] != "Succeeded" or type(row["stop_epoch"]) is not int
            or row["stop_epoch"] <= 0 or (not retirement_only and row["stop_epoch"] <= now)):
        raise ValueError("expired or invalid AKS observation")
    return when.timestamp()


def check(initial, current, now):
    if (observed(current, now) <= datetime.fromisoformat(initial["observed_at"]).timestamp()
            or any(current[k] != initial[k] for k in ("sandbox", "pod_uid", "private_ip", "stop_epoch", "region"))
            or any(current[k].lower() != initial[k].lower() for k in ("resource_id", "vm_id"))):
        raise ValueError("AKS activation does not match initial enrollment")


if __name__ == "__main__":
    config, guard = map(Path, sys.argv[1:])
    pod = json.loads(config.read_bytes())["pod"]
    if pod["job_id"] != config.stem:
        raise ValueError("wrong activation job")
    check(pod["initial_observation"], json.loads(guard.read_bytes()), time.time())
