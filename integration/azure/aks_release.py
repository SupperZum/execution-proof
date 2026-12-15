"""Replay signed evidence before an Azure execution failure in an isolated verifier."""

import json
from pathlib import Path
import stat
import subprocess
import tempfile

from archive_delivery import bounded, digest, encode
from azure_verifier import WORKER

BASE = ("intent", "challenge", "preparation", "key-release")
DELIVERY = ("key-delivery", "bootstrap", "receipt")


def runtime_pins(runtime, manifest, expected):
    raw = bounded(manifest, 64 << 10)
    if digest(raw) != expected:
        raise ValueError("untrusted runtime file manifest")
    files = {}
    for row in raw.decode().splitlines():
        pin, name = row.split()
        if name in files or name.startswith("/") or ".." in Path(name).parts:
            raise ValueError("invalid runtime inventory")
        files[name] = pin
    actual = {}
    for path in runtime.rglob("*"):
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            continue
        if not stat.S_ISREG(mode):
            raise ValueError("unexpected verifier file type")
        actual[str(path.relative_to(runtime))] = digest(bounded(path, 128 << 20))
    if actual != files or WORKER not in files:
        raise ValueError("different offline runtime")
    return files[WORKER]


def replay_release(mode, case, trust, runtime, manifest, binary, pins):
    if mode not in ("authorization", "delivery"):
        raise ValueError("unknown release checkpoint")
    if (
        digest(encode(trust)) != pins["trust_sha384"]
        or binary.is_symlink()
        or digest(bounded(binary, 128 << 20)) != pins["audit_sha384"]
    ):
        raise ValueError("unapproved release verifier or trust")
    worker = runtime_pins(runtime, manifest, pins["files_sha384"])
    options = dict(trust=trust, worker_path="/" + WORKER, worker_sha384=worker, capacity=1, ttl_seconds=60)
    documents = BASE + (DELIVERY if mode == "delivery" else ())
    with tempfile.TemporaryDirectory() as temp:
        snapshot = Path(temp)
        for name in documents:
            path = case / (name + ".json")
            if not stat.S_ISREG(path.lstat().st_mode):
                raise ValueError("invalid release input")
            (snapshot / path.name).write_bytes(bounded(path, 4 << 20))
        (snapshot / "config").write_bytes(encode(options))
        (snapshot / "audit").touch()
        command = [
            "bwrap",
            "--die-with-parent",
            "--unshare-net",
            "--ro-bind",
            str(runtime),
            "/",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--ro-bind",
            temp,
            "/tmp",
            "--ro-bind",
            str(binary),
            "/tmp/audit",
            "--",
            "/tmp/audit",
            mode,
            "/tmp/config",
            "/tmp",
        ]
        result = subprocess.run(command, capture_output=True, timeout=90)
    if result.returncode == 1 and result.stderr == b"Azure release evidence rejected\n":
        raise ValueError("Azure release evidence rejected")
    if result.returncode != 0:
        raise OSError("Azure release verification incomplete")
    receipt = json.loads(result.stdout)
    if (
        receipt["verified_through"] != mode
        or receipt["attempt_id"] != pins["attempt_id"]
        or receipt["manifest_sha256"] != pins["manifest_sha256"]
    ):
        raise ValueError("release differs from trusted selection")
    return receipt
