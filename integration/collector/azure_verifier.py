"""Offline appraisal of encrypted Azure SNP archives."""
import json
from pathlib import Path
import re
import subprocess
import tempfile

from collector import ID, Rejected, TRUST_LIMIT, Unavailable, bounded, digest, encode

PROFILE = "qlad.execution-proof.azure-snp-vtpm.v1"
BIN = "opt/onb17/trusted/bin/"
CLI = BIN + "azure-snp-authority"
WORKER = BIN + "azure-snp-hardware-verifier"


def context(value):
    if (set(value) != {"profile", "attempt_id", "signed_intent", "expected", "record_sha384"}
            or not isinstance(value["attempt_id"], str) or not re.fullmatch(ID, value["attempt_id"])
            or not isinstance(value["record_sha384"], str)
            or not re.fullmatch(r"[0-9a-f]{96}", value["record_sha384"])
            or value["signed_intent"]["statement"]["attempt_id"] != value["attempt_id"]):
        raise ValueError("invalid Azure archive registration")
    return value


def event(pack, registered, verdict):
    document = json.loads(pack)
    if (document.get("profile") != PROFILE or verdict.get("profile") != PROFILE
            or verdict.get("version") != 2 or verdict.get("status") != "verified_exec"
            or verdict.get("identity_scope") != "authorized_workload_attempt"
            or verdict.get("claim") != "exec_committed"
            or verdict.get("attempt_id") != registered["attempt_id"]
            or verdict.get("record_sha384") != registered["record_sha384"]
            or document["signed_intent"] != registered["signed_intent"]
            or verdict.get("event_id") != document["execution"]["record"]["event_id"]
            or not re.fullmatch(r"[0-9a-f]{64}", verdict.get("event_id") or "")):
        raise Rejected("Azure archive binding mismatch")
    return verdict["event_id"]


class AzureVerifier:
    def __init__(self, runtime, manifest, policy):
        self.runtime = runtime.resolve(strict=True)
        self.policy = json.loads(bounded(policy, TRUST_LIMIT))
        if ("vm" in self.policy["hardware"] or not self.policy.get("key_release")):
            raise ValueError("expected encrypted Azure trust without the per-attempt VM")
        pins = {path: value for value, path in
                (line.split() for line in manifest.read_text().splitlines())}
        for path in (CLI, WORKER):
            if digest((self.runtime / path).read_bytes()) != pins[path]:
                raise ValueError("Azure verifier pin mismatch")
        self.worker_hash = pins[WORKER]

    def __call__(self, pack, trust, challenge):
        registered = json.loads(challenge)
        if registered.get("profile") != PROFILE:
            raise Rejected("Azure registration required")
        context(registered)
        verdict = self.replay(pack, trust, registered["signed_intent"], registered["expected"])
        event(pack, registered, verdict)
        return verdict

    def replay(self, pack, trust, intent, expected):
        configured = json.loads(trust)
        vm = configured["hardware"].pop("vm")
        if configured != self.policy:
            raise Rejected("Azure trust differs from deployment policy")
        configured["hardware"]["vm"] = vm
        config = {"trust": configured, "worker_path": "/" + WORKER,
                  "worker_sha384": self.worker_hash, "capacity": 1, "ttl_seconds": 60}
        return self._appraise(encode(config), encode(intent), encode(expected), pack)

    def _appraise(self, config, intent, expected, pack):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            for name, raw in (("config", config), ("intent", intent),
                              ("expected", expected), ("pack", pack)):
                (directory / name).write_bytes(raw)
            result = subprocess.run([
                "bwrap", "--die-with-parent", "--unshare-net", "--ro-bind", str(self.runtime), "/",
                "--proc", "/proc", "--dev", "/dev", "--ro-bind", tmp, "/tmp", "--",
                "/" + CLI, "replay-archive", "/tmp/config", "/tmp/intent", "/tmp/expected", "/tmp/pack",
            ], capture_output=True, timeout=90)
        if result.returncode:
            if result.returncode == 1 and not result.stderr.startswith(b"bwrap:"):
                raise Rejected("Azure execution proof rejected")
            raise Unavailable("Azure offline replay failed")
        return json.loads(result.stdout)
