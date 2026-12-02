"""Replay an archived GCP SNP hardware pack using the deployment's pinned verifier."""
import json
from pathlib import Path
import re
import subprocess
import tempfile

from collector import ID, Rejected, TRUST_LIMIT, bounded, digest, verifier_result

PROFILE = "onb17.gcp-snp-shielded.v1"
HEX384 = re.compile(r"[0-9a-f]{96}")


def context(challenge):
    value = json.loads(challenge)
    if not isinstance(value, dict):
        raise ValueError("invalid archive context")
    from azure_verifier import PROFILE as AZURE_PROFILE, context as azure_context
    if value.get("profile") == AZURE_PROFILE:
        return azure_context(value)
    if value.get("profile") != PROFILE:
        return None
    if (set(value) != {"profile", "attempt_id", "intent_sha384", "record_sha384", "appraised_at"}
            or not isinstance(value["attempt_id"], str) or not re.fullmatch(ID, value["attempt_id"])
            or any(not isinstance(value[key], str) or not HEX384.fullmatch(value[key])
                   for key in ("intent_sha384", "record_sha384"))
            or type(value["appraised_at"]) is not int or not 0 < value["appraised_at"] < 1 << 63):
        raise ValueError("invalid SNP archive context")
    return value


def event(pack, registered, verdict):
    from azure_verifier import PROFILE as AZURE_PROFILE, event as azure_event
    if registered["profile"] == AZURE_PROFILE:
        return azure_event(pack, registered, verdict)
    if (verdict.get("status") != "hardware_verified"
            or verdict.get("attempt_id") != registered["attempt_id"]
            or verdict.get("record_sha384") != registered["record_sha384"]
            or verdict.get("execution_appraised_at") != registered["appraised_at"]
            or verdict.get("execution", {}).get("profile") != PROFILE):
        raise Rejected("SNP verdict binding mismatch")
    document = json.loads(pack)
    record = document["execution"]["record"]
    if (document.get("profile") != PROFILE or record.get("claim") != "exec_committed"
            or not re.fullmatch(r"[0-9a-f]{64}", record.get("event_id") or "")):
        raise Rejected("SNP record binding mismatch")
    return record["event_id"]


class SnpVerifier:
    def __init__(self, runtime, manifest, policy):
        self.runtime = runtime.resolve(strict=True)
        self.policy = json.loads(bounded(policy, TRUST_LIMIT))
        if (not isinstance(self.policy.get("key_release"), dict)
                or {"instance_id", "ak_sha256"} & self.policy["platform"].keys()):
            raise ValueError("expected encrypted SNP deployment trust without per-instance fields")
        pins = {name: value for value, name in
                (line.split() for line in manifest.read_text().splitlines())}
        binary = "opt/onb17/trusted/bin/gcp-execution-proof-verifier"
        worker = "opt/onb17/trusted/bin/gcp-snp-hardware-verifier"
        for path in (binary, worker):
            if digest((self.runtime / path).read_bytes()) != pins[path]:
                raise ValueError("SNP verifier runtime pin mismatch")
        self.binary = "/" + binary
        self.worker = ["/" + worker, pins[worker]]

    def __call__(self, pack, trust, challenge):
        registered = context(challenge)
        if registered is None or registered["profile"] != PROFILE:
            raise Rejected("SNP archive context required")
        configured = json.loads(trust)
        if not isinstance(configured, dict) or not isinstance(configured.get("platform"), dict):
            raise Rejected("expected an SNP trust document")
        platform = configured["platform"]
        instance = platform.pop("instance_id", None)
        ak = platform.pop("ak_sha256", None)
        if (type(instance) is not int or not 0 < instance < 1 << 64
                or not isinstance(ak, str) or not re.fullmatch(r"[0-9a-f]{64}", ak)
                or configured != self.policy):
            raise Rejected("SNP archive trust differs from deployment")
        with tempfile.TemporaryDirectory() as tmp:
            command = ["bwrap", "--die-with-parent", "--unshare-net", "--ro-bind", str(self.runtime),
                       "/", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
            args = [self.binary, "snp-hardware"]
            for name, raw in (("pack", pack), ("trust", trust)):
                path = Path(tmp) / (name + ".json")
                path.write_bytes(raw)
                inside = "/tmp/" + path.name
                command.extend(["--ro-bind", str(path), inside])
                args.append(inside)
            args.extend([registered["intent_sha384"], *self.worker,
                         "--at-unix", str(registered["appraised_at"])])
            result = subprocess.run([*command, "--", *args], capture_output=True, timeout=60)
        verdict = verifier_result(result)
        event(pack, registered, verdict)
        return verdict
