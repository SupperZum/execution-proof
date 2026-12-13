"""Check a single isolated Azure KBS denial or a measured post-pull execveat fault."""
import argparse
import json
from pathlib import Path


def check(scenario, root, log):
    def read(name):
        return json.loads((root / (name + ".json")).read_bytes())

    result = read("result")
    intent = read("intent")["statement"]
    if result["status"] != "unproven" or result["attempt_id"] != intent["attempt_id"]:
        raise ValueError("negative attempt has no matching unproven result")
    if any((root / name).exists() for name in ("pack.json", "verdict.json", "archive-ack.json")):
        raise ValueError("unexpected positive execution output")
    lines = [json.loads(row) for row in log.read_text().splitlines()]
    kbs = [row for row in lines if row["kind"] == "kbs"]
    phases = [entry["stage"] for entry in read("timeline")]
    if not kbs or "preparation_verified" not in phases:
        raise ValueError("missing KBS call or preparation verification")
    if scenario not in ("kbs-denial", "post-pull-eperm"):
        raise ValueError("unknown scenario")
    if scenario == "kbs-denial":
        if (root / "guest-errno.json").exists():
            raise ValueError("mixed fault evidence")
        if (read("guest-rejection")["stage"] != "kbs_key_release" or "custody_ready" in phases
                or any(row["status"] != 403 or row["response_bytes"] != 0 for row in kbs)):
            raise ValueError("KBS denial did not stop the attempt before key issuance")
    else:
        error = read("guest-errno")
        if (root / "guest-rejection.json").exists() or type(error["errno"]) is not int:
            raise ValueError("mixed or invalid fault evidence")
        if not (error["syscall"] == "execveat" and error["errno"] == 1
                and error["frame_hex"] == "4558455201000000"
                and "container_created" in phases and "custody_ready" in phases
                and "bootstrap_verified_and_replayed" in phases
                and any(row["status"] == 200 and row["response_bytes"] > 0 for row in kbs)
                and any(row.get("namespace") == "manifests" and row.get("sha256") ==
                        intent["selected_manifest_sha256"] for row in lines)
                and any(row.get("namespace") == "blobs" for row in lines)):
            raise ValueError("post-pull exec failure evidence is incomplete")
        capsule = read("capsule")["launch"]
        if capsule["signed_intent"]["statement"] != intent or capsule["container_id"] != error["container_id"]:
            raise ValueError("fault belongs to another attempt or container")
        if (root / "pod-binding.json").exists():
            binding = read("pod-binding")
            if (error.get("attempt_id") != intent["attempt_id"]
                    or binding["attempt_id"] != intent["attempt_id"]
                    or binding["caa"]["container_id"] != error["container_id"]
                    or binding["pod"]["manifest_sha256"] != intent["selected_manifest_sha256"]):
                raise ValueError("AKS fault differs from enrolled Pod, attempt or image")
    return {"scenario": scenario, "attempt_id": result["attempt_id"], "status": "PASS"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=["kbs-denial", "post-pull-eperm"])
    parser.add_argument("attempt", type=Path)
    parser.add_argument("isolated_service_log", type=Path)
    args = parser.parse_args()
    print(json.dumps(check(args.scenario, args.attempt, args.isolated_service_log)))
