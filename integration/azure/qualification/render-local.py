"""Run the actual Azure renderer on a prepared, approved job and export public launch inputs."""
import argparse
from hashlib import sha384
import json
from pathlib import Path
import subprocess
import sys
import tempfile


AZURE = Path(__file__).resolve().parents[1]


def read(path):
    return json.loads(path.read_bytes())


def check(inputs, pki, out, output):
    cfg = read(inputs / "enrollment.json")
    job, scenario = cfg["job"], cfg["scenario"]
    preflight = job == "accept-preflight"
    subprocess.run([sys.executable, "-B", AZURE / "build-service-configs.py", inputs,
                    inputs / "enrollment.json", pki, out,
                    *(["--collector-preflight"] if preflight else [])], check=True)
    if preflight:
        return
    controller = read(out / "controller/etc/onb17/controller" / (job + ".json"))
    issuer = read(out / "pod-issuer/etc/onb17/pod-issuer" / (job + ".json"))
    if (controller["pod"]["selection"] != issuer["job"]["selection"]
            or controller.get("qualification_exec_errno", False) != (scenario == "post-pull-eperm")
            or bool(controller.get("expected_rejection")) != (scenario == "kbs-denial")):
        raise ValueError("mixed Pod or scenario")
    launch = read(out / "authority/etc/onb17/acceptance/launch/template/capsule.json")["launch"]
    raw = bytes(launch["effective_spec"])
    if sha384(raw).hexdigest() != launch["expected_grant"]["binding"]["effective_launch_sha384"]:
        raise ValueError("incorrect effective launch digest")
    output.mkdir(exist_ok=True, parents=True)
    (output / (job + ".spec")).write_bytes(raw)
    (output / (job + ".image")).write_text(cfg["selection"]["image"])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("inputs", "pki", "output"):
        cli.add_argument(name, type=Path)
    args = cli.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        check(args.inputs, args.pki, Path(tmp) / "roles", args.output)
