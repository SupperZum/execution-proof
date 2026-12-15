"""Exercise the actual role root filesystems with no Azure credentials or external network."""

import argparse
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile

from node_oci import load, require, wire
from role_oci import ARCHIVE, IDS, approved

PROBE = r"""
import importlib.metadata,json,os,pwd,ssl,subprocess,sys
from pathlib import Path
sys.path.insert(0,"/opt/onb17/integration/azure")
import aks_service
from aks_compact import check_sandbox
from aks_release import runtime_pins
from azure.identity import WorkloadIdentityCredential
from archive_delivery import encode,enrollment
from azure_verifier import AzureVerifier
from collector import digest

role=sys.argv[1]
user=pwd.getpwuid(os.geteuid()).pw_name
if os.geteuid()==0 or user!="onb17-"+role or not ssl.create_default_context().get_ca_certs():
    raise ValueError("wrong image identity or trust roots")
if any(k.startswith("AZURE_") for k in os.environ):
    raise ValueError("unexpected credentials")
if role in ("scheduler","worker"):
    __import__("aks_"+role)
    __import__("aks_submission")
    print(json.dumps(dict(role=role,user=user,package=digest(Path("/opt/onb17/role.tar.gz").read_bytes()))))
    sys.exit(0)
__import__({"collector":"journal_collector","verifier":"registration_service","auditor":"aks_capture"}[role])
subprocess.run(["openssl","version"],check=True,stdout=subprocess.DEVNULL)
runtime=Path("/opt/onb17/runtime")
if not all((runtime/p).is_dir() for p in ("dev","proc","tmp")):
    raise ValueError("missing isolated verifier mount point")
check_sandbox(runtime)
manifest=runtime.with_suffix(".sha384")
runtime_pins(runtime,manifest,sys.argv[2])
result=dict(role=role,user=user,sandbox=True,identity=importlib.metadata.version("azure-identity"),
            package=digest(Path("/opt/onb17/role.tar.gz").read_bytes()),runtime=digest(manifest.read_bytes()))
if Path("/tmp/public/pack").is_file():
    trust=Path("/tmp/public/trust").read_bytes()
    policy=json.loads(trust)
    del policy["hardware"]["vm"]
    path=Path("/tmp/policy")
    path.write_bytes(encode(policy))
    verifier=AzureVerifier(runtime,manifest,path)
    pack=Path("/tmp/public/pack").read_bytes()
    intent,expected=[json.loads((Path("/tmp/public")/key).read_bytes()) for key in ("intent","expected")]
    verdict=verifier.replay(pack,trust,intent,expected)
    challenge=encode(enrollment(intent,expected,verdict))
    if verifier(pack,trust,challenge)!=verdict or verdict["claim"]!="exec_committed":
        raise ValueError("unexpected archived verdict")
    result.update(saved_event=verdict["event_id"],pack_sha384=digest(pack))
print(json.dumps(result))
"""


def verify(images, pin, sample):
    docs = json.loads(approved(images / "roles.json", pin))
    require(set(docs["roles"]) == set(IDS), "incomplete roles")
    checks = {}
    with tempfile.TemporaryDirectory() as scratch:
        base = Path(scratch)
        mounts = []
        if sample:
            public = base / "public"
            public.mkdir(mode=0o700)
            mounts = ["--ro-bind", str(public), "/tmp/public"]
            values = dict(
                trust=wire(json.loads((sample / "verifier.json").read_bytes())["trust"]),
                pack=(sample / "attempt/pack.json").read_bytes(),
                intent=(sample / "attempt/intent.json").read_bytes(),
                expected=(sample / "attempt/expected-exec.json").read_bytes(),
            )
            for filename, raw in values.items():
                (public / filename).write_bytes(raw)
        for role, uid in IDS.items():
            info = docs["roles"][role]
            _, _, cfg, layers, extra = load(images / role, info["manifest"])
            require(
                not extra and len(layers) == 1 and cfg["config"]["User"] == f"{uid}:{uid}", "role layer or user"
            )
            root = base / role
            root.mkdir(mode=0o700)
            with tarfile.open(fileobj=BytesIO(layers[0])) as archive:
                require(all(entry.isdir() or entry.isfile() for entry in archive), "non-regular member")
                archive.extractall(root, filter="data")
            if role == "archive":
                service = cfg["config"]["Labels"]["io.onb17.package.sha384"]
                approved(root / ARCHIVE, service)
                manifest = approved(root / "opt/onb17/runtime.sha384", docs["runtime_manifest_sha384"])
                files = {
                    path: expected for expected, path in (row.split() for row in manifest.decode().splitlines())
                }
                require(
                    len(files) == 7
                    and info["files"] == 9
                    and cfg["config"]["Entrypoint"] == ["/" + ARCHIVE]
                    and cfg["config"]["Env"] == [],
                    "unexpected archive image",
                )
                for path, expected in files.items():
                    approved(root / path, expected)
                checks[role] = dict(
                    package=service, files=9, manifest=info["manifest"], user=str(uid), scope="inventory"
                )
                continue
            command = [
                "bwrap",
                "--die-with-parent",
                "--unshare-user",
                "--uid",
                str(uid),
                "--gid",
                str(uid),
                "--unshare-pid",
                "--unshare-net",
                "--clearenv",
                "--ro-bind",
                str(root),
                "/",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
                *mounts,
            ]
            for var in cfg["config"]["Env"]:
                command.extend(["--setenv", *var.split("=", 1)])
            subprocess.run(
                [*command, "--", *cfg["config"]["Entrypoint"], "--help"],
                stdout=subprocess.DEVNULL,
                check=True,
                timeout=10,
            )
            result = subprocess.run(
                [*command, "--", "/usr/bin/python3", "-B", "-", role, docs["runtime_manifest_sha384"]],
                input=PROBE.encode(),
                stdout=subprocess.PIPE,
                timeout=180,
            )
            require(result.returncode == 0, "isolated role check failed")
            obj = json.loads(result.stdout)
            require(
                obj["package"] == cfg["config"]["Labels"]["io.onb17.package.sha384"],
                "wrong archive inside role",
            )
            checks[role] = dict(obj, manifest=info["manifest"])
    if sample:
        require(
            len(
                {
                    (checks[n]["pack_sha384"], checks[n]["saved_event"])
                    for n in ("collector", "verifier", "auditor")
                }
            )
            == 1,
            "inconsistent replay",
        )
    return dict(
        status="PASS",
        scope="Isolated OCI root filesystems. No Kubernetes identity exchange or live deployment.",
        images=pin,
        checks=checks,
    )


if __name__ == "__main__":
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("images", type=Path)
    cli.add_argument("--sha384", required=True)
    cli.add_argument("--sample", type=Path)
    args = cli.parse_args()
    print(json.dumps(verify(args.images, args.sha384, args.sample), indent=2))
