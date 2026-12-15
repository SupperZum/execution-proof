"""Run loopback regressions with the exact service modules from acceptance archives."""
import argparse
import json
import os
from hashlib import sha384
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

azure = Path(__file__).resolve().parents[1]
cli=argparse.ArgumentParser(description=__doc__)
cli.add_argument("packages", type=Path)
cli.add_argument("--candidate-sha384",help="also test the approved control package and pinned role inventory")
args=cli.parse_args()
packages=args.packages.resolve()
if args.candidate_sha384:
    candidate_path=packages.parent / "candidate.json"
    raw=candidate_path.read_bytes()
    if sha384(raw).hexdigest()!=args.candidate_sha384:
        raise ValueError("wrong candidate")
    candidate=json.loads(raw)
    if sha384((packages/"readback.json").read_bytes()).hexdigest()!=candidate["inventory"]:
        raise ValueError("role inventory changed")
pins = json.loads((packages / "readback.json").read_bytes())["roles"]
with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    roles=["pod-issuer", "authority", "controller", "verifier", "collector"]
    tests=["test_pod_issuer", "test_aks_session", "test_aks_p0", "test_aks_delivery", "test_pod_session",
           "test_compute_attempt", "test_pod_binding", "test_archive_publication", "test_decision_recovery",
           "test_journal_outcome", "test_aks_lifecycle", "test_aks_audit", "test_aks_fault"]
    if args.candidate_sha384:
        if pins!=candidate["roles"] or set(pins)!=set(roles):
            raise ValueError("wrong job package set")
        roles.append("control")
        pins["control"]=candidate["control"]
        tests.extend(["test_aks_agent","test_aks_config","test_aks_scheduler","test_aks_observer",
                      "test_aks_loss","test_aks_preflight","test_aks_proxy","test_aks_identity","test_aks_node",
                      "test_aks_receipts","test_aks_compact","test_aks_workloads","test_aks_capture","test_aks_access","test_aks_signer",
                      "test_aks_submission","test_aks_bootstrap","test_aks_hosts","test_aks_maa","test_aks_ack","test_control",
                      "test_aks_credentials","test_aks_principals","test_aks_deployment"])
    for role in roles:
        path = (packages.parent if role=="control" else packages) / (role + ".tar.gz")
        if sha384(path.read_bytes()).hexdigest() != pins[role]:
            raise ValueError("archive digest differs")
        with tarfile.open(path) as source:
            names = set()
            for member in source:
                name = member.name
                if name in names:
                    raise ValueError("duplicate archive member")
                names.add(name)
                if not member.isfile():
                    continue
                if name.endswith(".service") and "onb17-pod-" in name and role == "controller":
                    unit = source.extractfile(member).read()
                    if b"aks_guard.py" not in unit or unit != (azure / "systemd" / Path(name).name).read_bytes():
                        raise ValueError("missing activation guard")
                if not name.startswith("opt/onb17/integration/"):
                    continue
                rel = Path(name).relative_to("opt/onb17/integration")
                data = source.extractfile(member).read()
                if ".." in rel.parts or data != (azure.parent / rel).read_bytes():
                    raise ValueError("stale service member")
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_bytes(data)
                if rel.suffix == ".py":
                    isolated = root / "isolated" / role / rel
                    isolated.parent.mkdir(parents=True, exist_ok=True)
                    isolated.write_bytes(data)
        # A role must resolve imports on its own, before testing interactions.
        isolated = root / "isolated" / role / "azure"
        modules = sorted(path.stem for path in isolated.glob("*.py") if path.name!="build-service-configs.py")
        if not modules:
            raise ValueError("missing service modules")
        subprocess.run([sys.executable, "-I", "-B", "-c",
                        "import importlib, sys; sys.path.insert(0, sys.argv[1]); "
                        "[importlib.import_module(name) for name in sys.argv[2:]]",
                        str(isolated), *modules], cwd=isolated, check=True)
        print("Isolated imports PASS", role, flush=True)
        if role=="control":
            for entry in ("aks_scheduler","aks_worker","aks_service","aks_node","aks_workloads","build-service-configs"):
                subprocess.run([sys.executable,"-B",str(isolated/(entry+".py")),"--help"],check=True,
                               env={**os.environ,"PYTHONPATH":""},cwd=isolated,stdout=subprocess.DEVNULL)
    for path in [*azure.glob("test_*.py"), azure / "acceptance-pods.py", azure.parent / "collector/test_tls_api.py"]:
        shutil.copyfile(path, root / path.parent.name / path.name)
    if not args.candidate_sha384:
        shutil.copyfile(azure/"build-service-configs.py",root/"azure/build-service-configs.py")
        shutil.copyfile(azure/"aks_trust.py",root/"azure/aks_trust.py")
    for path in (azure/"qualification").glob("*.py"):
        destination=root/"azure/qualification"/path.name
        if not destination.exists():
            destination.parent.mkdir(exist_ok=True)
            shutil.copyfile(path,destination)
    subprocess.run([sys.executable, "-B", "-m", "unittest", *tests],
                   cwd=root / "azure", env={**os.environ, "PYTHONPATH": ""}, check=True)
