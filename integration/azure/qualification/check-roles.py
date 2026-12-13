"""Run loopback regressions with the exact service modules from acceptance archives."""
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
packages = Path(sys.argv[1]).resolve()
pins = json.loads((packages / "readback.json").read_bytes())["roles"]
with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    for role in ("pod-issuer", "authority", "controller", "verifier", "collector"):
        path = packages / (role + ".tar.gz")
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
                    if b"aks_guard.py" not in source.extractfile(member).read():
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
        modules = sorted(path.stem for path in isolated.glob("*.py"))
        if not modules:
            raise ValueError("missing service modules")
        subprocess.run([sys.executable, "-I", "-B", "-c",
                        "import importlib, sys; sys.path.insert(0, sys.argv[1]); "
                        "[importlib.import_module(name) for name in sys.argv[2:]]",
                        str(isolated), *modules], cwd=isolated, check=True)
        print("Isolated imports PASS", role, flush=True)
    for path in [*azure.glob("test_*.py"), azure / "build-service-configs.py",
                 azure.parent / "collector/test_tls_api.py"]:
        shutil.copyfile(path, root / path.parent.name / path.name)
    shutil.copytree(azure/"qualification",root/"azure/qualification")
    subprocess.run([sys.executable, "-B", "-m", "unittest", "test_pod_issuer", "test_aks_session",
                    "test_aks_p0", "test_aks_delivery", "test_pod_session", "test_compute_attempt", "test_pod_binding"],
                   cwd=root / "azure", env={**os.environ, "PYTHONPATH": ""}, check=True)
