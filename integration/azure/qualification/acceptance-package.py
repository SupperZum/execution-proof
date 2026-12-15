"""Preserve the reviewed bootstrap runtime and check replacements in fresh archives."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import runpy
import tarfile


def digest(data):
    return hashlib.sha384(data).hexdigest()


def assemble(kit, roles, binary, destination, *, packager, base_oci, pins, collector, probe):
    if not __debug__:
        raise ValueError("OCI readback requires assertions")
    destination.mkdir()
    tools = runpy.run_path(str(packager))
    oci = tools["oci"](base_oci, destination / "aks-caa",
                       "sha256:8724d49b3de07804469ed3a9c669da2f34567a31e6bb8239f7d4f396a684858b", 2,
                       {"opt/onb17/bin/cloud-api-adaptor": binary.read_bytes()})
    probe = probe.read_text()
    if probe.count("tls/archive-sender.json") != 1:
        raise ValueError("unexpected preflight route")
    (destination / "check-role-environment.sh").write_text(
        probe.replace("tls/archive-sender.json", "tls/archive-sender-to-collector.json"))
    result = {"caa": oci, "roles": {}}
    for role in ("authority", "pod-issuer", "verifier", "collector", "controller"):
        parent = {"collector": collector, "controller": pins}.get(role, kit / "pod-network")
        archive = role + ".tar.gz"
        old = (parent / archive).read_bytes()
        if digest(old) != (pins / (role + "-payload.sha384")).read_text().split()[0]:
            raise ValueError("different acceptance parent")
        with tarfile.open(roles / archive) as src:
            updates = {m.name: src.extractfile(m).read() for m in src
                       if m.isfile() and (m.name.startswith("opt/onb17/integration/") or m.name.endswith(".service"))}
        if role == "controller":
            # Enforce the activation gate also on direct starts and automatic restarts.
            for unit in ("onb17-pod-session@.service", "onb17-pod-controller@.service"):
                key, = (path for path in updates if path.endswith("/" + unit))
                source = (Path(__file__).resolve().parents[1] / "systemd" / unit).read_bytes()
                if (updates[key] != source or source.count(b"ExecStart=") != 1
                        or source.count(b"Type=notify\nTimeoutStartSec=45\n") != 1
                        or source.count(b"aks_guard.py /etc/onb17/controller/%i.json /run/onb17-activation/%i.json\n") != 1):
                    raise ValueError("unexpected acceptance unit")
        raw = tools["repack"](old, updates)
        if role in ("controller", "verifier"):
            buffer = io.BytesIO(raw)
            with tarfile.open(fileobj=buffer, mode="a") as package:
                files = (["azure/aks_guard.py","azure/aks-sender.sh","azure/check-fault.py"] if role=="controller"
                         else ["azure/aks_reader.py", "azure/aks_lifecycle.py", "azure/aks_audit.py",
                               "azure/aks_release.py", "azure/aks_fault.py",
                               "collector/verify_download.py"])
                for name in files:
                    path = "opt/onb17/integration/" + name
                    if path in package.getnames():
                        raise ValueError("duplicate service member")
                    content = (Path(__file__).resolve().parents[2] / name).read_bytes()
                    info = tarfile.TarInfo(path)
                    info.size, info.mode = len(content), 0o755
                    package.addfile(info, io.BytesIO(content))
                    updates[path] = content
            raw = buffer.getvalue()
        data = gzip.compress(raw, compresslevel=6, mtime=0)
        with tarfile.open(fileobj=io.BytesIO(data)) as check:
            if any(check.extractfile(name).read() != contents for name, contents in updates.items()):
                raise ValueError("payload readback mismatch")
            if role == "controller":
                bridge = json.loads((pins / "controller-repacked.json").read_bytes())
                for path, name in (("bin/azure-snp-authority", "bridge"),
                                   ("acceptance/control-tls/server.der", "leaf"),
                                   ("acceptance/control-tls/control-ca.der", "ca")):
                    if digest(check.extractfile("opt/onb17/" + path).read()) != bridge[name + "_sha384"]:
                        raise ValueError("different bridge or public TLS leaf")
        (destination / archive).write_bytes(data)
        result["roles"][role] = digest(data)
    (destination / "readback.json").write_text(json.dumps(result, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("kit", "roles", "binary", "destination"):
        parser.add_argument(key, type=Path)
    parser.add_argument("--packager", type=Path, required=True, help="trusted OCI and role repacking module")
    parser.add_argument("--base-oci", type=Path, required=True)
    parser.add_argument("--pins", type=Path, required=True, help="parent digests, controller archive and bridge pins")
    parser.add_argument("--collector", type=Path, required=True, help="parent collector archive directory")
    parser.add_argument("--probe", type=Path, required=True, help="role environment check script")
    assemble(**vars(parser.parse_args()))
