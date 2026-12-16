"""Build a VM payload from the same pinned archives and wheels as the private AKS roles."""

import argparse
from hashlib import sha384
from io import BytesIO
import json
import os
from pathlib import Path
import sys
import tarfile
import gzip

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]

from role_oci import SITE, add, approved, install, unpack
from aks_hosts import PYTHON, ROOT, plan
from aks_config import public_names
from aks_queue import checksum, encode
from aks_scheduler import check

ROLES = ("controller", "pod-issuer", "authority")
VENV = "opt/onb17/python"
PACK = "opt/onb17/role.tar.gz"
WHEELS = VENV + "/lib/python3.12/site-packages/"
SERVICE = "usr/lib/systemd/system/"


def read(path):
    check(path.is_file() and not path.is_symlink(), "expected regular deployment input")
    return path.read_bytes()


def public(candidate, pin, role, wheels, *, bridge=None):
    release = json.loads(approved(candidate / "candidate.json", pin))
    check(role in ROLES, "unexpected VM payload")
    files = {}
    raw = approved(candidate / "roles" / (role + ".tar.gz"), release["roles"][role])
    if bridge is not None:
        from bridge_package import reissue

        check(role == "controller", "bridge belongs to controller")
        raw, _ = reissue(raw, **bridge)
    add(files, PACK, raw)
    for archive in (raw, approved(candidate / "control.tar.gz", release["control"])):
        for name, data, mode in unpack(archive):
            if name.startswith(SERVICE):
                check(name.endswith("@.service"), "unexpected service")
                if name == SERVICE + "onb17-controller@.service":
                    continue
                data = data.replace(b"/usr/bin/python3 -B ", PYTHON.encode() + b" -EB ")
            elif name.startswith("opt/onb17/integration/") and name.endswith(".py"):
                mode = 0o644
            else:
                check(
                    name.startswith(("opt/onb17/", "usr/lib/sysusers.d/")) or name == "usr/local/bin/kubectl",
                    "unexpected role component",
                )
            add(files, name, data, mode)
    check(("usr/local/bin/kubectl" in files) == (role != "authority"), "unexpected kubectl location")
    sdk = {}
    install(sdk, wheels, files["opt/onb17/integration/azure/requirements-aks-amd64.txt"][0])
    for name, (data, mode) in sdk.items():
        if name.startswith(SITE):
            add(files, WHEELS + name[len(SITE) :], data, mode)
        else:
            check(name == "etc/ssl/certs/ca-certificates.crt", "unsupported host SDK")
    add(files, VENV + "/pyvenv.cfg", b"home = /usr/bin\ninclude-system-site-packages = false\nversion = 3.12\n")
    return files


def material(profile, directory, pki, management, api_ca=None):
    """Private mounts and controller-specific bridge input only. No operator identity."""
    role = profile["role"]
    public = {k: read(directory / k) for k in (*public_names(directory), "stand.json", "scheduler-policy.json")}
    prefix = ROOT.lstrip("/") + "/"
    files = {}
    for name, body in public.items():
        check(b"PRIVATE KEY" not in body, "private field in public input")
        add(files, prefix + "approved/" + name, body, 0o400)
    if role == "controller":
        for name in ("server-key.der", "management-server.key"):
            add(files, prefix + "approved/relay/" + name, read(directory / "relay" / name), 0o400)
    for folder, key in ((pki, "private"), (management, "management")):
        check({p.name for p in folder.iterdir()} == set(profile[key]), "incomplete or unrelated credentials")
        for item in profile[key]:
            path = folder / item
            check(not item.endswith(".key") or not path.stat().st_mode & 0o077, "exposed TLS key")
            add(files, prefix + key + "/" + item, read(path), 0o400)
    check((api_ca is not None) == (role != "authority"), "unrelated Kubernetes access")
    if api_ca is not None:
        pem = read(api_ca)
        check(pem.startswith(b"-----BEGIN CERTIFICATE-----") and b"PRIVATE KEY" not in pem, "invalid API CA")
        add(files, prefix + "api-ca.crt", pem, 0o400)
    for name, value in profile["files"].items():
        add(files, prefix + name, encode(value), 0o400)
    for name, unit in profile["units"].items():
        add(files, "etc/systemd/system/" + name, unit.encode())
    return files


def make_payload(files, root):
    with (
        root.open("xb") as sink,
        gzip.GzipFile(filename="", fileobj=sink, mode="wb", mtime=0, compresslevel=4) as compressed,
        tarfile.open(fileobj=compressed, mode="w|") as archive,
    ):
        for name, (data, mode) in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = mode
            archive.addfile(info, BytesIO(data))


def fixed_payload(kind, files, output):
    """Fixed role payload for the shared VM. The installer accepts
    exactly the file table in install_host.FIXED, so both sides use one list."""
    from install_host import fixed_files

    os.umask(0o077)
    check(
        {k: mode for k, (_, mode) in files.items()} == fixed_files(kind, files),
        "payload differs from the installer contract",
    )
    check(
        output.parent.resolve() == output.parent and not output.parent.stat().st_mode & 0o077,
        "use a private output directory",
    )
    make_payload(files, output)


def signer_payload(config, tls, output):
    """Signer endpoint policy and its TLS material. Signing keys stay on the VM."""
    from aks_hosts import signer_units

    files = dict(signer_units(checksum(config)))
    files["etc/onb17-signer/config.json"] = (encode(config), 0o400)
    for name in ("server.crt", "server.key", "client-ca.crt"):
        files["etc/onb17-signer/" + name] = (read(tls / name), 0o400)
    fixed_payload("signer", files, output)


def assemble(
    candidate, pin, directory, layout, host, role, profile_pin, wheels, pki, management, api_ca, output
):
    os.umask(0o077)
    profile = plan(role, directory, layout, host, profile_pin)
    bridge = None
    if role == "controller":
        from bridge_package import matching_key

        bridge = dict(
            ca=approved(directory / "relay/control-ca.der", host["control_ca_sha384"]),
            leaf=read(directory / "relay/server.der"),
            expires=json.loads(read(directory / "stand.json"))["expires"],
        )
        matching_key(key=read(directory / "relay/server-key.der"), **bridge)
    files = public(candidate, pin, role, wheels, bridge=bridge)
    check(sha384(files[PACK][0]).hexdigest() == profile["package"], "pinned role differs from deployment")
    private = material(profile, directory, pki, management, api_ca)
    if role == "controller":
        check(
            files["opt/onb17/acceptance/control-tls/server.der"][0] == read(directory / "relay/server.der"),
            "different measured bridge",
        )
        check(
            sha384(files["opt/onb17/acceptance/control-tls/control-ca.der"][0]).hexdigest()
            == host["control_ca_sha384"],
            "different guest control CA",
        )
    check(set(files).isdisjoint(private), "overlapping role inputs")
    check(
        output.parent.resolve() == output.parent and not output.parent.stat().st_mode & 0o077,
        "use a private output directory",
    )
    make_payload(files | private, output)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("role", choices=ROLES)
    for name in ("candidate", "directory", "layout", "host", "wheels", "pki", "management", "output"):
        cli.add_argument(name, type=Path)
    cli.add_argument("--api-ca", type=Path)
    cli.add_argument("--candidate-sha384", dest="pin", required=True)
    cli.add_argument("--profile-sha384", dest="profile_pin", required=True)
    args = vars(cli.parse_args())
    for item in ("layout", "host"):
        args[item] = json.loads(read(args[item]))
    assemble(**args)
