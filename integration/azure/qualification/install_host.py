"""Install one externally pinned role, or the shared identity base, on the Ubuntu 24.04 service VM.

Several roles share one VM. Each role's private inputs, package and writable
configuration live under /srv/onb17/<role>; the role's units bind them onto the
paths the role code uses. Shared public code under /opt/onb17 must be identical.
"""

import argparse
from hashlib import file_digest, sha256, sha384
import json
import os
from pathlib import Path
import pwd
import re
import subprocess
import sys
import tarfile
from tempfile import NamedTemporaryFile, TemporaryFile

PREFIX = "etc/onb17-managed/"
PACK = "opt/onb17/role.tar.gz"
SERVICES = "srv/onb17"
BIN = "opt/onb17/python/bin/python3"
PUBLIC = (
    "opt/onb17/",
    "usr/lib/sysusers.d/onb17-",
    "usr/lib/systemd/system/onb17-",
    "etc/systemd/system/onb17-",
)
ROLES = ("authority", "pod-issuer", "controller")


def bound(address):
    """Each role listens on its own IP configuration of the shared NIC."""
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.bind((address, 0))
        except OSError as error:
            raise ValueError("role address is not configured on this VM: " + address) from error


def relocate(name, role):
    """Map a payload member to its location on the shared VM."""
    if name.startswith(PREFIX):
        return f"{SERVICES}/{role}/managed/" + name[len(PREFIX):]
    if name == PACK:
        return f"{SERVICES}/{role}/role.tar.gz"
    return name


def require(value, reason):
    if not value:
        raise ValueError(reason)


def run(*args):
    subprocess.run(
        args,
        env={"PATH": "/usr/local/bin:/usr/bin:/usr/sbin:/bin"},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=True,
        timeout=90,
    )


def ingest(source, out, pin):
    require(re.fullmatch("[a-f0-9]{96}", pin), "expected payload pin")
    digest = sha384()
    while block := source.read(1 << 20):
        out.write(block)
        require(out.tell() <= 400 << 20, "oversized VM payload")
        digest.update(block)
    require(digest.hexdigest() == pin, "unapproved VM payload")
    out.seek(0)


def inventory(archive, role):
    members = {}
    total = 0
    for member in archive:
        name = member.name
        path = Path(name)
        private = name.startswith(PREFIX)
        total += member.size
        require(
            total <= 800 << 20
            and len(members) < 8000
            and not path.is_absolute()
            and ".." not in path.parts
            and name == str(path)
            and name not in members
            and member.isfile()
            and (
                (private and member.mode == 0o400)
                or (name.startswith(PUBLIC) and member.mode in (0o644, 0o755))
                or (role != "authority" and name == "usr/local/bin/kubectl" and member.mode == 0o755)
            ),
            "invalid role payload",
        )
        members[name] = member

    def read(name):
        return json.loads(archive.extractfile(members[PREFIX + name]).read())

    opts = read("options.json")
    policy = read("approved/scheduler-policy.json")
    require(
        opts["role"] == role == opts["tls"]["role"]
        and opts["mode"] == "systemd"
        and opts["state"] == "/var/lib/onb17-" + role + "/control"
        and policy["packages"][role]
        == file_digest(archive.extractfile(members["opt/onb17/role.tar.gz"]), "sha384").hexdigest()
        and opts["stand"]
        == file_digest(archive.extractfile(members[PREFIX + "approved/stand.json"]), "sha384").hexdigest(),
        "unbound role",
    )
    required = {
        "usr/lib/sysusers.d/onb17-" + role + ".conf",
        f"etc/systemd/system/onb17-{role}-launch.service",
        f"etc/systemd/system/onb17-{role}-units.socket",
        f"etc/systemd/system/onb17-{role}-units@.service",
        "opt/onb17/python/pyvenv.cfg",
        "opt/onb17/integration/azure/aks_service.py",
    }
    if role != "authority":
        required.update(("usr/local/bin/kubectl", PREFIX + "api-ca.crt"))
    if role == "controller":
        required.update(
            (
                PREFIX + "approved/relay/server-key.der",
                PREFIX + "approved/relay/management-server.key",
                "opt/onb17/integration/azure/maa-connect-proxy.py",
            )
        )
    else:
        required.add(PREFIX + "relay.json")
    require(required <= set(members) and BIN not in members, "incomplete host inputs")
    require(
        not any(
            k.startswith(PREFIX + "approved/relay/") and not k.endswith("server.der")
            for k in members
            if role != "controller"
        ),
        "unexpected controller material",
    )
    return members


def directory(root, path, mode, uid, gid):
    current = root
    for part in path.parts:
        current = current / part
        if not current.exists():
            current.mkdir(mode=mode)
            os.chown(current, uid, gid)
            current.chmod(mode)
        require(
            current.is_dir()
            and not current.is_symlink()
            and current.stat().st_uid == uid
            and not current.stat().st_mode & 0o022,
            "untrusted installation directory",
        )
    return current


def place(root, path, data, mode, uid, gid):
    # All ancestors are root owned. Only the leaf is readable by the role user.
    private = str(path).startswith(SERVICES + "/")
    anchor = directory(root, Path(SERVICES) if private else path.parent, 0o755, os.geteuid(), os.getegid())
    if private:
        anchor = directory(anchor, Path(*path.parent.parts[2:]), 0o750, os.geteuid(), gid)
        require(not anchor.stat().st_mode & 0o007 and anchor.stat().st_gid == gid, "exposed private directory")
    target = anchor / path.name
    with NamedTemporaryFile(dir=anchor) as pending:
        pending.write(data)
        pending.flush()
        os.fchown(pending.fileno(), uid, gid)
        os.fchmod(pending.fileno(), mode)
        os.fsync(pending.fileno())
        try:
            os.link(pending.name, target)
        except FileExistsError:
            pass
    require(
        target.is_file()
        and not target.is_symlink()
        and target.stat().st_uid == uid
        and target.stat().st_gid == gid
        and target.stat().st_mode & 0o7777 == mode
        and target.read_bytes() == data,
        "existing role input differs",
    )
    fd = os.open(anchor, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def extract(root, archive, members, uid, gid, role):
    for name, entry in members.items():
        user, group = (uid, gid) if name.startswith(PREFIX) else (os.geteuid(), os.getegid())
        if name == PACK:
            user, group = os.geteuid(), gid
        place(root, Path(relocate(name, role)), archive.extractfile(entry).read(), entry.mode, user, group)
    # Empty bind targets. Without the role view a unit sees no role input.
    for target in ("etc/onb17-managed", "etc/onb17"):
        directory(root, Path(target), 0o755, os.geteuid(), os.getegid())
    placeholder = root / PACK
    if not placeholder.exists():
        placeholder.touch(mode=0o644)
    require(placeholder.is_file() and not placeholder.stat().st_size, "unexpected shared role package")
    script = Path(BIN)
    directory(root, script.parent, 0o755, os.geteuid(), os.getegid())
    python = root / script
    if not python.is_symlink():
        python.symlink_to("/usr/bin/python3")
    require(os.readlink(python) == "/usr/bin/python3", "wrong VM interpreter")
    if (root / "opt/onb17/runtime.sha384").exists():
        for part in ("dev", "tmp", "proc"):
            directory(root, Path("opt/onb17/runtime") / part, 0o755, os.geteuid(), os.getegid())


SIGNER_PRIVATE = ("config.json", "server.crt", "server.key", "client-ca.crt")
FIXED = {
    "identity": dict(
        files={
            "usr/lib/sysusers.d/onb17-identity.conf": 0o644,
            "etc/systemd/system/onb17-identity-guard.service": 0o644,
            "etc/systemd/system/onb17-identity.socket": 0o644,
            "etc/systemd/system/onb17-identity@.service": 0o644,
            "etc/onb17-identity/guard.nft": 0o644,
            "etc/onb17-identity/roles.json": 0o644,
        },
        user="onb17-identity",
        start=("onb17-identity-guard.service", "onb17-identity.socket"),
    ),
    "signer-keys": dict(
        files={
            "usr/lib/sysusers.d/onb17-signer.conf": 0o644,
            "usr/lib/sysusers.d/onb17-kbs.conf": 0o644,
            "etc/systemd/system/onb17-signer-keys.service": 0o644,
            "etc/systemd/system/onb17-kbs-key.service": 0o644,
        },
        user="onb17-signer",
        start=("onb17-signer-keys.service", "onb17-kbs-key.service"),
    ),
    "signer": dict(
        files={
            "etc/systemd/system/onb17-signer-agent@.service": 0o644,
            "etc/systemd/system/onb17-signer.service": 0o644,
            **{"etc/onb17-signer/" + name: 0o400 for name in SIGNER_PRIVATE},
        },
        user="onb17-signer",
        start=("onb17-signer.service",),
    ),
    "kbs": dict(
        files={
            "opt/onb17/kbs/server": 0o755,
            "opt/onb17/kbs/lib/libsgx_dcap_quoteverify.so.1": 0o644,
            "opt/onb17/kbs/lib/libtss2-mu.so.0": 0o644,
            "etc/systemd/system/onb17-kbs.service": 0o644,
            **{"etc/onb17-kbs/" + n: 0o400 for n in ("kbs.json", "private-options.json", "leaf.pem", "leaf.key")},
        },
        # A qualification deployment may pin the denial control next to the stock policy.
        optional={"etc/onb17-kbs/kbs-control.json": 0o400},
        user="onb17-kbs",
        start=("onb17-kbs.service",),
    ),
    "registry": dict(
        files={
            "usr/lib/sysusers.d/onb17-registry.conf": 0o644,
            "etc/systemd/system/onb17-registry.service": 0o644,
            **{"etc/onb17-registry/" + n: 0o400 for n in ("root.pem", "leaf.pem", "leaf.key")},
        },
        # The pinned encrypted image: manifests and blobs addressed by digest.
        patterns=(r"etc/onb17-registry/(manifest|blob)-/[0-9a-f]{64}",),
        user="onb17-registry",
        start=("onb17-registry.service",),
    ),
}


def fixed_files(kind, names):
    spec = FIXED[kind]
    optional = {name: mode for name, mode in spec.get("optional", {}).items() if name in names}
    objects = set(names) - set(spec["files"]) - set(optional)
    if kind == "registry":
        require(
            len(objects) == 6
            and all(re.fullmatch(spec["patterns"][0], name) for name in objects)
            and sum("/manifest-/" in name for name in objects) == 2,
            "expected the encrypted image, Cosign manifest and four blobs",
        )
    else:
        require(not objects, "unexpected fixed role file")
    return spec["files"] | optional | {name: 0o400 for name in objects}


def install_fixed(root, archive, kind):
    """Shared VM components with a closed file list: identity broker and signer."""
    spec = FIXED[kind]
    members = {}
    for member in archive:
        pattern = any(re.fullmatch(p, member.name) for p in spec.get("patterns", ()))
        known = spec["files"] | spec.get("optional", {})
        mode = 0o400 if pattern else known.get(member.name)
        require(
            (member.name in known or pattern)
            and member.name not in members
            and member.isfile()
            and member.mode == mode
            and member.size <= (64 << 20 if pattern or kind == "kbs" else 1 << 20),
            "invalid shared VM payload",
        )
        members[member.name] = member
    expected = fixed_files(kind, members)
    require(set(expected) == set(members), "incomplete shared VM payload")
    for name in set(members) - set(spec["files"]) - set(spec.get("optional", {})):
        require(sha256(archive.extractfile(members[name]).read()).hexdigest() == Path(name).name, "object digest")
    sysusers = [name for name in members if name.startswith("usr/lib/sysusers.d/")]
    for name in sysusers:
        place(root, Path(name), archive.extractfile(members[name]).read(), 0o644, os.geteuid(), os.getegid())
        run("/usr/bin/systemd-sysusers", str(root / name))
    account = pwd.getpwnam(spec["user"])
    require(account.pw_uid > 0 and account.pw_gid > 0, "wrong service identity")
    for name, entry in members.items():
        private = entry.mode == 0o400
        uid, gid = (account.pw_uid, account.pw_gid) if private else (os.geteuid(), os.getegid())
        data = archive.extractfile(entry).read()
        place(root, Path(name), data, entry.mode, uid, gid)
    if kind in ("kbs", "registry"):
        require((root / "opt/onb17/integration/azure/aks_kbs.py").is_file(), "install the roles first")
    if kind == "signer":
        require(
            (root / "opt/onb17/integration/azure/aks_signer.py").is_file()
            and (root / "var/lib/onb17-signer/collector.pub").is_file(),
            "install the roles and signer keys first",
        )
    run("/usr/bin/systemctl", "daemon-reload")
    run("/usr/bin/systemctl", "enable", "--now", *spec["start"])
    for unit in spec["start"]:
        run("/usr/bin/systemctl", "is-active", "--quiet", unit)


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("role", choices=(*ROLES, *FIXED))
    args.add_argument("--sha384", required=True)
    opts = args.parse_args()
    os.umask(0o077)
    require(os.geteuid() == 0 and sys.version_info[:2] == (3, 12), "expected Ubuntu 24.04 provisioning")
    root = Path("/")
    if opts.role in FIXED:
        require(
            opts.role == "identity" or (root / "etc/systemd/system/onb17-identity.socket").is_file(),
            "install the identity base first",
        )
        with TemporaryFile(dir="/var/tmp") as raw:
            ingest(sys.stdin.buffer, raw, opts.sha384)
            with tarfile.open(fileobj=raw, mode="r:gz") as archive:
                install_fixed(root, archive, opts.role)
        print(json.dumps(dict(status="installed", role=opts.role)))
        return
    require(
        (root / "etc/systemd/system/onb17-identity.socket").is_file(), "install the identity base first"
    )
    # The controller joins the registry group to read the relay log.
    require(
        opts.role != "controller" or (root / "etc/systemd/system/onb17-registry.service").is_file(),
        "install the registry first",
    )
    with TemporaryFile(dir="/var/tmp") as raw:
        ingest(sys.stdin.buffer, raw, opts.sha384)
        with tarfile.open(fileobj=raw, mode="r:gz") as archive:
            entries = inventory(archive, opts.role)
            options = json.loads(archive.extractfile(entries[PREFIX + "options.json"]).read())
            bound(options["tls"]["host"])
            sysuser = Path("usr/lib/sysusers.d/onb17-" + opts.role + ".conf")
            place(root, sysuser, archive.extractfile(entries[str(sysuser)]).read(), 0o644, 0, 0)
            run("/usr/bin/systemd-sysusers", str(root / sysuser))
            user = pwd.getpwnam("onb17-" + opts.role)
            require(user.pw_uid > 0 and user.pw_gid > 0, "wrong role identity")
            extract(root, archive, entries, user.pw_uid, user.pw_gid, opts.role)
            folder = root / SERVICES / opts.role / "etc"
            if not folder.exists():
                folder.mkdir(mode=0o700)
                os.chown(folder, user.pw_uid, user.pw_gid)
            require(
                folder.is_dir()
                and not folder.is_symlink()
                and folder.stat().st_uid == user.pw_uid
                and not folder.stat().st_mode & 0o077,
                "invalid role directory",
            )
    run(str(root / BIN), "-IB", "-c", "import jwt, cryptography, azure.identity")
    run("/usr/bin/systemctl", "daemon-reload")
    launch = f"onb17-{opts.role}-launch.service"
    run("/usr/bin/systemctl", "enable", "--now", f"onb17-{opts.role}-units.socket", launch)
    run("/usr/bin/systemctl", "is-active", "--quiet", launch)
    print(json.dumps(dict(status="installed", role=opts.role)))


if __name__ == "__main__":
    main()
