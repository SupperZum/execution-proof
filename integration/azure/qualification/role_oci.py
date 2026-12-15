"""Assemble offline AKS role images from a pinned candidate, native helpers and locked wheels."""

import argparse
import gzip
from hashlib import sha256, sha384
from io import BytesIO
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile
import zipfile

from node_oci import CONFIG, COMPRESSED, INTEGRATION, MANIFEST, key, load, require, wire, write

SITE = "usr/lib/python3/dist-packages/"
NATIVE = (
    "usr/bin/bwrap",
    "usr/bin/openssl",
    "lib/x86_64-linux-gnu/libselinux.so.1",
    "lib/x86_64-linux-gnu/libpthread.so.0",
    "lib/x86_64-linux-gnu/libcap.so.2",
    "lib/x86_64-linux-gnu/libpcre2-8.so.0",
)
IDS = {
    "collector": 18301,
    "verifier": 18302,
    "scheduler": 18303,
    "worker": 18304,
    "auditor": 18305,
    "archive": 18310,
}
ARCHIVE = "opt/onb17/bin/azure-snp-archive-service"


def approved(path, pin, algorithm=sha384):
    require(path.is_file() and not path.is_symlink(), "expected pinned file")
    data = path.read_bytes()
    require(algorithm(data).hexdigest() == pin, "component digest mismatch")
    return data


def unpack(layer):
    with tarfile.open(fileobj=BytesIO(layer), mode="r:gz") as source:
        names = set()
        for entry in source:
            path = PurePosixPath(entry.name)
            require(
                not path.is_absolute()
                and ".." not in path.parts
                and entry.name not in names
                and entry.name == str(path)
                and (entry.isfile() or entry.isdir()),
                "ambiguous image member",
            )
            names.add(entry.name)
            if entry.isfile():
                yield entry.name, source.extractfile(entry).read(), 0o755 if entry.mode & 0o111 else 0o644


def add(files, name, data, mode=0o644):
    path = PurePosixPath(name)
    require(not path.is_absolute() and ".." not in path.parts and name == str(path), "invalid path")
    require(name not in files or files[name] == (data, mode), "conflicting component")
    files[name] = (data, mode)


def install(files, wheels, requirements):
    expected = set()
    for row in requirements.decode().splitlines():
        if not row or row.startswith("#"):
            continue
        match = re.fullmatch(r"[A-Za-z0-9_.-]+==[0-9a-z.]+ --hash=sha256:([a-f0-9]{64})", row)
        require(match and match[1] not in expected, "unlocked AKS requirement")
        expected.add(match[1])
    require(expected, "missing workload identity dependencies")
    for wheel in sorted(wheels.glob("*.whl")):
        require(not wheel.is_symlink(), "unexpected wheel link")
        data = wheel.read_bytes()
        pin = sha256(data).hexdigest()
        require(pin in expected, "unknown wheel")
        expected.remove(pin)
        with zipfile.ZipFile(BytesIO(data)) as z:
            for entry in z.infolist():
                if entry.is_dir():
                    continue
                name = entry.filename
                require(
                    not name.startswith("/")
                    and ".data/" not in name
                    and not name.endswith((".pth", ".pyc"))
                    and not stat.S_ISLNK(entry.external_attr >> 16),
                    "wheel requires a nonstandard installer",
                )
                add(files, SITE + name, z.read(entry))
    require(not expected, "incomplete wheel set")
    add(files, "etc/ssl/certs/ca-certificates.crt", files[SITE + "certifi/cacert.pem"][0])


def pack(files, role):
    directories = {"dev", "etc/onb17", "proc", "run", "tmp", "var/lib/onb17-" + role}
    directories.update("opt/onb17/runtime/" + name for name in ("dev", "proc", "tmp"))
    if role == "archive":
        directories = {"dev", "proc", "run", "run/azure-replay"}
    for path in files:
        directories.update(str(p) for p in PurePosixPath(path).parents if str(p) != ".")
    require(not directories.intersection(files), "file used as a directory")
    output = BytesIO()
    with tarfile.open(fileobj=output, mode="w") as tar:
        for path in sorted(directories):
            info = tarfile.TarInfo(path)
            info.type = tarfile.DIRTYPE
            info.mode = 0o1777 if path == "tmp" else 0o755
            tar.addfile(info)
        for name, (raw, mode) in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.mode = mode
            info.size = len(raw)
            tar.addfile(info, BytesIO(raw))
    return output.getvalue()


def image(files, role, root, pins):
    ident = str(IDS[role])
    entry = "aks_" + role if role in ("scheduler", "worker") else "aks_service"
    service = "onb17-" + role
    if role != "archive":
        add(files, "etc/passwd", f"{service}:x:{ident}:{ident}::/nonexistent:/usr/sbin/nologin\n".encode())
        add(files, "etc/group", f"{service}:x:{ident}:\n".encode())
    layer = pack(files, role)
    (root / "blobs/sha256").mkdir(parents=True)
    (root / "oci-layout").write_bytes(wire({"imageLayoutVersion": "1.0.0"}))
    ref = write(root, COMPRESSED, gzip.compress(layer, compresslevel=6, mtime=0))
    cfg = dict(
        architecture="amd64",
        os="linux",
        rootfs=dict(type="layers", diff_ids=[key(layer)]),
        config=dict(
            User=ident + ":" + ident,
            Env=[
                "PATH=/usr/bin",
                "PYTHONDONTWRITEBYTECODE=1",
                "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt",
            ],
            Entrypoint=["/usr/bin/python3", "-B", "/opt/onb17/integration/azure/" + entry + ".py"],
            Labels={
                "org.opencontainers.image.title": service,
                "io.onb17.package.sha384": pins["roles"].get(role, pins["control"]),
                "io.onb17.control.sha384": pins["control"],
            },
        ),
    )
    if role == "archive":
        cfg["config"].update(Env=[], Entrypoint=["/" + ARCHIVE])
        cfg["config"]["Labels"]["io.onb17.package.sha384"] = pins["archive"]
    doc = dict(schemaVersion=2, mediaType=MANIFEST, config=write(root, CONFIG, wire(cfg)), layers=[ref])
    ref = write(root, MANIFEST, wire(doc))
    ref["annotations"] = {"org.opencontainers.image.ref.name": service}
    (root / "index.json").write_bytes(wire(dict(schemaVersion=2, manifests=[ref])))
    _, manifest, actual, layers, extra = load(root, ref["digest"])
    require(not extra and manifest == doc and cfg == actual and len(layers) == 1, "unverified role image")
    require({k: (b, m) for k, b, m in unpack(layers[0])} == files, "role inventory mismatch")
    return dict(manifest=ref["digest"], files=len(files), user=cfg["config"]["User"], diff_id=key(layer))


def build(candidate, native, wheels, destination, pin, native_pin):
    pins = json.loads(approved(candidate / "candidate.json", pin))
    tools = json.loads(approved(native / "native.json", native_pin))
    require(set(tools) == set(NATIVE), "wrong helper inventory")
    _, _, _, layers, extra = load(candidate / "delivery/node-image", pins["images"]["oci"]["node-image"])
    require(not extra and len(layers) == 1, "unapproved Python layer")
    files = {}
    for name, raw, mode in unpack(layers[0]):
        if name.startswith(("lib/", "lib64/", "usr/lib/python3.12/")) or name in (
            "usr/bin/python3",
            "etc/nsswitch.conf",
            "etc/ssl/openssl.cnf",
        ):
            add(files, name, raw, mode)
    for name in NATIVE:
        add(files, name, approved(native / name, tools[name]), 0o755 if name.startswith("usr/bin/") else 0o644)
    for name, raw, mode in unpack(approved(candidate / "control.tar.gz", pins["control"])):
        require(name.startswith(INTEGRATION), "unapproved control component")
        add(files, name, raw, mode)
    install(files, wheels, files[INTEGRATION + "azure/requirements-aks-amd64.txt"][0])
    destination.mkdir(mode=0o700)
    result = {}
    for role in IDS:
        if role == "archive":
            entries = {}
            raw = approved(candidate / "roles/verifier.tar.gz", pins["roles"]["verifier"])
            for name, payload, mode in unpack(raw):
                if name.startswith("opt/onb17/runtime/"):
                    add(entries, name.removeprefix("opt/onb17/runtime/"), payload, mode)
                if name == "opt/onb17/runtime.sha384":
                    add(entries, name, payload)
            inventory = entries["opt/onb17/runtime.sha384"][0]
            require(
                sha384(inventory).hexdigest() == pins["runtime_manifest_sha384"], "unexpected archive runtime"
            )
            expected = {path: pin for pin, path in (row.split() for row in inventory.decode().splitlines())}
            require(
                len(expected) == 7
                and {
                    path: sha384(data).hexdigest()
                    for path, (data, _) in entries.items()
                    if path != "opt/onb17/runtime.sha384"
                }
                == expected,
                "incomplete public runtime",
            )
            add(entries, ARCHIVE, approved(candidate / "azure-snp-archive-service", pins["archive"]), 0o755)
            result[role] = image(entries, role, destination / role, pins)
            continue
        entries = dict(files)
        if role in ("scheduler", "worker", "auditor"):
            add(entries, "opt/onb17/role.tar.gz", approved(candidate / "control.tar.gz", pins["control"]))
        if role not in ("scheduler", "worker"):
            source = "verifier" if role == "auditor" else role
            raw = approved(candidate / "roles" / (source + ".tar.gz"), pins["roles"][source])
            if role != "auditor":
                add(entries, "opt/onb17/role.tar.gz", raw)
            for name, payload, mode in unpack(raw):
                if (
                    name.startswith("opt/onb17/runtime/")
                    or name == "opt/onb17/runtime.sha384"
                    or (role != "auditor" and name.startswith(INTEGRATION))
                ):
                    # Python modules are always started with the pinned interpreter.
                    # Legacy role archives also marked some shared imports executable.
                    if name.startswith(INTEGRATION) and name.endswith(".py"):
                        mode = 0o644
                    add(entries, name, payload, mode)
        result[role] = image(entries, role, destination / role, pins)
    manifest = wire(
        dict(
            candidate=pin,
            native=native_pin,
            roles=result,
            runtime_manifest_sha384=pins["runtime_manifest_sha384"],
        )
    )
    (destination / "roles.json").write_bytes(manifest)
    print(sha384(manifest).hexdigest())


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for k in ("candidate", "native", "wheels", "destination"):
        parser.add_argument(k, type=Path)
    parser.add_argument("--sha384", dest="pin", required=True)
    parser.add_argument("--native-sha384", dest="native_pin", required=True)
    build(**vars(parser.parse_args()))
