"""Rebuild a local AKS candidate from a pinned stock distribution and explicit Azure sources."""

import argparse
import copy
import gzip
from hashlib import file_digest, sha384
from io import BytesIO
import json
import os
from pathlib import Path
import tarfile

from node_oci import INTEGRATION, assemble as build_images, require

ROOT = Path(__file__).resolve().parents[2]
SERVICES = {"controller", "pod-issuer", "authority", "collector", "verifier"}
EXTRA = {
    "verifier": ("aks_lifecycle", "aks_audit", "aks_release", "aks_fault"),
    "collector": ("aks_identity",),
    "controller": ("aks_maa", "maa-connect-proxy"),
}
CONTROL = (
    "aks_access",
    "aks_agent",
    "aks_api",
    "aks_audit",
    "aks_capture",
    "aks_compact",
    "aks_config",
    "aks_coordination",
    "aks_fault",
    "aks_guard",
    "aks_hosts",
    "aks_identity",
    "aks_identity_broker",
    "aks_kbs",
    "aks_registry",
    "aks_lifecycle",
    "aks_loss",
    "aks_maa",
    "maa-connect-proxy",
    "aks_node",
    "aks_observer",
    "aks_preflight",
    "aks_programs",
    "aks_queue",
    "aks_readiness",
    "aks_reader",
    "aks_release",
    "aks_replay",
    "aks_receipts",
    "aks_retirement",
    "aks_role_access",
    "aks_scheduler",
    "aks_service",
    "aks_services",
    "aks_signer",
    "aks_relay",
    "aks_submission",
    "aks_trust",
    "aks_units",
    "aks_witness",
    "aks_worker",
    "aks_workloads",
    "archive-sender",
    "archive_delivery",
    "arm_identity",
    "blob_journal",
    "build-service-configs",
    "caa_binding",
    "control",
    "node_evidence",
    "pod_binding",
    "pod_session",
    "qualification/fault_export",
    "qualification/release_log",
    "qualification/stand",
)
COMMON = ("azure_verifier", "collector", "deliver", "outbox", "snp_verifier", "tls_api", "verify_download")


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha384").hexdigest()


def regular(path):
    require(path.is_file() and not path.is_symlink(), "expected regular public input")
    return path.read_bytes()


def module(folder, name):
    return INTEGRATION + folder + "/" + name + ".py"


def public_source(name):
    rel = Path(name).relative_to(INTEGRATION)
    require(".." not in rel.parts and (ROOT / rel).resolve().is_relative_to(ROOT), "unsafe component")
    return regular(ROOT / rel)


def additions(role):
    if role == "control":
        names = [module("azure", name) for name in CONTROL] + [module("collector", name) for name in COMMON]
        names.append(INTEGRATION + "azure/requirements-aks-amd64.txt")
    else:
        names = [module("azure", name) for name in EXTRA.get(role, ())]
    return {key: public_source(key) for key in names}


def runtime_inventory(archive, entries):
    """Include every library and loader from the approved parent, as well as the CLI and worker."""
    prefix = "opt/onb17/runtime/"
    original = archive.extractfile(entries["opt/onb17/runtime.sha384"]).read().decode().splitlines()
    observed = {}
    for name, info in entries.items():
        if name.startswith(prefix) and not info.isdir():
            require(info.isfile() and info.size <= 128 << 20, "unexpected runtime member")
            observed[name.removeprefix(prefix)] = file_digest(archive.extractfile(info), "sha384").hexdigest()
    required = {"opt/onb17/trusted/bin/azure-snp-" + name for name in ("authority", "hardware-verifier")}
    pins = {}
    for row in original:
        pin, name = row.split()
        require(name not in pins and observed.get(name) == pin, "unmatched parent runtime pin")
        pins[name] = pin
    require(required.issubset(pins), "unapproved verifier executable")
    return "".join(f"{pin}  {name}\n" for name, pin in sorted(observed.items())).encode()


def build_package(output, role, old=None):
    changes = additions(role)
    previous = {}
    if old:
        for info in old:
            name = info.name
            require(
                name not in previous and not name.startswith("/") and ".." not in Path(name).parts,
                "ambiguous parent inventory",
            )
            previous[name] = info
            if role == "controller" and name == "opt/onb17/acceptance/maa-connect-proxy.py":
                # The enrolled session now owns the proxy in integration/azure.
                require(info.isfile() and module("azure", "maa-connect-proxy") in changes, "missing MAA relay")
                del previous[name]
                continue
            if info.isfile() and name.startswith(INTEGRATION):
                data = public_source(name)
                if old.extractfile(info).read() != data:
                    require(
                        (name.startswith(INTEGRATION + "azure/") and name.endswith((".sh", ".py")))
                        or name == module("collector", "azure_verifier"),
                        "unexpected shared module drift",
                    )
                    changes[name] = data
            if info.isfile() and name.startswith("usr/lib/systemd/system/onb17-"):
                source = ROOT / "azure/systemd" / Path(name).name
                data = regular(source)
                if old.extractfile(info).read() != data:
                    changes[name] = data
    entries = {**previous}
    if "opt/onb17/runtime.sha384" in previous:
        changes["opt/onb17/runtime.sha384"] = runtime_inventory(old, previous)
        for part in ("dev", "proc", "tmp"):
            directory = "opt/onb17/runtime/" + part
            entry = entries.setdefault(directory, tarfile.TarInfo(directory))
            if directory not in previous:
                entry.type = tarfile.DIRTYPE
                entry.mode = 0o755
            require(entry.isdir(), "invalid sandbox mount point")
    for name in sorted(changes.keys() - previous.keys()):
        entries[name] = tarfile.TarInfo(name)
        entries[name].mode = 0o644
    with (
        output.open("xb") as stream,
        gzip.GzipFile(fileobj=stream, filename="", mode="wb", compresslevel=6, mtime=0) as zipped,
    ):
        with tarfile.open(fileobj=zipped, mode="w|") as package:
            for name, source in entries.items():
                entry = copy.copy(source)
                if name in changes:
                    require(entry.isfile(), "cannot patch non-file")
                    data = changes[name]
                    entry.size = len(data)
                    package.addfile(entry, BytesIO(data))
                else:
                    package.addfile(entry, old.extractfile(source) if entry.isfile() else None)
    with tarfile.open(output) as check:
        require(check.getnames() == list(entries), "archive inventory drift")
        for entry in check:
            source = entries[entry.name]
            require(
                (entry.type, entry.uid, entry.gid, entry.mode, entry.linkname)
                == (source.type, source.uid, source.gid, source.mode, source.linkname),
                "changed role permissions or target",
            )
            if entry.isfile():
                expected = changes.get(entry.name)
                if expected is None:
                    expected = old.extractfile(source).read()
                require(check.extractfile(entry).read() == expected, "role content drift")
    return {name: sha384(data).hexdigest() for name, data in changes.items()}


def build(manifest, packages, delivery, binaries, audit, dest, pin, archive):
    raw = regular(manifest)
    require(sha384(raw).hexdigest() == pin, "unapproved parent descriptor")
    parent = json.loads(raw)
    baseline = parent["roles"]
    require(baseline == json.loads(regular(packages / "readback.json")), "wrong role inventory")
    require(
        set(baseline["roles"]) == SERVICES and baseline["caa"]["manifest"] == parent["oci"]["aks-caa-oci"],
        "unapproved stock roles",
    )
    dest.mkdir(mode=0o700)
    images = build_images(delivery, parent["oci"], binaries, dest / "delivery")
    roles = dest / "roles"
    roles.mkdir(mode=0o700)
    updated = {}
    changes = {}
    for role, expected in sorted(baseline["roles"].items()):
        path = packages / (role + ".tar.gz")
        require(not path.is_symlink() and digest(path) == expected, "role digest differs")
        output = roles / path.name
        with tarfile.open(path) as source:
            changes[role] = build_package(output, role, source)
        updated[role] = digest(output)
    control = dest / "control.tar.gz"
    changes["control"] = build_package(control, "control")
    verifier = dest / "azure-snp-release-audit"
    verifier.write_bytes(regular(audit))
    verifier.chmod(0o755)
    require(digest(verifier) == digest(audit), "wrong verifier")
    server = dest / "azure-snp-archive-service"
    server.write_bytes(regular(archive))
    server.chmod(0o755)
    require(digest(server) == digest(archive), "wrong archive service")
    index = roles / "readback.json"
    caa = {k: images["images"]["aks-caa-oci"][k] for k in ("manifest", "parent", "readback_sha384")}
    index.write_text(json.dumps(dict(caa=caa, roles=updated), indent=2) + "\n")
    runtime = changes["verifier"]["opt/onb17/runtime.sha384"]
    require(runtime == changes["collector"]["opt/onb17/runtime.sha384"], "different verifier runtimes")
    candidate = dict(
        parent=pin,
        runtime_manifest_sha384=runtime,
        roles=updated,
        inventory=digest(index),
        control=digest(control),
        audit=digest(verifier),
        archive=digest(server),
        images=images,
        updates=changes,
    )
    final = dest / "candidate.json"
    final.write_text(json.dumps(candidate, indent=2, sort_keys=True) + "\n")
    print(digest(final))


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("manifest", "packages", "delivery", "binaries", "audit", "dest"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--sha384", dest="pin", required=True, help="trusted parent descriptor SHA-384")
    parser.add_argument("--archive", type=Path, required=True)
    build(**vars(parser.parse_args()))
