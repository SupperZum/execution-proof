"""Refresh the Azure node artifacts in approved single-platform OCI layouts."""

import argparse
import copy
import gzip
from hashlib import sha256, sha384
from io import BytesIO
import json
from pathlib import Path, PurePosixPath
import re
import tarfile

MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"
COMPRESSED = "application/vnd.oci.image.layer.v1.tar+gzip"
ENCRYPTED = "application/vnd.oci.image.layer.v1.tar+encrypted"
BIN = "opt/onb17/bin/"
INTEGRATION = "opt/onb17/integration/"


def require(value, reason):
    if not value:
        raise ValueError(reason)


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def key(blob):
    return "sha256:" + sha256(blob).hexdigest()


def load(root, pin):
    require(
        json.loads((root / "oci-layout").read_bytes()) == {"imageLayoutVersion": "1.0.0"}, "not an OCI layout"
    )
    index = json.loads((root / "index.json").read_bytes())
    (desc,) = index["manifests"]
    require(index["schemaVersion"] == 2 and desc["digest"] == pin, "unexpected manifest")
    used = set()

    def content(ref, kind):
        require(
            ref["mediaType"] == kind
            and re.fullmatch("sha256:[0-9a-f]{64}", ref["digest"])
            and type(ref["size"]) is int
            and 0 < ref["size"] <= 256 << 20,
            "invalid descriptor",
        )
        name = ref["digest"][7:]
        entry = root / "blobs/sha256" / name
        require(
            entry.is_file() and not entry.is_symlink() and entry.stat().st_size == ref["size"], "wrong size"
        )
        data = entry.read_bytes()
        require(key(data) == ref["digest"], "blob mismatch")
        used.add(name)
        return data

    manifest = json.loads(content(desc, MANIFEST))
    require(manifest["schemaVersion"] == 2 and manifest["mediaType"] == MANIFEST, "wrong media")
    config = json.loads(content(manifest["config"], CONFIG))
    require(
        (config["os"], config["architecture"], config["rootfs"]["type"]) == ("linux", "amd64", "layers"),
        "unapproved image platform",
    )
    layers = []
    for ref, diff in zip(manifest["layers"], config["rootfs"]["diff_ids"], strict=True):
        if ref["mediaType"] == ENCRYPTED:
            require(
                root.name == "encrypted-app" and re.fullmatch("sha256:[a-f0-9]{64}", diff),
                "unexpected encrypted layer",
            )
            data = content(ref, ENCRYPTED)
        else:
            data = content(ref, COMPRESSED)
            require(key(gzip.decompress(data)) == diff, "different uncompressed layer")
        layers.append(data)
    omitted = sorted(set(p.name for p in (root / "blobs/sha256").iterdir()) - used)
    return desc, manifest, config, layers, omitted


def repack(layer, replacements, additions):
    changed, names = set(), set()
    raw = BytesIO()
    with tarfile.open(fileobj=BytesIO(layer), mode="r:gz") as src, tarfile.open(fileobj=raw, mode="w") as out:
        for entry in src:
            name = entry.name
            require(
                name not in names and not name.startswith("/") and ".." not in PurePosixPath(name).parts,
                "ambiguous layer member",
            )
            names.add(name)
            info = copy.copy(entry)
            if name in replacements:
                require(entry.isfile() and entry.mode & 0o6000 == 0, "unsafe replacement target")
                payload = replacements[name]
                info.size = len(payload)
                out.addfile(info, BytesIO(payload))
                changed.add(name)
            else:
                out.addfile(info, src.extractfile(entry) if entry.isfile() else None)
        require(
            changed == replacements.keys() and not names.intersection(additions), "unexpected parent layout"
        )
        for name, data in additions.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o755
            out.addfile(info, BytesIO(data))
    return gzip.compress(raw.getvalue(), compresslevel=6, mtime=0), key(raw.getvalue())


def write(root, kind, blob):
    digest = key(blob)
    file = root / "blobs/sha256" / digest[7:]
    if file.exists():
        require(file.read_bytes() == blob, "conflicting layer")
    else:
        file.write_bytes(blob)
    return dict(mediaType=kind, digest=digest, size=len(blob))


def contents(layers, expected):
    checked = {}
    for layer in layers:
        with tarfile.open(fileobj=BytesIO(layer), mode="r:gz") as image:
            for entry in image:
                name = str(PurePosixPath(entry.name))
                if name.startswith(INTEGRATION) and name.endswith(".py"):
                    path = PurePosixPath(name).relative_to(INTEGRATION)
                    require(
                        ".." not in path.parts
                        and entry.isfile()
                        and image.extractfile(entry).read()
                        == (Path(__file__).resolve().parents[2] / path).read_bytes(),
                        "stale node module",
                    )
                if name in expected:
                    require(
                        entry.isfile()
                        and name not in checked
                        and image.extractfile(entry).read() == expected[name],
                        "changed or repeated final file",
                    )
                    if name.startswith(BIN):
                        require(entry.mode & 0o111 and not entry.mode & 0o6000, "non-executable node binary")
                    checked[name] = sha384(expected[name]).hexdigest()
                if name.startswith("opt/") and "/.wh." in name:
                    raise ValueError("overlay can hide a node file")
    require(checked.keys() == expected.keys(), "missing node file")
    return checked


def refresh(root, output, pin, number, replacements, additions):
    desc, manifest, config, layers, omitted = load(root, pin)
    (output / "blobs/sha256").mkdir(parents=True)
    layout = (root / "oci-layout").read_bytes()
    (output / "oci-layout").write_bytes(layout)
    if number is not None:
        layers[number], diff = repack(layers[number], replacements, additions)
        config["rootfs"]["diff_ids"][number] = diff
        manifest["layers"] = [write(output, COMPRESSED, layer) for layer in layers]
        manifest["config"] = write(output, CONFIG, wire(config))
        fresh = write(output, MANIFEST, wire(manifest))
        fresh["annotations"] = {
            "org.opencontainers.image.ref.name": desc["annotations"]["org.opencontainers.image.ref.name"]
        }
        (output / "index.json").write_bytes(wire(dict(schemaVersion=2, manifests=[fresh])))
    else:
        require(
            root.name == "encrypted-app"
            and len(layers) == 1
            and manifest["layers"][0]["mediaType"] == ENCRYPTED,
            "wrong encrypted app",
        )
        for ref in (desc, manifest["config"], *manifest["layers"]):
            name = ref["digest"][7:]
            (output / "blobs/sha256" / name).write_bytes((root / "blobs/sha256" / name).read_bytes())
        (output / "index.json").write_bytes((root / "index.json").read_bytes())
        fresh = desc
    _, doc, cfg, actual, extra = load(output, fresh["digest"])
    require(not extra and manifest == doc and cfg == config and layers == actual, "incomplete OCI round-trip")
    checked = contents(actual, {**replacements, **additions}) if number is not None else {}
    return dict(parent=pin, manifest=fresh["digest"], omitted_unreferenced=omitted, readback_sha384=checked)


def shipped_modules(root, pin, number):
    """Every integration module already in the layer, refreshed from the source tree."""
    _, _, _, layers, _ = load(root, pin)
    source = Path(__file__).resolve().parents[2]
    result = {}
    with tarfile.open(fileobj=BytesIO(layers[number]), mode="r:gz") as image:
        for entry in image:
            name = str(PurePosixPath(entry.name))
            if entry.isfile() and name.startswith(INTEGRATION) and name.endswith(".py"):
                path = PurePosixPath(name).relative_to(INTEGRATION)
                require(".." not in path.parts and name not in result, "unsafe node module")
                result[name] = (source / path).read_bytes()
    return result


def assemble(source, pins, binaries, output):
    common = {BIN + k: (binaries / k).read_bytes() for k in ("cloud-api-adaptor", "containerd-shim-kata-v2")}
    updates = {
        "aks-caa-oci": (2, common, {BIN + "azure-aks-ready": (binaries / "azure-aks-ready").read_bytes()}),
        "aks-installer": (0, common, {}),
        "node-image": (0, shipped_modules(source / "node-image", pins["node-image"], 0), {}),
        "encrypted-app": (None, {}, {}),
    }
    output.mkdir(mode=0o700)
    require(set(pins) == set(updates), "expected the complete node and workload set")
    result = {name: refresh(source / name, output / name, pins[name], *args) for name, args in updates.items()}
    return dict(status="PASS", images=result, oci={name: row["manifest"] for name, row in result.items()})


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "pins", "binaries", "output"):
        cli.add_argument(name, type=Path)
    cli.add_argument("--sha384", required=True, help="approved parent descriptor file digest")
    args = cli.parse_args()
    raw = args.pins.read_bytes()
    require(sha384(raw).hexdigest() == args.sha384, "wrong parent pins")
    print(json.dumps(assemble(args.source, json.loads(raw)["oci"], args.binaries, args.output), indent=2))
