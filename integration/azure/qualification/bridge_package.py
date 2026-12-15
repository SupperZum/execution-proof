"""Bind exactly two public TLS certificates into the prequalified AKS controller package."""

import argparse
import copy
from datetime import datetime, timezone
import gzip
from hashlib import sha384
from io import BytesIO
import json
from pathlib import Path, PurePosixPath
import sys
import tarfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aks_scheduler import check

CONTROL = "opt/onb17/acceptance/control-tls/"
LEAF = CONTROL + "server.der"
ROOT = CONTROL + "control-ca.der"


def certificates(ca, leaf, expires):
    root, target = map(x509.load_der_x509_certificate, (ca, leaf))
    for cert in (root, target):
        check(
            cert.not_valid_before_utc.timestamp()
            <= datetime.now(timezone.utc).timestamp()
            <= expires
            < cert.not_valid_after_utc.timestamp(),
            "inactive bridge certificate",
        )
    check(
        root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        and not target.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        and root.public_key() != target.public_key()
        and target.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
            x509.DNSName
        )
        == ["onb17-control"]
        and list(target.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
        == [ExtendedKeyUsageOID.SERVER_AUTH],
        "incorrect bridge identity",
    )
    root.verify_directly_issued_by(root)
    target.verify_directly_issued_by(root)
    check(
        root.fingerprint(hashes.SHA384()).hex() == sha384(ca).hexdigest()
        and target.fingerprint(hashes.SHA384()).hex() == sha384(leaf).hexdigest(),
        "ambiguous DER",
    )
    return target


def matching_key(ca, leaf, key, expires):
    cert = certificates(ca, leaf, expires)
    private = serialization.load_der_private_key(key, password=None)
    fmt = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    check(
        cert.public_key().public_bytes(*fmt) == private.public_key().public_bytes(*fmt),
        "bridge key does not match the measured server",
    )


def reissue(raw, ca, leaf, expires):
    certificates(ca, leaf, expires)
    package = BytesIO()
    changes = {ROOT: ca, LEAF: leaf}
    source = {}
    with (
        tarfile.open(fileobj=BytesIO(raw), mode="r:gz") as original,
        gzip.GzipFile(fileobj=package, filename="", mode="wb", mtime=0, compresslevel=4) as compressed,
        tarfile.open(fileobj=compressed, mode="w|") as updated,
    ):
        for info in original:
            name = info.name
            path = PurePosixPath(name)
            check(
                not path.is_absolute()
                and name == str(path)
                and ".." not in path.parts
                and (info.isdir() or info.isfile())
                and name not in source,
                "unsupported parent archive",
            )
            entry = copy.copy(info)
            data = None
            if info.isfile():
                data = changes[name] if name in changes else original.extractfile(info).read()
                entry.size = len(data)
            source[name] = (
                entry.mode,
                entry.uid,
                entry.gid,
                entry.type,
                sha384(data).digest() if data is not None else None,
            )
            updated.addfile(entry, BytesIO(data) if data is not None else None)
    result = package.getvalue()
    with tarfile.open(fileobj=BytesIO(result), mode="r:gz") as current:
        check(
            current.getnames() == list(source) and all(current.getmember(k).isfile() for k in changes),
            "incomplete bridge binding",
        )
        for entry in current:
            digest = sha384(current.extractfile(entry).read()).digest() if entry.isfile() else None
            check(
                (entry.mode, entry.uid, entry.gid, entry.type, digest) == source[entry.name],
                "unexpected archive change",
            )
        pins = dict(
            parent_sha384=sha384(raw).hexdigest(),
            controller_sha384=sha384(result).hexdigest(),
            leaf_sha384=sha384(leaf).hexdigest(),
            ca_sha384=sha384(ca).hexdigest(),
        )
        for key, path in (
            ("bridge", "bin/azure-snp-authority"),
            ("compute_attempt", "integration/azure/compute-attempt.py"),
        ):
            pins[key + "_sha384"] = source["opt/onb17/" + path][-1].hex()
    return result, pins


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("candidate", "certificates", "output"):
        cli.add_argument(name, type=Path)
    cli.add_argument("--sha384", required=True)
    cli.add_argument("--expires", type=int, required=True)
    args = cli.parse_args()
    index = (args.candidate / "candidate.json").read_bytes()
    check(sha384(index).hexdigest() == args.sha384, "unapproved candidate")
    controller = (args.candidate / "roles/controller.tar.gz").read_bytes()
    check(sha384(controller).hexdigest() == json.loads(index)["roles"]["controller"], "unapproved archive")
    package, receipt = reissue(
        controller,
        (args.certificates / "control-ca.der").read_bytes(),
        (args.certificates / "server.der").read_bytes(),
        args.expires,
    )
    with args.output.open("xb") as stream:
        stream.write(package)
    print(json.dumps(receipt))
