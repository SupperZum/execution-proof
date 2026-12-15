"""Exercise the same VM archives on both sides of the installer boundary."""

import tarfile
import unittest
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from qualification import install_host
from qualification.host_payload import fixed_payload


def fixture(role):
    files = {key: (b"test", mode) for key, mode in install_host.FIXED[role]["files"].items()}
    if role == "registry":
        for i in range(6):
            data = bytes([i])
            path = "manifest-" if i < 2 else "blob-"
            files["etc/onb17-registry/" + path + "/" + sha256(data).hexdigest()] = (data, 0o400)
    return files


class Fixed(unittest.TestCase):
    def install(self, kind, files):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            package = root / "payload.tar.gz"
            fixed_payload(kind, files, package)
            for name in (
                "opt/onb17/integration/azure/aks_kbs.py",
                "opt/onb17/integration/azure/aks_signer.py",
                "var/lib/onb17-signer/collector.pub",
            ):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            with (
                tarfile.open(package) as archive,
                patch.object(install_host, "run"),
                patch.object(install_host, "place") as place,
                patch.object(
                    install_host.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=10, pw_gid=10)
                ),
            ):
                install_host.install_fixed(root, archive, kind)
                self.assertEqual({str(call.args[1]) for call in place.call_args_list}, set(files))

    def test_fixed_roles(self):
        for kind in ("signer", "registry", "kbs"):
            with self.subTest(kind=kind):
                self.install(kind, fixture(kind))

    def test_registry_rejects_changed_and_missing_objects(self):
        for change in ("missing", "changed", "extra"):
            files = fixture("registry")
            key = next(k for k in files if "blob-/" in k)
            if change == "missing":
                del files[key]
            elif change == "changed":
                files[key] = (b"wrong", 0o400)
            else:
                files["etc/onb17-registry/unlisted"] = (b"extra", 0o400)
            with self.assertRaises(ValueError):
                self.install("registry", files)
