"""Authorize independent TLS paths with the exact VM and Pod mount sets."""

from hashlib import sha384
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
import time
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from aks_config import ROLE_CERTS, public_pins
from aks_coordination import service_address
from aks_hosts import plan
from aks_queue import checksum, encode
from aks_workloads import build
from qualification.aks_credentials import create
from qualification.stand import verify_tls
import test_aks_config
import test_aks_hosts


class EnrollRoles(unittest.TestCase):
    def setUp(self):
        f = test_aks_config.LocalConfiguration()
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.hosts = list(test_aks_hosts.hosts(f))
        self.root, self.layout = f.root, self.hosts[0][2]
        self.stand = json.loads((self.root / "stand.json").read_bytes())
        self.target = Path(self.enterContext(tempfile.TemporaryDirectory())) / "profiles"
        self.arguments = dict(
            control=self.layout["control"],
            zone="roles.test",
            addresses=self.stand["deployment"]["addresses"],
            expires=int(time.time()) + 1800,
        )
        self.tls = create(self.target, **self.arguments)
        self.layout["coordination"]["peers"] = self.tls["peers"]
        self.layout.update({k: self.tls[k] for k in ("worker_der_sha256", "auditor_der_sha256")})
        self.stand["policy"]["tls"] = self.tls["roles"]
        (self.root / "pki-pins.json").write_bytes(encode(self.tls["roles"]))
        self.stand["autonomous"]["inputs"] = public_pins(self.root)
        raw = encode(self.stand)
        (self.root / "stand.json").write_bytes(raw)
        self.pin = sha384(raw).hexdigest()

    def test_all_private_mounts_are_disjoint(self):
        target = self.target
        opened = set()
        for path in target.rglob("*.key"):
            self.assertEqual(path.stat().st_mode & 0o077, 0)
            key = serialization.load_pem_private_key(path.read_bytes(), None)
            pem = path.with_suffix(".crt")
            cert = x509.load_pem_x509_certificate(pem.read_bytes())
            self.assertEqual(cert.public_key().public_numbers(), key.public_key().public_numbers())
            label = cert.fingerprint(hashes.SHA256()).hex()
            self.assertNotIn(label, opened)
            opened.add(label)
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_cert_chain(pem, path)
        self.assertFalse(b"PRIVATE KEY" in encode(self.tls))
        self.assertEqual(len(opened), len(self.tls["roles"]["roles"]) + 13)
        for role, names in ROLE_CERTS.items():
            verify_tls(target / role / "credentials", self.tls["roles"], names)
        for role, root, layout, host, _ in self.hosts:
            approval = checksum(dict(stand_sha384=self.pin, layout=layout, host=host, role=role))
            profile = plan(role, root, layout, host, approval)
            for sub, label in (("credentials", "private"), ("management", "management")):
                self.assertEqual({p.name for p in (target / role / sub).iterdir()}, set(profile[label]))
        pin = checksum(dict(stand_sha384=self.pin, layout=self.layout))
        objects = build(self.root, self.layout, pin)["items"]
        for resource in objects:
            if resource["kind"] != "Deployment":
                continue
            for volume in resource["spec"]["template"]["spec"]["volumes"]:
                if "secret" not in volume:
                    continue
                secret = volume["secret"]
                role = resource["metadata"]["name"].removeprefix("proof-")
                suffix = secret["secretName"].removeprefix("proof-" + role + "-")
                self.assertEqual(
                    {entry["key"] for entry in secret["items"]},
                    {p.name for p in (target / role / suffix).iterdir()},
                )

    def test_names_and_isolated_roots(self):
        for role, identity in self.tls["peers"].items():
            if role == "scheduler":
                continue
            service = role in ("worker", "auditor", "collector", "verifier")
            folder = self.target / role / ("tls" if role in ("worker", "auditor") else "management")
            cert = folder / ("inbox.crt" if role == "worker" else "server.crt")
            address = service_address(role, self.stand, self.layout["control"])
            flag = "-verify_hostname" if service else "-verify_ip"
            ca = self.target / (
                "scheduler/tls/queue-ca.crt" if role == "worker" else "worker/tls/service-ca.crt"
            )
            self.assertEqual(
                x509.load_pem_x509_certificate(cert.read_bytes()).fingerprint(hashes.SHA256()).hex(), identity
            )
            subprocess.run(
                ["openssl", "verify", "-purpose", "sslserver", flag, address, "-CAfile", ca, cert],
                stdout=subprocess.DEVNULL,
                check=True,
            )
        cert = self.target / "collector/credentials/collector.crt"
        for ca, ok in (("auditor/tls/archive-ca.crt", True), ("signer/client-ca.crt", False)):
            r = subprocess.run(
                [
                    "openssl",
                    "verify",
                    "-verify_hostname",
                    "proof-collector.control.svc",
                    "-CAfile",
                    self.target / ca,
                    cert,
                ],
                capture_output=True,
            )
            self.assertEqual(r.returncode == 0, ok)

    def test_reject_reuse_or_expiry(self):
        with self.assertRaises(ValueError):
            create(self.target, **self.arguments)
        with self.assertRaises(ValueError):
            create(self.target.parent / "expired", **dict(self.arguments, expires=int(time.time()) - 1))
        left = self.target / "authority/credentials"
        (left / "authority.key").write_bytes(
            (self.target / "pod-issuer/credentials/pod-issuer.key").read_bytes()
        )
        with self.assertRaises(ValueError):
            verify_tls(left, self.tls["roles"], ROLE_CERTS["authority"])
