"""Exercise real TLS, Ed25519 and a private test agent using synthetic Entra assertions."""

from contextlib import closing
from copy import deepcopy
from http.client import HTTPSConnection
from pathlib import Path
import socket
import subprocess
import tempfile
from threading import Thread
import time
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
import jwt

from aks_queue import encode
from aks_receipts import ReceiptSigner, SigningClient, field
import aks_relay
from aks_signer import (
    ALGORITHM,
    Boundary,
    KEYS,
    PREFIX,
    TRANSCRIPTS,
    forward,
    listener,
    parse,
    purpose,
    shared_binding,
)
from collector import DOMAIN
from test_tls_api import issue


def uid():
    return str(uuid4())


def request(key, data):
    return bytes([13]) + field(ALGORITHM + field(bytes(key))) + field(data) + bytes(4)


def sample(domain):
    name, version, first, counts = TRANSCRIPTS[domain]
    fields = [b"fixture"] * min(counts)
    fields[0] = first
    if domain == b"azure-snp-bootstrap-receipt":
        fields = [b"a" * n for n in [48, 48, 32, 32, 8]]
    elif domain == b"kbs-policy-aggregate":
        fields[12] = PREFIX + b"\x00\x01" + field(b"resource-policy-request")
    else:
        n = {
            b"tenant-intent": 6,
            b"bootstrap-challenge": 5,
            b"launch-grant": 10,
            b"preparation-admission": 17,
            b"azure-snp-key-release-authorization": 11,
        }[domain]
        fields[n] = b"az-" + b"e" * 32
    return name, PREFIX + version.to_bytes(2, "big") + field(domain) + b"".join(
        field(value) for value in fields
    )


class Signer(unittest.TestCase):
    def setUp(self):
        self.root = root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.sign = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.ca = issue(root, "ca")
        issue(root, "server", self.ca)
        self.keys = {
            k: ed25519.Ed25519PrivateKey.generate()
            for k in ("tenant", "authority", "policy", "collector", "kbs")
        }
        self.entries = {
            k: list(
                v.public_key().public_bytes(
                    serialization.Encoding.Raw, serialization.PublicFormat.Raw
                )
            )
            for k, v in self.keys.items()
        }
        self.options = opt = dict(
            address="127.0.0.1",
            port=0,
            cert=str(root / "server.crt"),
            key=str(root / "server.key"),
            client_ca=str(root / "ca.crt"),
            reader=uid(),
            audience=uid(),
            tenant=uid(),
            namespace="control",
            public_keys=self.entries,
            callers={},
        )
        self.vms = {}
        group = f"/subscriptions/{uid()}/resourcegroups/isolation"
        shared = group + "/providers/microsoft.compute/virtualmachines/services"
        self.vms[shared] = dict(
            id=shared,
            properties=dict(vmId=uid(), provisioningState="Succeeded"),
            identity=dict(type="UserAssigned", userAssignedIdentities={}),
        )
        for role in KEYS:
            cert = issue(root, role, self.ca)[0]
            row = dict(
                der_sha256=cert.fingerprint(hashes.SHA256()).hex(),
                object=uid(),
                client=uid(),
            )
            if role == "collector":
                row.update(
                    mode="federated",
                    subject="system:serviceaccount:control:proof-collector",
                )
            else:
                ident = (
                    group
                    + "/providers/microsoft.managedidentity/userassignedidentities/"
                    + role
                )
                vm = self.vms[shared]
                row.update(
                    mode="shared",
                    vm_id=vm["properties"]["vmId"],
                    resource_id=shared,
                    identity_id=ident,
                )
                vm["identity"]["userAssignedIdentities"][ident] = dict(
                    principalId=row["object"], clientId=row["client"]
                )
            opt["callers"][role] = row
        opt["shared_binding"] = shared_binding(opt["callers"])
        self.boundary = Boundary(opt, lambda token: self.sign.public_key())
        self.enterContext(
            patch(
                "aks_signer.service_vm", side_effect=lambda path, client: self.vms[path]
            )
        )
        self.row = dict(
            version=1,
            purpose="execution-proof.collector.receipt",
            attempt_id="az-" + "a" * 32,
            event_id="e" * 64,
            record_sha384="9" * 96,
            pack_sha384="8" * 96,
            trust_sha384="7" * 96,
            challenge_sha384="6" * 96,
            verdict_sha384="5" * 96,
        )

    def assertion(self, role, **extra):
        row = self.options["callers"][role]
        now = int(time.time())
        value = dict(
            iss=self.boundary.issuer,
            aud=self.boundary.audience,
            tid=self.options["tenant"],
            oid=row["object"],
            azp=row["client"],
            sub=row["object"],
            ver="2.0",
            idtyp="app",
            nbf=now - 1,
            iat=now - 1,
            exp=now + 60,
        )
        if "identity_id" in row:
            value["xms_mirid"] = row["identity_id"]
        value.update(extra)
        if value.get("xms_mirid") is None:
            value.pop("xms_mirid", None)
        return jwt.encode(value, self.sign, algorithm="RS256")

    def test_shared_denials_have_fixed_categories(self):
        role = "authority"
        row = self.options["callers"][role]
        for resource in (row["resource_id"], "/foreign", ""):
            with self.assertRaisesRegex(PermissionError, "^identity_resource$"):
                self.boundary.authenticate(
                    row["der_sha256"], self.assertion(role, xms_mirid=resource)
                )

    def test_shared_policy_requires_the_qualified_binding(self):
        for value in (None, "0" * 96):
            options = dict(self.options)
            options.pop("shared_binding")
            if value is not None:
                options["shared_binding"] = value
            with self.assertRaises(ValueError):
                Boundary(options, lambda token: None)
        other = deepcopy(self.options)
        other["callers"]["authority"]["vm_id"] = uid()
        with self.assertRaises(ValueError):
            Boundary(other, lambda token: None)

    def test_absent_resource_claim_still_requires_the_exact_live_identity(self):
        verifier = self.boundary
        for role in ("authority", "pod-issuer"):
            row = self.options["callers"][role]
            cert = row["der_sha256"]
            token = self.assertion(role, xms_mirid=None)
            self.assertEqual(verifier.authenticate(cert, token), role)
            self.assertEqual(
                verifier.authenticate(
                    cert, self.assertion(role, xms_mirid=row["identity_id"].upper())
                ),
                role,
            )
            for extra in (
                dict(oid=uid()),
                dict(azp=uid()),
                dict(scp="scope"),
                dict(xms_mirid=row["resource_id"]),
                dict(xms_mirid=""),
                dict(xms_mirid="/other"),
            ):
                claims = {"xms_mirid": None, **extra}
                with self.assertRaises(PermissionError):
                    verifier.authenticate(cert, self.assertion(role, **claims))
            vm = self.vms[row["resource_id"]]
            with (
                patch.dict(vm["properties"], vmId=uid()),
                self.assertRaises(PermissionError),
            ):
                verifier.authenticate(cert, token)
            assigned = vm["identity"]["userAssignedIdentities"]
            with patch.dict(assigned, clear=True), self.assertRaises(PermissionError):
                verifier.authenticate(cert, token)

    def test_wrong_account_or_clone_cannot_reuse_authority(self):
        for role, row in self.options["callers"].items():
            pin = row["der_sha256"]
            assertion = self.assertion(role)
            self.assertEqual(self.boundary.authenticate(pin, assertion), role)
            for extra in (
                dict(oid=uid()),
                dict(tid=uid()),
                dict(azp=uid()),
                dict(scp="delegated"),
                dict(idtyp="user"),
                dict(aud=uid()),
                dict(exp=1),
                dict(iss="different"),
            ):
                with self.assertRaises((PermissionError, jwt.PyJWTError)):
                    self.boundary.authenticate(pin, self.assertion(role, **extra))
            with self.assertRaises(PermissionError):
                self.boundary.authenticate("1" * 64, assertion)
            if role == "collector":
                continue
            with self.assertRaises(PermissionError):
                self.boundary.authenticate(
                    pin, self.assertion(role, xms_mirid="/other")
                )
            vm = self.vms[row["resource_id"]]
            mine = vm["identity"]["userAssignedIdentities"][row["identity_id"]]
            neighbour = next(
                r
                for k, r in self.options["callers"].items()
                if k not in (role, "collector")
            )
            with self.assertRaises(PermissionError):
                self.boundary.authenticate(
                    pin, self.assertion(role, xms_mirid=neighbour["identity_id"])
                )
            for target, label, value in (
                (vm["properties"], "vmId", uid()),
                (vm["identity"], "type", "SystemAssigned, UserAssigned"),
                (mine, "principalId", uid()),
                (mine, "clientId", uid()),
            ):
                with (
                    patch.dict(target, {label: value}),
                    self.assertRaises(PermissionError),
                ):
                    self.boundary.authenticate(pin, assertion)
            with (
                patch.dict(vm["identity"]["userAssignedIdentities"], clear=True),
                self.assertRaises(PermissionError),
            ):
                self.boundary.authenticate(pin, assertion)
            with (
                patch("aks_signer.service_vm", side_effect=OSError()),
                self.assertRaises(OSError),
            ):
                self.boundary.authenticate(pin, assertion)

    def test_wire_ownership_and_key_separation(self):
        messages = [sample(d) for d in TRANSCRIPTS] + [
            ("collector", DOMAIN + encode(self.row))
        ]
        for role, message in messages:
            self.assertTrue(purpose(role, message))
            body = request(self.entries[role], message)
            self.assertEqual(parse(body), (bytes(self.entries[role]), message))
            for bad in (
                body[:-1],
                body + b"\0",
                b"\x0b" + body[1:],
                body[:-1] + b"\x01",
                body[:12],
            ):
                with self.assertRaises(ValueError):
                    parse(bad)
            for foreign in self.keys.keys() - {role}:
                with self.assertRaises(ValueError):
                    purpose(foreign, message)
            for caller, names in KEYS.items():
                if role not in names:
                    with self.assertRaises(PermissionError):
                        self.boundary.authorize(caller, body)
        for caller in KEYS:
            with self.assertRaises(PermissionError):
                self.boundary.authorize(
                    caller, request(self.entries["kbs"], messages[0][1])
                )
        for kind, key in (("client", "client"), ("der_sha256", "der_sha256")):
            cfg = deepcopy(self.options)
            cfg["callers"]["authority"][kind] = cfg["callers"]["collector"][key]
            with self.assertRaises(ValueError):
                Boundary(cfg, None)

    def start(self, server):
        self.addCleanup(server.server_close)
        thread = Thread(target=server.serve_forever, args=(0.02,))
        thread.start()
        self.addCleanup(thread.join, 4)
        self.addCleanup(server.shutdown)

    def agent(self, name):
        path = self.root / (name + ".sock")
        proc = subprocess.Popen(
            ["/usr/bin/ssh-agent", "-D", "-a", str(path)],
            env={"PATH": "/usr/bin:/bin"},
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.addCleanup(proc.wait, 5)
        self.addCleanup(proc.terminate)
        until = time.monotonic() + 3
        while not path.exists():
            self.assertTrue(proc.poll() is None and time.monotonic() < until)
            time.sleep(0.01)
        private = self.keys[name].private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        )
        subprocess.run(
            ["/usr/bin/ssh-add", "-"],
            input=private,
            capture_output=True,
            timeout=3,
            check=True,
            env={"PATH": "/usr/bin:/bin", "SSH_AUTH_SOCK": str(path)},
        )

    def test_tls_and_local_agents_no_claim_on_unavailable_readback(self):
        self.agent("tenant")
        self.agent("collector")
        self.enterContext(
            patch(
                "aks_signer.forward",
                side_effect=lambda path, data: forward(self.root / path.name, data),
            )
        )
        server = listener(self.options, self.boundary)
        self.start(server)

        def loopback(address, port, **options):
            self.assertEqual((address, port), ("10.0.0.4", 4443))
            return HTTPSConnection("127.0.0.1", server.server_port, **options)

        self.enterContext(patch("aks_receipts.HTTPSConnection", side_effect=loopback))

        resource = "api://" + self.options["audience"]
        mi = Mock()
        mi.authorize.return_value = "Bearer " + self.assertion("pod-issuer")
        remote = SigningClient(
            mi,
            "10.0.0.4",
            resource,
            self.root / "ca.crt",
            self.root / "pod-issuer.crt",
            self.root / "pod-issuer.key",
        )
        _, message = sample(b"tenant-intent")
        wire = request(self.entries["tenant"], message)
        self.assertTrue(
            remote.ready("pod-issuer", {"tenant": list(self.entries["tenant"])})
        )
        with self.assertRaises(OSError):
            remote.ready("pod-issuer", {"tenant": list(self.entries["policy"])})
        with self.assertRaises(OSError):
            remote.ready("collector", {"collector": list(self.entries["collector"])})
        with (
            patch("aks_signer.forward", return_value=b"\x0c\x00\x00\x00\x02"),
            self.assertRaises(OSError),
        ):
            remote.ready("pod-issuer", {"tenant": list(self.entries["tenant"])})
        endpoint = self.root / "issuer.sock"
        self.start(
            aks_relay.listener(
                endpoint, "pod-issuer", {"tenant": self.entries["tenant"]}, remote
            )
        )

        def exchange(data):
            with closing(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)) as sock:
                sock.settimeout(5)
                sock.connect(str(endpoint))
                sock.sendall(field(data))
                with sock.makefile("rb") as stream:
                    return stream.read(int.from_bytes(stream.read(4), "big"))

        self.assertEqual(
            exchange(b"\x0b"), aks_relay.identities({"tenant": self.entries["tenant"]})
        )
        self.assertEqual(exchange(wire)[-64:], self.keys["tenant"].sign(message))
        self.assertEqual(exchange(request(self.entries["authority"], message)), b"\x05")
        with patch("aks_signer.service_vm", side_effect=OSError()):
            self.assertEqual(exchange(wire), b"\x05")
            self.assertEqual(exchange(b"\x0b"), b"\x05")
        self.assertEqual(exchange(wire)[-64:], self.keys["tenant"].sign(message))
        workload = Mock()
        workload.authorize.return_value = "Bearer " + self.assertion("collector")
        signer = ReceiptSigner(
            workload,
            "10.0.0.4",
            resource,
            self.root / "ca.crt",
            self.entries["collector"],
            self.root / "collector.crt",
            self.root / "collector.key",
        )
        data = DOMAIN + encode(self.row)
        self.assertEqual(signer.sign(data), self.keys["collector"].sign(data))
        workload.authorize.return_value = mi.authorize.return_value
        with self.assertRaises(OSError):
            signer.sign(data)
