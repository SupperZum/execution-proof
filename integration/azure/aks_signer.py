"""Azure signing boundary for measured AKS roles with separately enrolled keys."""

import argparse
from contextlib import closing
from hashlib import sha256
from http.server import BaseHTTPRequestHandler
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
import socket
import ssl
import sys
from urllib.parse import urlencode

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import jwt

from aks_queue import checksum
from aks_receipts import field, validate as validate_receipt
from aks_scheduler import check, report
from arm_identity import (
    ARM,
    COMPUTE_API_VERSION,
    VM_RESOURCE_ID,
    _bounded_json,
    _managed_session,
    uuid_text,
)
from caa_binding import PRIVATE_V4, digest_syntax

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))
from azure_verifier import PROFILE
from tls_api import PrivateServer

KEYS = {
    "pod-issuer": {"tenant"},
    "authority": {"authority", "policy"},
    "collector": {"collector"},
}
LIMIT = (1 << 20) + 64
ALGORITHM = field(b"ssh-ed25519")
PREFIX = b"QLAD-EXEC-PROOF\0"
# Domain, transcript version, first field and allowed number of frames.
TRANSCRIPTS = {
    b"tenant-intent": ("tenant", 2, b"qlad.execution-proof.tenant-intent.v2", {14}),
    b"bootstrap-challenge": (
        "authority",
        2,
        b"qlad.execution-proof.bootstrap-challenge.v2",
        {13},
    ),
    b"launch-grant": ("authority", 3, b"qlad.execution-proof.launch.v3", {20}),
    b"preparation-admission": (
        "authority",
        1,
        b"qlad.execution-proof.preparation-admission.v1",
        {27},
    ),
    b"kbs-policy-aggregate": (
        "policy",
        1,
        b"qlad.execution-proof.kbs-policy-aggregate.v1",
        {21, 22, 23},
    ),
    b"azure-snp-key-release-authorization": ("authority", 1, PROFILE.encode(), {21}),
    b"azure-snp-bootstrap-receipt": ("authority", 1, None, {5}),
}


def split(raw):
    check(len(raw) >= 4, "missing frame length")
    n = int.from_bytes(raw[:4], "big")
    check(0 < n <= len(raw) - 4, "bad frame length")
    return raw[4 : 4 + n], raw[4 + n :]


def parse(body):
    check(64 < len(body) <= LIMIT and body[0] == 13, "expected Ed25519 signing request")
    public, tail = split(body[1:])
    message, flags = split(tail)
    key, rest = split(public[len(ALGORITHM) :])
    check(
        public.startswith(ALGORITHM)
        and len(key) == 32
        and any(key)
        and not rest
        and flags == bytes(4),
        "changed algorithm, key or flags",
    )
    return key, message


def purpose(role, message):
    """Restrict each agent to the exact transcript family used by the Azure binaries."""
    if role == "collector":
        validate_receipt(message)
        return "collector"
    check(
        message.startswith(PREFIX) and len(message) > len(PREFIX) + 6,
        "not a proof transcript",
    )
    data = message[len(PREFIX) :]
    domain, tail = split(data[2:])
    check(domain in TRANSCRIPTS, "unsupported signature domain")
    name, version, first, counts = TRANSCRIPTS[domain]
    check(
        role == name and data[:2] == version.to_bytes(2, "big"),
        "wrong signing role or version",
    )
    fields = []
    while tail:
        check(len(fields) < max(counts), "extra transcript fields")
        value, tail = split(tail)
        fields.append(value)
    check(
        len(fields) in counts and (first is None or first == fields[0]),
        "invalid transcript structure",
    )
    if domain == b"azure-snp-bootstrap-receipt":
        check(
            list(map(len, fields)) == [48, 48, 32, 32, 8], "invalid bootstrap receipt"
        )
    elif domain == b"kbs-policy-aggregate":
        check(
            fields[12].startswith(
                PREFIX + b"\x00\x01" + field(b"resource-policy-request")
            ),
            "unexpected nested policy transcript",
        )
    else:
        position = {
            b"tenant-intent": 6,
            b"bootstrap-challenge": 5,
            b"launch-grant": 10,
            b"preparation-admission": 17,
            b"azure-snp-key-release-authorization": 11,
        }[domain]
        check(
            re.fullmatch(b"az-[a-f0-9]{32}", fields[position]), "unauthorized attempt"
        )
    return domain.decode("ascii")


def verify_response(body, key, message):
    signature = body[-64:]
    check(
        len(body) == 88 and body == b"\x0e" + field(ALGORITHM + field(signature)),
        "invalid agent response",
    )
    Ed25519PublicKey.from_public_bytes(key).verify(signature, message)


def forward(path, body, *, timeout=4):
    with closing(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)) as client:
        client.settimeout(timeout)
        client.connect(str(path))
        client.sendall(field(body))
        with client.makefile("rb") as stream:
            header = stream.read(4)
            length = int.from_bytes(header, "big")
            check(
                len(header) == 4
                and (0 < length <= 4096 if body == b"\x0b" else length == 88),
                "invalid agent response length",
            )
            response = stream.read(length)
            check(len(response) == length, "truncated agent response")
            return response


USER_IDENTITY = re.compile(
    r"/subscriptions/[0-9a-f-]{36}/resourcegroups/[a-z0-9_.-]+"
    r"/providers/microsoft\.managedidentity/userassignedidentities/[a-z0-9_.-]+"
)


def service_vm(resource, reader):
    opener, headers = _managed_session(reader)
    url = ARM + resource + "?" + urlencode({"api-version": COMPUTE_API_VERSION})
    return _bounded_json(opener, url, headers, 1 << 20)


class CallerDenied(PermissionError):
    """Only fixed failure categories may reach the service journal."""


def shared_binding(callers):
    fields = ("resource_id", "vm_id", "identity_id", "client", "object")
    rows = {
        role: {key: row[key].lower() for key in fields}
        for role, row in callers.items()
        if row["mode"] == "shared"
    }
    check(
        set(rows) == {"authority", "pod-issuer"}
        and len({(r["resource_id"], r["vm_id"]) for r in rows.values()}) == 1
        and len({r["identity_id"] for r in rows.values()}) == 2,
        "incomplete ARM binding",
    )
    return checksum(rows)


class Boundary:
    """Authorize before selecting a socket. The KBS proof key has no signing route."""

    def __init__(self, configuration, signing_key):
        self.tenant = uuid_text(configuration["tenant"])
        self.audience = uuid_text(configuration["audience"])
        self.reader = uuid_text(configuration["reader"])
        self.issuer = "https://login.microsoftonline.com/" + self.tenant + "/v2.0"
        self.signing_key = signing_key
        self.peers = {}
        self.keys = {
            name: bytes(value) for name, value in configuration["public_keys"].items()
        }
        check(
            set(self.keys) == {"tenant", "authority", "policy", "collector", "kbs"}
            and len(set(self.keys.values())) == 5
            and all(len(key) == 32 and any(key) for key in self.keys.values()),
            "missing or overlapping signing keys",
        )
        used = {self.reader, self.audience}
        check(set(configuration["callers"]) == set(KEYS), "incomplete signer policy")
        for role, row in configuration["callers"].items():
            fingerprint = digest_syntax(row["der_sha256"], 64)
            pair = {uuid_text(row[k]) for k in ("object", "client")}
            check(
                fingerprint not in self.peers
                and len(pair) == 2
                and pair.isdisjoint(used),
                "duplicate signer identity",
            )
            used.update(pair)
            if row["mode"] in ("vm", "shared"):
                vm = VM_RESOURCE_ID.fullmatch(row["resource_id"].lower())
                check(
                    vm and uuid_text(vm["subscription"]) and uuid_text(row["vm_id"]),
                    "invalid service host",
                )
                if row["mode"] == "shared":
                    prefix = row["resource_id"].lower().split("/providers/")[0]
                    check(
                        USER_IDENTITY.fullmatch(row["identity_id"].lower())
                        and row["identity_id"]
                        .lower()
                        .startswith(prefix + "/providers/"),
                        "invalid shared host identity",
                    )
            else:
                check(
                    role == "collector"
                    and row["mode"] == "federated"
                    and row["subject"]
                    == "system:serviceaccount:"
                    + configuration["namespace"]
                    + ":proof-collector",
                    "unsupported federated signing role",
                )
            self.peers[fingerprint] = (role, row)

        # Deployment qualified the shared-host identities in ARM before this
        # pinned policy was written: no federated credentials and attached only
        # to the enrolled service VM. The pin names exactly those rows.
        check(
            configuration.get("shared_binding")
            == shared_binding(configuration["callers"]),
            "unqualified shared identity binding",
        )

    def authenticate(self, fingerprint, token):
        if fingerprint not in self.peers:
            raise CallerDenied("client_certificate")
        role, row = self.peers[fingerprint]
        claims = jwt.decode(
            token,
            self.signing_key(token),
            algorithms=["RS256"],
            issuer=self.issuer,
            audience=self.audience,
            options={
                "require": [
                    "iss",
                    "aud",
                    "tid",
                    "oid",
                    "azp",
                    "sub",
                    "nbf",
                    "iat",
                    "exp",
                    "ver",
                    "idtyp",
                ],
                "strict_aud": True,
            },
        )
        if (
            claims["aud"] != self.audience
            or claims["iss"] != self.issuer
            or claims["tid"] != self.tenant
            or claims["ver"] != "2.0"
            or claims["idtyp"] != "app"
            or "scp" in claims
            or claims["oid"] != row["object"]
            or claims["azp"] != row["client"]
        ):
            raise CallerDenied("principal")
        if row["mode"] == "vm":
            resource = row["resource_id"].lower()
            if "xms_mirid" in claims and claims["xms_mirid"].lower() != resource:
                raise CallerDenied("identity_resource")
            vm = service_vm(resource, self.reader)
            identity = vm["identity"]
            if not (
                vm["id"].lower() == resource
                and uuid_text(vm["properties"]["vmId"]) == row["vm_id"]
                and vm["properties"]["provisioningState"] == "Succeeded"
                and identity["type"] == "SystemAssigned"
                and identity["principalId"] == row["object"]
                and identity["tenantId"] == self.tenant
            ):
                raise CallerDenied("vm_binding")
        elif row["mode"] == "shared":
            # Shared service VM: the token must come from this role's own
            # user-assigned identity, still attached to the same VM incarnation.
            resource = row["resource_id"].lower()
            mine = row["identity_id"].lower()
            # Entra v2 app tokens for these identities omit xms_mirid. The
            # signed tid/oid/azp name the identity; the qualified binding and
            # the fresh ARM read below tie it to this VM. A present claim must
            # still name this role's own identity.
            if "xms_mirid" in claims:
                claim = claims["xms_mirid"]
                if not isinstance(claim, str) or claim.lower() != mine:
                    raise CallerDenied("identity_resource")
            vm = service_vm(resource, self.reader)
            identity = vm["identity"]
            attached = {
                k.lower(): v
                for k, v in identity.get("userAssignedIdentities", {}).items()
            }
            if vm["id"].lower() != resource or uuid_text(vm["properties"]["vmId"]) != row["vm_id"]:
                raise CallerDenied("vm_incarnation")
            if vm["properties"]["provisioningState"] != "Succeeded":
                raise CallerDenied("vm_provisioning")
            if identity["type"] != "UserAssigned" or mine not in attached:
                raise CallerDenied("vm_attachment")
            if attached[mine].get("principalId") != row["object"] or attached[mine].get("clientId") != row["client"]:
                raise CallerDenied("vm_principal")
        return role

    def inventory(self, role, nonce):
        keys = {}
        for name in sorted(KEYS[role]):
            data = forward(Path("/run/onb17-signer") / (name + ".sock"), b"\x0b")
            check(data[:5] == b"\x0c\x00\x00\x00\x01", "expected one signer identity")
            key, comment = split(data[5:])
            check(
                key == ALGORITHM + field(self.keys[name])
                and len(comment) >= 4
                and int.from_bytes(comment[:4], "big") == len(comment) - 4,
                "different signing agent",
            )
            keys[name] = list(self.keys[name])
        return checksum(dict(role=role, request_id=nonce, public_keys=keys)).encode()

    def authorize(self, role, body):
        public, message = parse(body)
        names = [name for name in KEYS[role] if self.keys[name] == public]
        if len(names) != 1:
            raise PermissionError("unapproved signing key")
        (name,) = names
        domain = purpose(name, message)
        response = forward(Path("/run/onb17-signer") / (name + ".sock"), body)
        verify_response(response, public, message)
        return name, domain, response


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def single(self, name):
        values = self.headers.get_all(name, [])
        check(len(values) == 1, "missing or duplicate header")
        return values[0]

    def do_POST(self):
        self.process(False)

    def do_GET(self):
        self.process(True)

    def process(self, readiness):
        status, reply = 400, b""
        denial = None
        rid = role = key = domain = commitment = None
        try:
            check(
                not self.headers.get_all("Transfer-Encoding")
                and (
                    self.path == "/v1/ready"
                    and self.headers.get_all("Content-Length") in (None, ["0"])
                    if readiness
                    else self.path == "/sign"
                    and self.single("Content-Type") == "application/octet-stream"
                ),
                "unknown signing request",
            )
            rid = uuid_text(self.single("X-ONB17-Request-ID"))
            if not readiness:
                raw_size = self.single("Content-Length")
                check(
                    re.fullmatch("[1-9][0-9]{0,6}", raw_size)
                    and int(raw_size) <= LIMIT,
                    "invalid signing body",
                )
            bearer = self.single("Authorization")
            if not bearer.startswith("Bearer ") or not 7 < len(bearer) <= 16384:
                raise jwt.InvalidTokenError()
            peer = sha256(self.connection.getpeercert(binary_form=True)).hexdigest()
            role = self.server.boundary.authenticate(peer, bearer[7:])
            if readiness:
                reply = self.server.boundary.inventory(role, rid)
            else:
                body = self.rfile.read(int(raw_size))
                check(len(body) == int(raw_size), "truncated signing request")
                commitment = sha256(body).hexdigest()
                key, domain, reply = self.server.boundary.authorize(role, body)
            status = 200
        except jwt.PyJWTError:
            status = 401
        except CallerDenied as error:
            status = 403
            denial = str(error)
        except PermissionError:
            status = 403
        except (InvalidSignature, OSError):
            status = 503
        except (KeyError, TypeError, AttributeError, ValueError, RecursionError):
            status = 400
        report(
            "signer_readiness" if readiness else "signing_request",
            request_id=rid,
            role=role,
            key=key,
            domain=domain,
            result=status,
            denial=denial,
            request_sha256=commitment,
        )
        self.send_response(status)
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)


def listener(config, boundary):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_verify_locations(cafile=config["client_ca"])
    context.load_cert_chain(config["cert"], config["key"])
    context.verify_mode = ssl.CERT_REQUIRED
    server = PrivateServer((config["address"], config["port"]), Handler)
    server.context, server.boundary = context, boundary
    return server


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("config", type=Path)
    cli.add_argument("--sha384", required=True)
    args = cli.parse_args()
    cfg = json.loads(args.config.read_bytes())
    check(
        checksum(cfg) == args.sha384
        and any(IPv4Address(cfg["address"]) in block for block in PRIVATE_V4)
        and cfg["port"] == 4443,
        "unapproved signer endpoint or policy",
    )
    tenant = uuid_text(cfg["tenant"])
    client = jwt.PyJWKClient(
        "https://login.microsoftonline.com/" + tenant + "/discovery/v2.0/keys",
        timeout=3,
    )
    boundary = Boundary(cfg, lambda token: client.get_signing_key_from_jwt(token).key)
    with listener(cfg, boundary) as server:
        report("signer_ready", deployment=args.sha384)
        server.serve_forever()


if __name__ == "__main__":
    main()
