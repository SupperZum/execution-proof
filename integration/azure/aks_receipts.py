"""Request an Azure Collector receipt from its external, role-scoped signing service."""

from contextlib import closing
from http.client import HTTPSConnection, HTTPException
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
import ssl
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from aks_queue import checksum, encode
from aks_scheduler import check
from arm_identity import uuid_text
from caa_binding import PRIVATE_V4, digest_syntax

HASHES = ("record_sha384", "pack_sha384", "trust_sha384", "challenge_sha384", "verdict_sha384")


def validate(data):
    from collector import DOMAIN

    check(isinstance(data, bytes) and len(data) <= 4096 and data.startswith(DOMAIN), "receipt domain")
    row = json.loads(data[len(DOMAIN) :])
    check(
        set(row) == {"version", "purpose", "attempt_id", "event_id", *HASHES}
        and data == DOMAIN + encode(row)
        and type(row["version"]) is int
        and row["version"] == 1
        and row["purpose"] == "execution-proof.collector.receipt"
        and re.fullmatch("az-[0-9a-f]{32}", row["attempt_id"]),
        "invalid Azure receipt",
    )
    digest_syntax(row["event_id"], 64)
    for key in HASHES:
        digest_syntax(row[key], 96)


def field(raw):
    return len(raw).to_bytes(4, "big") + raw


class SigningClient:
    """Use an instance-scoped client certificate and an independent Entra identity."""

    def __init__(self, identity, address, resource, ca, certificate, private_key):
        self.address = str(IPv4Address(address))
        check(
            any(IPv4Address(address) in block for block in PRIVATE_V4)
            and re.fullmatch("api://[a-f0-9-]{36}", resource)
            and uuid_text(resource[6:]),
            "unapproved signing service",
        )
        self.resource = resource
        self.identity = identity
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_verify_locations(cafile=str(Path(ca)))
        self.context.load_cert_chain(certificate, private_key)

    def ready(self, role, public_keys):
        """Prove that the live, authenticated signer sees the exact role keys without signing."""
        nonce = str(uuid4())
        authorization = self.identity.authorize(self.resource)
        expected = checksum(dict(role=role, request_id=nonce, public_keys=public_keys)).encode()
        with closing(HTTPSConnection(self.address, 4443, timeout=14, context=self.context)) as conn:
            conn.connect()
            conn.request(
                "GET", "/v1/ready", headers={"Authorization": authorization, "X-ONB17-Request-ID": nonce}
            )
            response = conn.getresponse()
            if (
                response.status != 200
                or response.headers.get_all("Content-Length") != [str(len(expected))]
                or response.getheader("Transfer-Encoding")
                or response.read(97) != expected
            ):
                raise OSError("signing role unavailable")
        return True

    def send(self, body):
        authorization = self.identity.authorize(self.resource)
        with closing(HTTPSConnection(self.address, 4443, timeout=7, context=self.context)) as conn:
            conn.connect()
            conn.request(
                "POST",
                "/sign",
                body,
                {
                    "Content-Type": "application/octet-stream",
                    "Authorization": authorization,
                    "X-ONB17-Request-ID": str(uuid4()),
                },
            )
            response = conn.getresponse()
            if (
                response.status != 200
                or response.headers.get_all("Content-Length") != ["88"]
                or response.getheader("Transfer-Encoding")
            ):
                raise OSError("signing request declined")
            return response.read(89)


class ReceiptSigner(SigningClient):
    """Restrict the Collector to canonical receipt bytes and verify the reply locally."""

    def __init__(self, identity, address, resource, ca, public_key, certificate, private_key):
        super().__init__(identity, address, resource, ca, certificate, private_key)
        self.raw = bytes(public_key)
        check(len(self.raw) == 32 and any(self.raw), "invalid receipt key")
        self.public = Ed25519PublicKey.from_public_bytes(self.raw)

    def public_key(self):
        return self.public

    def sign(self, data):
        validate(data)
        algorithm = field(b"ssh-ed25519")
        body = b"\x0d" + field(algorithm + field(self.raw)) + field(data) + bytes(4)
        try:
            raw = self.send(body)
            signature = raw[-64:]
            if len(raw) != 88 or raw != b"\x0e" + field(algorithm + field(signature)):
                raise OSError("unexpected signing reply")
            self.public.verify(signature, data)
        except (OSError, HTTPException, InvalidSignature, ValueError):
            raise OSError("collector signing unavailable") from None
        return signature
