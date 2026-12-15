"""Issue short-lived, role-specific AKS TLS material into a fresh private directory."""

import argparse
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aks_config import ROLE_CERTS
from aks_coordination import service_address
from aks_queue import encode
from aks_scheduler import LABEL, check
from aks_workloads import private
from qualification.stand import verify_tls


def put(directory, name, value):
    check(name == Path(name).name and name not in ("", ".", ".."), "single file name required")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    check(directory.resolve() == directory and not directory.stat().st_mode & 0o077, "private storage required")
    with open(directory / name, "xb", opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
        stream.write(value)
        stream.flush()
        os.fsync(stream.fileno())


def fp(cert):
    return cert.fingerprint(hashes.SHA256()).hex()


def build_cert(name, until, *, issuer=None, hosts=()):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    ca = issuer is None
    begin = datetime.now(timezone.utc) - timedelta(minutes=2)
    builder = (
        x509.CertificateBuilder()
        .issuer_name(subject if ca else issuer[0].subject)
        .subject_name(subject)
        .serial_number(x509.random_serial_number())
        .public_key(key.public_key())
        .not_valid_before(begin)
        .not_valid_after(until)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=ca,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    if not ca:
        names = [x509.IPAddress(h) if isinstance(h, IPv4Address) else x509.DNSName(h) for h in hosts or (name,)]
        purpose = ExtendedKeyUsageOID.SERVER_AUTH if hosts else ExtendedKeyUsageOID.CLIENT_AUTH
        builder = (
            builder.add_extension(x509.ExtendedKeyUsage([purpose]), critical=True)
            .add_extension(x509.SubjectAlternativeName(names), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer[1].public_key()), critical=False
            )
        )
    return builder.sign(key if ca else issuer[1], hashes.SHA256()), key


def issue(directory, stem, name, ca, expires, hosts=()):
    cert, key = build_cert(name, expires, issuer=ca, hosts=hosts)
    put(directory, stem + ".crt", cert.public_bytes(serialization.Encoding.PEM))
    put(
        directory,
        stem + ".key",
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ),
    )
    return fp(cert)


def trust(directory, filename, ca):
    put(directory, filename, ca[0].public_bytes(serialization.Encoding.PEM))


def create(destination, *, control, zone, addresses, expires, system=None, signer_address=None):
    now = datetime.now(timezone.utc)
    until = datetime.fromtimestamp(expires, timezone.utc)
    check(
        destination.is_absolute()
        and destination.resolve() == destination
        and not destination.exists()
        and not destination.parent.stat().st_mode & 0o077,
        "new private credential root required",
    )
    check(
        LABEL.fullmatch(control)
        and re.fullmatch("[a-z0-9.-]{3,150}", zone)
        and all(LABEL.fullmatch(label) for label in zone.split("."))
        and now < until <= now + timedelta(hours=24),
        "invalid namespace, DNS, or validity",
    )
    check(
        set(addresses) == set(ROLE_CERTS) and len({private(ip) for ip in addresses.values()}) == len(addresses),
        "invalid service addresses",
    )
    destination.mkdir(mode=0o700)
    stand = dict(deployment=dict(addresses=addresses))
    data, jobs, queue, signer = (
        build_cert("proof-" + name, until) for name in ("services", "management", "inbox", "signer-clients")
    )
    pins = dict(ca_der_sha256=fp(data[0]), roles={})
    meta = dict(roles=pins, peers={}, signing={}, expires=expires, control=control, zone=zone)
    servers = {"collector", "verifier", "pod-issuer", "authority", "node-evidence"}
    for role, identities in ROLE_CERTS.items():
        folder = destination / role / "credentials"
        trust(folder, "ca.crt", data)
        for name in sorted(identities):
            dns = name + "." + zone
            hosts = [dns] if name in servers else []
            if name in ("collector", "verifier"):
                hosts.append(service_address(name, stand, control))
            fingerprint = issue(folder, name, dns, data, until, hosts)
            pins["roles"][name] = dict(
                der_sha256=fingerprint, dns=dns, eku="serverAuth" if hosts else "clientAuth"
            )
        verify_tls(folder, pins, identities)

    node = destination / "node-evidence"
    trust(node, "ca.crt", data)
    dns = "node-evidence." + zone
    hosts = [dns]
    if system is not None:
        from aks_node import evidence_route

        check(system != control, "shared node namespace")
        meta["system"] = system
        hosts.append(evidence_route(system))
    pins["roles"]["node-evidence"] = dict(
        der_sha256=issue(node, "server", dns, data, until, hosts), dns=dns, eku="serverAuth"
    )
    for role, label, stem, name, ca_name in (
        ("auditor", "tls", "archive-reader", "independent-reader", "archive-ca.crt"),
        ("verifier", "management", "readiness", "readiness", "node-ca.crt"),
    ):
        folder = destination / role / label
        trust(folder, ca_name, data)
        dns = name + "." + zone
        pins["roles"][name] = dict(der_sha256=issue(folder, stem, dns, data, until), dns=dns, eku="clientAuth")
    # No live role receives the offline loss or relay identity.
    for name in ("archive-recovery", "archive-relay"):
        folder = destination / "recovery" / name
        trust(folder, "ca.crt", data)
        dns = name + "." + zone
        pins["roles"][name] = dict(der_sha256=issue(folder, name, dns, data, until), dns=dns, eku="clientAuth")
    for role in (*ROLE_CERTS, "auditor"):
        folder = destination / role / ("tls" if role == "auditor" else "management")
        host = service_address(role, stand, control)
        address = IPv4Address(host) if role in ("controller", "pod-issuer", "authority") else host
        trust(folder, "worker-ca.crt", jobs)
        meta["peers"][role] = issue(folder, "server", "control-" + role, jobs, until, [address])
    for name in ("worker", "auditor"):
        folder = destination / name / "tls"
        trust(folder, "service-ca.crt", jobs)
        meta[name + "_der_sha256"] = issue(folder, "client", "client-" + name, jobs, until)
    for name in ("worker", "scheduler"):
        folder = destination / name / "tls"
        worker = name == "worker"
        trust(folder, "scheduler-ca.crt" if worker else "queue-ca.crt", queue)
        hosts = [service_address("worker", stand, control)] if worker else []
        meta["peers"][name] = issue(
            folder, "inbox" if worker else "scheduler", "queue-" + name, queue, until, hosts
        )
    trust(destination / "signer", "client-ca.crt", signer)
    if signer_address is not None:
        # The signer shares the service VM. Its endpoint is the dedicated signer
        # address, and the relays verify it against the same pinned signer CA.
        check(private(signer_address) not in {private(ip) for ip in addresses.values()}, "shared signer address")
        meta["signer_der_sha256"] = issue(
            destination / "signer", "server", "onb17-signer", signer, until, [IPv4Address(signer_address)]
        )
    for role in ("pod-issuer", "authority", "collector"):
        meta["signing"][role] = issue(
            destination / role / "management", "signing", "signing-" + role, signer, until
        )
    identities = [
        meta["worker_der_sha256"],
        meta["auditor_der_sha256"],
        *meta["signing"].values(),
        *([meta["signer_der_sha256"]] if signer_address is not None else []),
        *meta["peers"].values(),
        *(p["der_sha256"] for p in pins["roles"].values()),
    ]
    check(len(set(identities)) == len(identities), "reused TLS identity")
    put(destination, "enrollment.json", encode(meta))
    return meta


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("profile", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    enrollment = create(args.destination, **json.loads(args.profile.read_bytes()))
    print(json.dumps(enrollment))
