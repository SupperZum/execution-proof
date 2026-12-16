"""Live Azure readiness checks for a reserved Pod. Each probe runs with its own role identity."""

from base64 import urlsafe_b64decode
from contextlib import closing
from email.utils import formatdate
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request

from aks_lifecycle import instant
from aks_observer import iso
from aks_programs import unit
from aks_readiness import caa_incarnation, controller, current_caa, fresh, gallery
from aks_scheduler import check, node_check, selected
from arm_identity import (
    ARM,
    COMPUTE_API_VERSION,
    GALLERY_VERSION_ID,
    VM_RESOURCE_ID,
    _bounded_json,
    _managed_session,
    uuid_text,
)
from caa_binding import PRIVATE_V4
from node_evidence import Endpoint, readiness


def combine(ticket, node, collector, control, signing, *, now):
    from aks_signer import KEYS

    uid = ticket["request"]["uid"]
    check(
        set(signing) == set(KEYS)
        and all(row["role"] == name and row["keys"] == sorted(KEYS[name]) for name, row in signing.items()),
        "incomplete signer authorization",
    )
    for probe in (node, collector, control, *signing.values()):
        check(
            probe["pod_uid"] == uid and fresh(probe["checked_utc"], now, 90) >= ticket["issued"],
            "different or stale readiness observation",
        )
    fields = {k: node[k] for k in ("pod_uid", "node_uid", "boot_id", "caa_readback", "vxlan_rollback")}
    fields.update(
        {k: control[k] for k in ("controller_environment", "private_transport", "collector_sender_mtls")}
    )
    return dict(
        gallery=node["gallery"],
        controller=control["controller"],
        environment=dict(
            fields,
            checked_utc=iso(now),
            collector_environment=collector["collector_environment"],
            signing={name: row["keys"] for name, row in signing.items()},
        ),
    )


def node_probe(observer, ticket, endpoint):
    api, policy = observer.api, observer.policy
    node_check(api, policy)
    uid, profile = (ticket["request"][k] for k in ("uid", "profile"))
    selected(api, policy, ticket["request"]["name"], uid)
    pins, node = policy["gallery"], policy["node"]

    def incarnation():
        pod = current_caa(api, pins, node["name"])
        caa = caa_incarnation(pod, pins, node["name"], profile)
        (container,) = [row for row in pod["spec"]["containers"] if row["name"] == "caa"]
        (status,) = [row for row in pod["status"]["containerStatuses"] if row["name"] == "caa"]
        check(
            container["readinessProbe"]["exec"]["command"] == ["/opt/onb17/bin/azure-aks-ready"]
            and [row.get("value") for row in container["env"] if row["name"] == "AZURE_SNP_OUTSIDE_IMAGE_ID"]
            == [pins["outside"]],
            "wrong CAA readiness binary or scope",
        )
        return caa, instant(status["state"]["running"]["startedAt"])

    caa, start = incarnation()
    reply = readiness(endpoint, uid, secrets.token_hex(32))
    raw = reply["probe"]
    check(
        reply["node"] == node
        and raw["uid"] == caa["uid"]
        and raw["boot_id"] == node["bootID"]
        and raw["node"] == node["name"],
        "CAA receipt belongs to another worker",
    )
    if instant(raw["started_utc"]) < max(ticket["issued"], start):
        return None
    outside = pins["outside"]
    check(
        GALLERY_VERSION_ID.fullmatch(outside.lower())
        and not outside.lower().startswith(policy["scope"].lower() + "/"),
        "wrong Gallery negative control",
    )
    doc = observer.arm.fetch(outside, {"api-version": "2025-12-03"})
    now = observer.clock()
    scope = dict(pod_uid=uid, node_uid=node["uid"], boot_id=node["bootID"])
    proof = dict(
        **scope,
        caa=caa,
        profile=profile,
        probe=raw,
        outside_exists=dict(http=200, checked_utc=iso(now), returned_id=doc["id"]),
    )
    gallery(policy["scope"], pins, proof, now, profile)
    check(incarnation() == (caa, start), "CAA changed while probing")
    return dict(**scope, checked_utc=iso(now), gallery=proof, caa_readback="PASS", vxlan_rollback="PASS")


def canary(policy, uid):
    pins, start = policy["controller"], time.time()
    identity = pins["identity"]
    rid = pins["canary"]["id"]
    check(
        VM_RESOURCE_ID.fullmatch(rid.lower())
        and rid.lower().startswith(policy["scope"].lower() + "/providers/"),
        "unapproved canary",
    )
    opener, headers = _managed_session(identity["client"])
    encoded = headers["Authorization"].split(".")[1]
    claims = json.loads(urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
    check(claims["aud"].rstrip("/") in (ARM, "https://management.core.windows.net"), "wrong ARM audience")
    caller = dict(client=claims.get("appid") or claims["azp"], object=claims["oid"], tenant=claims["tid"])
    broker = os.environ.get("ONB17_IDENTITY_SOCKET")
    if broker:
        from aks_identity_broker import exchange

        instance = exchange(broker, identity["client"], probe="instance")
    else:
        instance = _bounded_json(
            opener,
            "http://169.254.169.254/metadata/instance/compute?api-version=2021-02-01",
            {"Metadata": "true"},
            65536,
        )
    source = dict(id=instance["resourceId"], vm_id=instance["vmId"])
    reads = {}
    for name, suffix in (("vm_get", ""), ("instance_view_get", "/instanceView")):
        path = rid + suffix
        url = ARM + path + "?" + urlencode({"api-version": COMPUTE_API_VERSION})
        with opener.open(Request(url, headers=headers), timeout=8) as response:
            request_id = response.headers.get("x-ms-request-id") or response.headers.get(
                "x-ms-correlation-request-id"
            )
            reads[name] = dict(requested_id=path, http=response.status, request_id=uuid_text(request_id))
            raw = response.read((1 << 20) + 1)
            check(len(raw) <= 1 << 20, "oversized ARM canary reply")
            doc = json.loads(raw)
            if not suffix:
                target = dict(id=doc["id"], vm_id=doc["properties"]["vmId"])
                if broker:
                    ident = doc["identity"]
                    check(
                        ident["type"] == "UserAssigned" and not ident.get("principalId"),
                        "unexpected host identity",
                    )
                    attached = ident["userAssignedIdentities"]
                    check(len(attached) == 4, "unexpected host attachments")
                    attachments = {
                        uuid_text(v["clientId"]): uuid_text(v["principalId"]) for v in attached.values()
                    }
            else:
                check(doc["statuses"], "incomplete instanceView")
    now = time.time()
    proof = dict(
        scope=policy["scope"],
        pod_uid=uid,
        started_utc=iso(start),
        checked_utc=iso(now),
        controller=source,
        canary=target,
        identity=caller,
        reads=reads,
    )
    if broker:
        proof["attachments"] = attachments
    controller(policy["scope"], pins, proof, now, clients=policy.get("kubernetes_clients"))
    return proof


def private_host(host, address):
    check(
        re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]", host)
        and any(IPv4Address(address) in block for block in PRIVATE_V4)
        and {r[4][0] for r in socket.getaddrinfo(host, 443, socket.AF_INET)} == {address},
        "unexpected private DNS answer",
    )


def staging(options, client_id):
    api, account = options["api_name"], options["storage_account"]
    check(re.fullmatch("[a-z0-9]{3,24}", account), "unexpected staging account")
    host = account + ".blob.core.windows.net"
    private_host(api, options["api_ip"])
    private_host(host, options["storage_ip"])
    tls = ssl.create_default_context(cafile=options["ca"])
    with (
        socket.create_connection((options["api_ip"], 443), timeout=8) as sock,
        tls.wrap_socket(sock, server_hostname=api),
    ):
        pass
    broker = os.environ.get("ONB17_IDENTITY_SOCKET")
    if broker:
        from aks_identity_broker import exchange

        check(
            exchange(broker, client_id, probe="staging") == dict(staging=account), "different staging account"
        )
        return
    opener, auth = _managed_session(client_id, "https://storage.azure.com/")
    storage_marker(opener, auth, host)


def storage_marker(opener, auth, host):
    url = "https://" + host + "/images/preflight/transport-" + secrets.token_hex(16)
    marker = os.urandom(32)

    def request(method, status, body=None, extra=None):
        headers = {
            **auth,
            "x-ms-version": "2023-11-03",
            "x-ms-date": formatdate(usegmt=True),
            **(extra or {}),
        }
        with opener.open(Request(url, headers=headers, method=method, data=body), timeout=8) as response:
            check(response.status == status, "wrong staging status")
            return response.read(64), response.headers.get("ETag")

    _, tag = request("PUT", 201, marker, {"x-ms-blob-type": "BlockBlob", "If-None-Match": "*"})
    check(tag and tag != "*", "staging write has no ETag")
    try:
        check(request("GET", 200) == (marker, tag), "staging marker changed")
    finally:
        request("DELETE", 202, extra={"If-Match": tag})
    try:
        request("HEAD", 200)
    except HTTPError as error:
        with error:
            check(
                error.code == 404 and error.headers.get("x-ms-error-code") == "BlobNotFound",
                "ambiguous staging deletion",
            )
    else:
        raise ValueError("staging marker remains")


def controller_probe(policy, ticket, options):
    uid = ticket["request"]["uid"]
    check(
        os.access("/opt/onb17/bin/kata-azure-compute-rpc", os.X_OK)
        and os.access("/opt/onb17/integration/azure/pod_session.py", os.R_OK),
        "controller runtime unavailable",
    )
    staging(options["staging"], policy["controller"]["identity"]["client"])
    endpoint = Endpoint(Path(options["preflight_sender_tls"]))
    endpoint.context.minimum_version = ssl.TLSVersion.TLSv1_3
    private_host(endpoint.host, options["collector_ip"])
    sender = {}
    for name, expected in (("verdict", 404), ("pack", 403)):
        with closing(endpoint.connection()) as conn:
            conn.timeout = 5
            conn.request("GET", "/v1/attempts/az-preflight/" + name)
            sender[name] = conn.getresponse().status
            check(sender[name] == expected, "collector sender scope")
    proof = canary(policy, uid)
    return dict(
        pod_uid=uid,
        controller=proof,
        checked_utc=iso(time.time()),
        private_transport="PASS",
        controller_environment="PASS",
        collector_sender_mtls=sender,
    )


def collector_probe(ticket):
    for name in ("onb17-collector@accept-preflight.service", "onb17-signer-relay@collector.service"):
        check(unit("is-active", name) == "active", "collector preflight unavailable")
    return dict(pod_uid=ticket["request"]["uid"], checked_utc=iso(time.time()), collector_environment="PASS")
