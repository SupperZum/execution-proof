"""Private job RPC for Azure qualification, per-job services and retirement."""

from contextlib import closing
from hashlib import sha256
from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
from cryptography.exceptions import InvalidSignature
import re
import ssl
import sys
import time
from urllib.error import HTTPError

from aks_api import ApiError
from aks_lifecycle import allocation
from aks_queue import checksum, encode
from aks_scheduler import guest_scope, INVALID, TRANSIENT, check, policy_check, report, verify_ticket

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))
from tls_api import Endpoint, PrivateServer

ROLES = ("collector", "pod-issuer", "authority", "verifier", "controller")
SIGNERS = ("authority", "pod-issuer", "collector")
ROUTES = {
    "ready": "verifier",
    "ready-controller": "controller",
    "ready-collector": "collector",
    "observe": "verifier",
    "witness": "auditor",
    "retirement": "auditor",
    "withdraw": "controller",
    "expire": "controller",
    "activate": "controller",
    "session": "controller",
}
FIELDS = {
    "ready": set(),
    "ready-controller": set(),
    "ready-collector": set(),
    "observe": {"sandbox"},
    "witness": {"sandbox"},
    "activate": {"arm"},
    "session": {"arm"},
    "retirement": {"arm"},
    "withdraw": set(),
    "expire": {"arm"},
}
for role_name in ROLES:
    ROUTES["prepare-" + role_name] = ROUTES["finish-" + role_name] = role_name
    FIELDS["prepare-" + role_name] = {"arm"}
    FIELDS["finish-" + role_name] = {"arm", "retirement_sha384"}
for role_name in SIGNERS:
    ROUTES["signer-" + role_name] = role_name
    FIELDS["signer-" + role_name] = set()
READBACK_ROLES = ("controller", "pod-issuer", "verifier")
READBACK = {"read-" + role: role for role in READBACK_ROLES}
for readback, role_name in READBACK.items():
    ROUTES[readback] = role_name
    FIELDS[readback] = set()
ARM_FIELDS = {
    "disk",
    "nic",
    "observed_at",
    "pod_uid",
    "private_ip",
    "region",
    "resource_id",
    "sandbox",
    "state",
    "stop_epoch",
    "vm_id",
}
PREFIX = "/v1/azure/launch/"
MAX_REQUEST = 16 << 10
MAX_RESPONSE = 512 << 10


def request_body(action, ticket, fields):
    check(set(fields) == FIELDS[action], "wrong service request")
    if "arm" in fields:
        check(set(fields["arm"]) == ARM_FIELDS, "unexpected ARM observation")
    if "sandbox" in fields:
        check(re.fullmatch("[0-9a-f]{64}", fields["sandbox"]), "sandbox")
    if "retirement_sha384" in fields:
        check(re.fullmatch("[0-9a-f]{96}", fields["retirement_sha384"]), "retirement pin")
    return dict(action=action, ticket=ticket, fields=fields)


def length(headers, limit):
    lengths = headers.get_all("Content-Length", [])
    check(
        len(lengths) == 1
        and not headers.get("Transfer-Encoding")
        and re.fullmatch("[0-9]{1,8}", lengths[0])
        and 0 < int(lengths[0]) <= limit,
        "unbounded service message",
    )
    return int(lengths[0])


class Services:
    def __init__(self, config, *, reader=False):
        routes = json.loads(Path(config).read_bytes())
        check(set(routes) == (set(READBACK_ROLES) if reader else set(ROUTES.values())), "job service roles")
        self.reader = reader
        self.clients = {}
        self.pins = {}
        for role, row in routes.items():
            endpoint = Endpoint(Path(row["tls"]))
            endpoint.context.minimum_version = ssl.TLSVersion.TLSv1_3
            self.clients[role] = endpoint
            self.pins[role] = row["server_der_sha256"]
        check(
            len(set(self.pins.values())) == len(routes)
            and len({(e.host, e.port) for e in self.clients.values()}) == len(routes),
            "colliding job service identities",
        )

    def call(self, action, ticket, **fields):
        check((action in READBACK) == self.reader, "route outside caller scope")
        if action == "ready":
            from aks_preflight import combine

            replies = []
            for target in ("ready", "ready-collector", "ready-controller"):
                reply = self._call(target, ticket, fields)
                if reply is None:
                    return None
                replies.append(reply)
            signing = {}
            for role in SIGNERS:
                result = self._call("signer-" + role, ticket, fields)
                if result is None:
                    return None
                signing[role] = result
            return combine(ticket, *replies, signing, now=time.time())
        if action in ("prepare", "finish"):
            packages = {}
            # Drain the sender before shutting down any of its dependencies.
            order = ROLES if action == "prepare" else reversed(ROLES)
            for role in order:
                result = self._call(action + "-" + role, ticket, fields)
                if result is None:
                    return None
                check(
                    result["role"] == role
                    and result["job"] == ticket["job"]
                    and result["profile_sha384"] == ticket["request"]["profile_sha384"],
                    "role receipt",
                )
                packages[role] = result["package_sha384"]
            return dict(packages=packages, profile_sha384=ticket["request"]["profile_sha384"])
        return self._call(action, ticket, fields)

    def _call(self, action, ticket, fields):
        role = ROUTES[action]
        body = request_body(action, ticket, fields)
        data = encode(body)
        check(len(data) <= MAX_REQUEST, "oversized service request")
        with closing(self.clients[role].connection()) as conn:
            conn.timeout = 180 if action == "activate" else 90
            conn.connect()
            check(
                sha256(conn.sock.getpeercert(binary_form=True)).hexdigest() == self.pins[role],
                "wrong job service certificate",
            )
            conn.request("POST", PREFIX + action, data, {"Content-Type": "application/json"})
            response = conn.getresponse()
            if response.status not in (200, 202):
                # Record only the configured route and status, never the ticket or response.
                report("service_refused", action=action, role=role, http=response.status)
                raise ValueError("job service unavailable")
            size = length(response.headers, MAX_RESPONSE)
            wire = response.read(size)
            check(len(wire) == size, "truncated service reply")
            result = json.loads(wire)
            check(
                set(result) == {"request_sha384", "result"}
                and result["request_sha384"] == checksum(body)
                and (result["result"] is None) == (response.status == 202),
                "unbound service reply",
            )
            return result["result"]


def report_failure(action, role, error):
    """Log a bounded category for authenticated RPCs without exception text or request data."""
    if isinstance(error, (ApiError, HTTPError)):
        category = "kubernetes" if isinstance(error, ApiError) else "upstream_http"
        code = error.code
        if type(code) is int and 400 <= code <= 599:
            return report("service_failure", action=action, role=role, error=category, http=code)
    elif isinstance(error, TimeoutError):
        category = "timeout"
    elif isinstance(error, TRANSIENT):
        category = "unavailable"
    else:
        category = "validation"
    report("service_failure", action=action, role=role, error=category)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        fingerprint = sha256(self.connection.getpeercert(binary_form=True)).hexdigest()
        action = self.path.removeprefix(PREFIX)
        if self.path != PREFIX + action or ROUTES.get(action) != self.server.role:
            return self.send_error(404)
        if fingerprint != (self.server.reader if action in READBACK else self.server.worker):
            return self.send_error(403)
        try:
            size = length(self.headers, MAX_REQUEST)
            wire = self.rfile.read(size)
            body = json.loads(wire)
            check(
                len(wire) == size and wire == encode(request_body(action, body["ticket"], body["fields"])),
                "invalid job request",
            )
            pin = checksum(body)
            ticket, fields, policy = body["ticket"], body["fields"], self.server.policy
            closing_job = (
                action in READBACK
                or action
                in (
                    "session",
                    "retirement",
                    "observe",
                    "witness",
                    "withdraw",
                    "expire",
                )
                or action.startswith("finish-")
            )
            verify_ticket(policy, ticket, int(time.time()), allow_closed=closing_job)
            if "arm" in fields:
                request = ticket["request"]
                arm = fields["arm"]
                allocation(guest_scope(policy), request["name"], request["uid"], arm["sandbox"], arm)
                check(
                    arm["region"].lower() == policy["gallery"]["region"].lower()
                    and arm["stop_epoch"] == ticket["expires"],
                    "different Azure region or lease",
                )
            result = self.server.handle_job(action, body["ticket"], **body["fields"])
            data = encode({"request_sha384": pin, "result": result})
            check(len(data) <= MAX_RESPONSE, "oversized job reply")
        except INVALID + (InvalidSignature,) as error:
            report_failure(action, self.server.role, error)
            return self.send_error(409)
        except TRANSIENT as error:
            report_failure(action, self.server.role, error)
            return self.send_error(503)
        self.send_response(202 if result is None else 200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def server(options, policy, handle_job):
    policy_check(policy, options["deployment"])
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(options["cert"], options["key"])
    context.load_verify_locations(cafile=options["client_ca"])
    context.verify_mode = ssl.CERT_REQUIRED
    check(
        options["role"] in ROUTES.values()
        and re.fullmatch("[0-9a-f]{64}", options["worker_der_sha256"])
        and re.fullmatch("[0-9a-f]{96}", options["deployment"]),
        "service pins",
    )
    reader = options.get("auditor_der_sha256")
    check(
        reader is None
        or (
            options["role"] in READBACK_ROLES
            and re.fullmatch("[0-9a-f]{64}", reader)
            and reader != options["worker_der_sha256"]
        ),
        "overlapping worker and auditor identities",
    )
    listener = PrivateServer((options["host"], options["port"]), Handler)
    listener.reader = reader
    listener.context, listener.worker = context, options["worker_der_sha256"]
    listener.role, listener.policy = options["role"], policy
    listener.handle_job = handle_job
    return listener
