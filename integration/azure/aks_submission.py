"""A stateless Scheduler submits Pod selections to the sole owner of the durable queue."""

from contextlib import closing, contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
import ssl
from threading import Thread
import time

from aks_lifecycle import instant
from aks_queue import checksum, encode
from aks_scheduler import INVALID, TRANSIENT, check, node_check, reservation, selected, verify_ticket
from aks_services import MAX_REQUEST, length
from caa_binding import digest_syntax
from tls_api import Endpoint, PrivateServer

SUBMIT = "/v1/azure/reservations"


def configuration(args, role):
    cfg = json.loads(args.inbox.read_bytes())
    check(
        checksum(cfg) == args.inbox_sha384 and cfg["role"] == role and cfg["deployment"] == args.sha384,
        "wrong submission profile",
    )
    digest_syntax(cfg["peer_der_sha256"], 64)
    return cfg


def issue(worker, request):
    policy = worker.policy
    name, uid, created = (request[k] for k in ("name", "uid", "created"))
    check(encode(request) == encode(reservation(policy, name, uid, created)), "unapproved request")
    current = worker.queue.get(uid)
    if current:
        ticket = current["ticket"]
        verify_ticket(policy, ticket, worker.now())
        check(
            ticket["request"] == request and current["phase"] not in ("retired", "expired"),
            "unrelated or closed reservation",
        )
        return ticket
    # Only the queue owner chooses issuance time. Never grant a new lease
    # from a Scheduler clock or an unverified event.
    pod = selected(worker.api, policy, name, uid)
    node_check(worker.api, policy)
    now = worker.now()
    check(
        policy["not_before"] <= created == int(instant(pod["metadata"]["creationTimestamp"])) <= now,
        "creation time changed",
    )
    return worker.queue.issue_once(request, now, min(policy["expires"], created + policy["lease_seconds"]))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        if self.path != SUBMIT:
            return self.send_error(404)
        fingerprint = sha256(self.connection.getpeercert(binary_form=True)).hexdigest()
        if fingerprint != self.server.scheduler:
            return self.send_error(403)
        try:
            size = length(self.headers, MAX_REQUEST)
            wire = self.rfile.read(size)
            request = json.loads(wire)
            check(len(wire) == size and encode(request) == wire, "ambiguous Pod submission")
            result = issue(self.server.worker, request)
            payload = encode(result)
            check(len(payload) <= MAX_REQUEST, "large submission response")
        except INVALID + (RecursionError,):
            return self.send_error(409)
        except TRANSIENT:
            return self.send_error(503)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def listener(worker, cfg):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(cfg["cert"], cfg["key"])
    context.load_verify_locations(cafile=cfg["ca"])
    context.verify_mode = ssl.CERT_REQUIRED
    host = cfg["host"]
    if host == "POD_IP":
        from aks_compact import pod_ip

        host = pod_ip()
    server = PrivateServer((host, cfg["port"]), Handler)
    server.context, server.scheduler = context, cfg["peer_der_sha256"]
    server.worker = worker
    return server


@contextmanager
def submissions(worker, args):
    if not args.inbox:
        yield None
        return
    cfg = configuration(args, "worker")
    with listener(worker, cfg) as server:
        thread = Thread(target=server.serve_forever, args=(0.2,), daemon=True)
        thread.start()
        try:
            yield thread
            check(thread.is_alive(), "submission service stopped")
        finally:
            server.shutdown()
            thread.join(5)


class RemoteQueue:
    def __init__(self, policy, cfg, clock=time.time):
        self.deployment = checksum(policy)
        self.policy = policy
        self.clock = clock
        self.peer = cfg["peer_der_sha256"]
        endpoint = Path(cfg["endpoint"])
        check(checksum(json.loads(endpoint.read_bytes())) == cfg["endpoint_sha384"], "changed submission route")
        self.endpoint = Endpoint(endpoint)
        self.endpoint.context.minimum_version = ssl.TLSVersion.TLSv1_3

    def issue_once(self, request, now, expires):
        data = encode(request)
        check(
            request["deployment"] == self.deployment and now < expires and len(data) <= MAX_REQUEST,
            "wrong request",
        )
        with closing(self.endpoint.connection()) as connection:
            connection.timeout = 15
            connection.connect()
            check(
                sha256(connection.sock.getpeercert(binary_form=True)).hexdigest() == self.peer,
                "wrong queue owner",
            )
            connection.request("POST", SUBMIT, data, {"Content-Type": "application/json"})
            response = connection.getresponse()
            check(response.status == 200, "submission deferred")
            size = length(response.headers, MAX_REQUEST)
            raw = response.read(size)
        ticket = json.loads(raw)
        check(
            size == len(raw)
            and encode(ticket) == raw
            and ticket["request"] == request
            and ticket["expires"] == expires,
            "unrelated reservation response",
        )
        verify_ticket(self.policy, ticket, int(self.clock()))
        return ticket
