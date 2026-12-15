"""Scoped VM-side adapter between one Azure role and the private signer."""

import argparse
from http.client import HTTPException
import json
import os
from pathlib import Path
import pwd
import socket
from socketserver import StreamRequestHandler, UnixStreamServer
import struct

from cryptography.exceptions import InvalidSignature

from aks_queue import checksum
from aks_receipts import SigningClient, field
from aks_scheduler import check
from aks_signer import ALGORITHM, KEYS, LIMIT, forward, parse, purpose, verify_response
from arm_identity import _managed_session, uuid_text


class Identity:
    def __init__(self, client, resource):
        self.client = uuid_text(client)
        self.resource = resource

    def authorize(self, resource):
        check(resource == self.resource, "unknown signer audience")
        _, headers = _managed_session(self.client, resource)
        return headers["Authorization"]


def identities(keys):
    result = b"\x0c" + len(keys).to_bytes(4, "big")
    for name, raw in sorted(keys.items()):
        result += field(ALGORITHM + field(bytes(raw))) + field(name.encode("ascii"))
    return result


def verify_relay(role, public_keys):
    keys = {name: public_keys[name] for name in KEYS[role]}
    path = Path("/run/onb17-signer-relay-" + role + "/agent.sock")
    check(forward(path, b"\x0b", timeout=36) == identities(keys), "missing signing grant")


class Relay(StreamRequestHandler):
    def handle(self):
        reply = b"\x05"
        try:
            self.request.settimeout(5)
            _, uid, _ = struct.unpack("3i", self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            check(uid == os.geteuid(), "other service account")
            header = self.rfile.read(4)
            size = int.from_bytes(header, "big")
            check(len(header) == 4 and 0 < size <= LIMIT, "unbounded agent frame")
            body = self.rfile.read(size)
            check(len(body) == size, "short signing request")
            if body == b"\x0b":
                self.server.remote.ready(self.server.role, self.server.keys)
                reply = identities(self.server.keys)
            else:
                key, statement = parse(body)
                purpose(self.server.names[key], statement)
                response = self.server.remote.send(body)
                verify_response(response, key, statement)
                reply = response
        except (OSError, HTTPException, ValueError, KeyError, InvalidSignature):
            pass
        self.wfile.write(field(reply))


def listener(path, role, keys, remote):
    check(
        set(keys) == KEYS[role]
        and len({bytes(k) for k in keys.values()}) == len(keys)
        and all(len(k) == 32 and any(k) for k in keys.values()),
        "misrouted signer relay",
    )
    server = UnixStreamServer(str(path), Relay)
    server.keys, server.role = keys, role
    server.remote = remote
    server.names = {bytes(value): name for name, value in keys.items()}
    return server


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("config", type=Path)
    cli.add_argument("--sha384", required=True)
    args = cli.parse_args()
    os.umask(0o077)
    cfg = json.loads(args.config.read_bytes())
    role = cfg["role"]
    check(
        checksum(cfg) == args.sha384
        and role in KEYS
        and os.geteuid() != 0
        and pwd.getpwuid(os.geteuid()).pw_name == "onb17-" + role,
        "wrong signer relay",
    )
    folder = Path("/run/onb17-signer-relay-" + role)
    check(
        folder.resolve() == folder
        and folder.stat().st_uid == os.geteuid()
        and not folder.stat().st_mode & 0o077,
        "unexpected relay directory",
    )
    identity = Identity(cfg["client"], cfg["resource"])
    remote = SigningClient(identity, cfg["address"], cfg["resource"], cfg["ca"], cfg["cert"], cfg["key"])
    with listener(folder / "agent.sock", role, cfg["public_keys"], remote) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
