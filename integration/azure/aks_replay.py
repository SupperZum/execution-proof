"""Send only public appraisal inputs to the offline Azure archive container."""

import json
from pathlib import Path
import socket
import struct
import time

from aks_release import runtime_pins
from aks_scheduler import check
from azure_verifier import AzureVerifier
from collector import Rejected, Unavailable, digest, bounded

SOCKET = "/run/azure-replay/archive.sock"
SERVER_UID = 18310
INPUT_LIMITS = (512 << 10, 16 << 10, 4096, 16 << 20)


def exchange(pin, documents=()):
    check(len(pin) == 96 and len(documents) in (0, 4), "unrecognized archive request")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(90 if documents else 2)
        client.connect(SOCKET)
        _, uid, _ = struct.unpack(
            "3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        )
        if uid != SERVER_UID:
            raise Unavailable("incorrect offline verifier")
        client.sendall(b"AKSRPL01" + (b"V" if documents else b"P") + pin.encode("ascii"))
        if documents:
            for data, limit in zip(documents, INPUT_LIMITS, strict=True):
                if not 0 < len(data) <= limit:
                    raise Rejected("archive input size")
                client.sendall(len(data).to_bytes(4, "big"))
                client.sendall(data)
        client.shutdown(socket.SHUT_WR)
        with client.makefile("rb") as result:
            head = result.read(5)
            length = int.from_bytes(head[1:], "big")
            if len(head) != 5 or length > 8192:
                raise Unavailable("archive reply incomplete")
            body = result.read(length + 1)
            if len(body) == length:
                if head[0] == 1 and not body and documents:
                    raise Rejected("Azure execution proof rejected")
                if head[0] == 0 and body:
                    return body
    raise Unavailable("offline verifier did not return a verdict")


def ready(runtime, manifest, pin):
    runtime_pins(runtime, manifest, pin)
    deadline = time.monotonic() + 15
    while True:
        try:
            check(exchange(pin) == pin.encode("ascii"), "different offline runtime")
            return
        except (FileNotFoundError, ConnectionRefusedError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.2)


def check_live(pin):
    try:
        check(exchange(pin) == pin.encode("ascii"), "changed replay runtime")
    except Unavailable as error:
        raise OSError("offline verifier unavailable") from error


class ArchiveVerifier(AzureVerifier):
    def __init__(self, runtime, manifest, policy):
        super().__init__(runtime, manifest, policy)
        self.pin = digest(bounded(Path(manifest), 64 << 10))

    def _appraise(self, config, intent, expected, pack):
        try:
            return json.loads(exchange(self.pin, (config, intent, expected, pack)))
        except (ValueError, OSError) as error:
            raise Unavailable("offline verifier unavailable") from error
