"""A socket-activated, host-local interface to the preinstalled Azure job units."""

import os
import pwd
import re
import socket
import struct
import subprocess
import sys

UNIT_SOCKET = "/run/onb17-units-{role}.sock"
TARGETS = {
    "authority": ("authority",),
    "pod-issuer": ("pod-issuer",),
    "controller": ("outbox", "pod-session", "pod-controller"),
    "collector": ("collector",),
    "verifier": ("verifier",),
}
VERBS = ("start", "stop", "is-active")
STATES = ("active", "inactive", "failed", "activating", "deactivating")


def authorized(role, verb, name):
    if role not in TARGETS or verb not in VERBS:
        return False
    if role == "collector":
        if name == "onb17-collector@accept-preflight.service":
            return True
        if verb == "is-active" and name == "onb17-signer-relay@collector.service":
            return True
    target = re.fullmatch(r"onb17-([a-z-]+)@aks-[0-9a-f]{28}\.service", name)
    return target is not None and target[1] in TARGETS[role]


# systemd sandbox shared by every long-running role unit on the service VM.
HARDENED = """UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
CapabilityBoundingSet=
"""


def read_bounded(connection, limit):
    data = bytearray()
    while len(data) <= limit:
        part = connection.recv(limit + 1 - len(data))
        if not part:
            return bytes(data)
        data.extend(part)
    raise ValueError("oversized local request")


def bounded(connection, limit):
    return read_bounded(connection, limit).decode("ascii")


def peer_uid(connection):
    _, uid, _ = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    return uid


def respond(role, connection):
    """Only root-owned template names. No environment, unit properties, or commands from the role."""
    connection.settimeout(3)
    uid = peer_uid(connection)
    if role not in TARGETS or uid == 0 or pwd.getpwnam("onb17-" + role).pw_uid != uid:
        raise PermissionError("incorrect service account")
    verb, name = bounded(connection, 112).split(" ")
    if not authorized(role, verb, name):
        raise PermissionError("unauthorized unit")
    result = subprocess.run(
        ["/usr/bin/systemctl", "--no-ask-password", "--no-pager", verb, name],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,
        timeout=50,
        env={"PATH": "/usr/bin:/bin", "LANG": "C"},
    )
    if verb == "is-active" and result.returncode in (0, 3):
        state = result.stdout.strip().decode("ascii")
        if state in STATES:
            connection.sendall(state.encode("ascii"))
            return
    elif not result.returncode:
        connection.sendall(b"ok")
        return
    raise OSError("unit request incomplete")


def unit(verb, name):
    owners = [role for role in TARGETS if authorized(role, verb, name)]
    if verb not in VERBS or len(owners) != 1:
        raise ValueError("unknown job unit")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(55)
        # One socket per role. Only that role's account may connect to it.
        channel.connect(UNIT_SOCKET.format(role=owners[0]))
        channel.sendall((verb + " " + name).encode("ascii"))
        channel.shutdown(socket.SHUT_WR)
        reply = bounded(channel, 16)
    if verb == "is-active" and reply in STATES:
        return reply
    if verb == "is-active" or reply != "ok":
        raise OSError("incomplete unit response")


if __name__ == "__main__":
    if os.geteuid() != 0 or len(sys.argv) != 2:
        raise SystemExit(1)
    with socket.socket(fileno=0) as incoming:
        try:
            respond(sys.argv[1], incoming)
        except (KeyError, OSError, ValueError, subprocess.SubprocessError):
            raise SystemExit(1) from None
