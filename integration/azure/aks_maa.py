"""Scope the encrypted MAA tunnel to the lifetime and peer of one confirmed AKS session."""

from contextlib import contextmanager
from ipaddress import IPv4Address
from pathlib import Path
import re
import select
import subprocess
import sys
import time

from caa_binding import PRIVATE_V4
from control import child, require


def command(pod, hardware, bridge, now):
    source, port = bridge["listen"].rsplit(":", 1)
    local, peer = IPv4Address(source), IPv4Address(bridge["peer"])
    initial = pod["initial_observation"]
    issuer = hardware["maa"]["issuer"]
    stop = initial["stop_epoch"]
    require(
        re.fullmatch("aks-[a-f0-9]{28}", pod["job_id"])
        and all(any(address in network for network in PRIVATE_V4) for address in (local, peer))
        and local != peer
        and port == "15151"
        and str(peer) == initial["private_ip"]
        and initial["pod_uid"] == pod["selection"]["uid"]
        and initial["sandbox"] == pod["selection"]["sandbox_id"]
        and initial["state"] == "Succeeded"
        and all(initial[key].lower() == hardware["vm"][key].lower() for key in ("resource_id", "vm_id"))
        and type(stop) is int
        and 0 < stop - now <= 600
        and re.fullmatch(r"https://(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+attest\.azure\.net", issuer),
        "unbound attestation route",
    )
    return [
        sys.executable,
        "-EB",
        str(Path(__file__).with_name("maa-connect-proxy.py")),
        "--bind",
        str(local),
        "--peer",
        str(peer),
        "--issuer",
        issuer,
        "--stop-epoch",
        str(stop),
    ]


@contextmanager
def relay(pod, hardware, bridge):
    args = command(pod, hardware, bridge, time.time())
    with (
        child(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"PATH": "/usr/bin:/bin"},
        ) as proxy,
        proxy.stdout as stream,
    ):
        if (
            not select.select([stream], [], [], 5)[0]
            or stream.readline(32) != b"MAA_READY\n"
            or proxy.poll() is not None
        ):
            raise OSError("attestation listener unavailable")
        yield
