"""Exercise the MAA lease and the CONNECT peer and origin restrictions without Azure."""

import asyncio
from importlib import import_module
from unittest.mock import AsyncMock, Mock, patch
import unittest
import time

from aks_maa import command, relay

proxy = import_module("maa-connect-proxy")


def inputs(now):
    vm = dict(resource_id="/subscriptions/fixture/vm", vm_id="a")
    arm = dict(
        **vm,
        pod_uid="uid",
        sandbox="d" * 64,
        state="Succeeded",
        stop_epoch=int(now) + 120,
        private_ip="10.42.0.2",
    )
    pod = dict(
        job_id="aks-" + "c" * 28,
        selection=dict(uid=arm["pod_uid"], sandbox_id=arm["sandbox"]),
        initial_observation=arm,
    )
    return (
        pod,
        dict(vm=vm, maa=dict(issuer="https://test.eus.attest.azure.net")),
        dict(listen="10.42.0.1:15151", peer=arm["private_ip"]),
    )


class Route(unittest.TestCase):
    def test_scope(self):
        pod, hardware, bridge = inputs(100)
        args = command(pod, hardware, bridge, 101)
        self.assertEqual(
            args[-8:],
            [
                "--bind",
                "10.42.0.1",
                "--peer",
                "10.42.0.2",
                "--issuer",
                hardware["maa"]["issuer"],
                "--stop-epoch",
                "220",
            ],
        )
        for key, value in (
            ("private_ip", "10.0.0.5"),
            ("vm_id", "b"),
            ("sandbox", "x"),
            ("stop_epoch", 100),
            ("pod_uid", "other"),
            ("state", "Pending"),
        ):
            with patch.dict(pod["initial_observation"], {key: value}), self.assertRaises(RuntimeError):
                command(pod, hardware, bridge, 101)
        for issuer in (
            "http://test.eus.attest.azure.net",
            "https://test.eus.attest.azure.net.other",
            "https://elsewhere",
        ):
            with patch.dict(hardware["maa"], issuer=issuer), self.assertRaises(RuntimeError):
                command(pod, hardware, bridge, 101)
        with patch.dict(bridge, listen="127.0.0.1:15151"), self.assertRaises(RuntimeError):
            command(pod, hardware, bridge, 101)

    def test_bind_failure_prevents_session(self):
        with patch("aks_maa.command", return_value=["/bin/false"]), self.assertRaises(OSError):
            with relay(*inputs(time.time())):
                self.fail("unavailable tunnel accepted")

    def test_only_the_configured_peer_and_issuer(self):
        async def run(peer, origin):
            reader = asyncio.StreamReader()
            reader.feed_data(("CONNECT " + origin + ":443 HTTP/1.1\r\n\r\n").encode())
            reader.feed_eof()
            writer = Mock(drain=AsyncMock(), get_extra_info=Mock(return_value=(peer, 3333)))
            other = asyncio.StreamReader()
            other.feed_eof()
            remote = AsyncMock(return_value=(other, Mock(drain=AsyncMock())))
            await proxy.handle(reader, writer, {"10.42.0.2"}, "test.eus.attest.azure.net", remote)
            return writer.write.call_args.args[0].split()[1], remote

        for peer, name, expected in (
            ("10.42.0.2", "test.eus.attest.azure.net", 200),
            ("10.42.0.3", "test.eus.attest.azure.net", 403),
            ("10.42.0.2", "other.eus.attest.azure.net", 403),
        ):
            status, remote = asyncio.run(run(peer, name))
            self.assertEqual(int(status), expected)
            if expected == 200:
                remote.assert_awaited_once_with(name, 443)
            else:
                remote.assert_not_awaited()
