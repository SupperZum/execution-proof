"""Exercise ACK delivery on the real framed, bidirectional AKS transport."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import socket
import struct
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zlib

from control import CONTROL, RESPONSE, Serial


def pair(stack):
    guest, host = socket.socketpair()
    for sock in guest, host:
        sock.settimeout(10)
        stack.enter_context(sock)
    serial = Serial(SimpleNamespace(stdout=host, stdin=stack.enter_context(host.makefile("wb"))))
    return serial, guest, stack.enter_context(guest.makefile("rb"))


def command(stream):
    (size,) = struct.unpack("!I", stream.read(4))
    body = json.loads(stream.read(size))
    if body["purpose"] != CONTROL or body["version"] != 1:
        raise ValueError("unexpected control frame")
    return body["request"]


def frame(phase, content):
    body = json.dumps(dict(version=1, purpose=RESPONSE, phase=phase, publication=content)).encode()
    data = zlib.compress(body)
    return b"ONB2" + struct.pack("!II", len(data), len(body)) + data


class Confirmation(unittest.TestCase):
    def setUp(self):
        self.channel, self.guest, self.reader = pair(self.enterContext(ExitStack()))
        self.receipt = dict(test="same signed bytes")
        self.expected = dict(attempt_id="az-local", pack_sha384="1" * 96)
        self.reply = frame("archive-acknowledged", self.expected)
        self.pool = self.enterContext(ThreadPoolExecutor(1))

    def single(self):
        self.assertEqual(command(self.reader), {"archive_receipt": self.receipt})

    def test_lost_confirmation_on_live_socket(self):
        def peer():
            self.single()
            self.single()
            self.guest.sendall(self.reply)

        work = self.pool.submit(peer)
        result = self.channel.confirm_archive(self.receipt, time.monotonic() + 8)
        self.assertEqual(result, self.expected)
        work.result(timeout=1)

    def test_no_retransmission_on_partial_data(self):
        self.channel.buf.extend(self.reply[:3])

        def peer():
            self.single()
            self.guest.sendall(self.reply[3:])

        work = self.pool.submit(peer)
        self.assertEqual(self.channel.confirm_archive(self.receipt, time.monotonic() + 6), self.expected)
        work.result(timeout=1)
        self.channel.send({"stop": True})
        self.assertEqual(command(self.reader), {"stop": True})

    def test_eof_expiry_and_wrong_phase_are_not_acknowledgments(self):
        with self.assertRaisesRegex(RuntimeError, "archive deadline"):
            self.channel.confirm_archive(self.receipt, time.monotonic() - 1)
        self.guest.sendall(frame("archive-pending", self.expected))
        with self.assertRaisesRegex(RuntimeError, "unexpected serial phase"):
            self.channel.confirm_archive(self.receipt, time.monotonic() + 5)
        self.single()
        self.guest.shutdown(socket.SHUT_WR)
        with self.assertRaisesRegex(RuntimeError, "serial disconnected"):
            self.channel.confirm_archive(self.receipt, time.monotonic() + 5)
        self.single()
        self.channel.process.stdout.shutdown(socket.SHUT_WR)
        self.assertEqual(self.reader.read(), b"")

    def test_silence_retries_only_once(self):
        import select

        observed = select.select

        def no_data(r, w, e, timeout):
            return observed(r, w, e, 0)

        with patch("control.select.select", side_effect=no_data):
            with self.assertRaisesRegex(RuntimeError, "serial deadline"):
                self.channel.confirm_archive(self.receipt, time.monotonic() + 5)
        self.single()
        self.single()
        self.channel.process.stdout.shutdown(socket.SHUT_WR)
        self.assertEqual(self.reader.read(), b"")
