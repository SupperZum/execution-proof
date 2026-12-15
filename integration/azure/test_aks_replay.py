"""Classify unavailable archive appraisal separately from an authenticated rejection."""

import io
import struct
import unittest
from unittest.mock import MagicMock, patch

from aks_replay import ArchiveVerifier, check_live, exchange, SERVER_UID
from collector import Rejected, Unavailable

PIN = "a" * 96
INPUTS = (b"config", b"intent", b"expected", b"pack")


class ReplayProtocol(unittest.TestCase):
    def connection(self, reply, uid=SERVER_UID):
        sock = MagicMock()
        client = sock.return_value.__enter__.return_value
        client.getsockopt.return_value = struct.pack("3i", 42, uid, uid)
        client.makefile.return_value = io.BytesIO(reply)
        self.enterContext(patch("aks_replay.socket.socket", sock))
        return client

    def test_other_peer_never_gets_documents(self):
        client = self.connection(b"", SERVER_UID - 1)
        with self.assertRaises(Unavailable):
            exchange(PIN, INPUTS)
        client.sendall.assert_not_called()
        with self.assertRaises(OSError):
            check_live(PIN)

    def test_unavailable_is_never_counted_as_a_rejection(self):
        for reply in (
            b"",
            b"\x01",
            bytes(5),
            bytes(5) + b"x",
            b"\x00\x00\x00\x20\x01",
            b"\x02" + bytes(4),
            b"\x01" + bytes(4) + b"x",
            b"\x00\x00\x00\x00\x04abc",
        ):
            with self.subTest(reply=reply):
                self.connection(reply)
                with self.assertRaises(Unavailable):
                    exchange(PIN, INPUTS)

    def test_differentiate_protocol_and_evidence(self):
        self.connection(bytes([1, 0, 0, 0, 0]))
        with self.assertRaises(Rejected):
            exchange(PIN, INPUTS)
        self.connection(bytes([1, 0, 0, 0, 0]))
        with self.assertRaises(OSError):
            check_live(PIN)
        client = self.connection(b"")
        client.connect.side_effect = TimeoutError()
        verifier = object.__new__(ArchiveVerifier)
        verifier.pin = PIN
        with self.assertRaises(Unavailable):
            verifier._appraise(*INPUTS)
