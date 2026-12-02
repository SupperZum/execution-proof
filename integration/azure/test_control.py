import json
import socket
import struct
from types import SimpleNamespace
import unittest
import zlib

from control import CONTROL, RESPONSE, Serial


class TransportTest(unittest.TestCase):
    def setUp(self):
        self.guest, host = socket.socketpair()
        writer = host.makefile("wb")
        for obj in (host, self.guest, writer):
            self.addCleanup(obj.close)
        self.serial = Serial(SimpleNamespace(stdout=host, stdin=writer))

    def test_publication_and_request(self):
        body = json.dumps({"version": 1, "purpose": RESPONSE, "phase": "azure-snp-capsule",
                           "publication": {"test": 1}}).encode()
        data = zlib.compress(body)
        self.guest.sendall(b"ONB2" + struct.pack("!II", len(data), len(body)) + data)
        self.assertEqual(self.serial.receive("azure-snp-capsule", timeout=1), {"test": 1})
        self.serial.send({"stop": True})
        with self.guest.makefile("rb") as read:
            size, = struct.unpack("!I", read.read(4))
            self.assertEqual(json.loads(read.read(size)), {"request": {"stop": True}, "purpose": CONTROL, "version": 1})

    def test_rejected_startup(self):
        self.guest.sendall(b'ONB17_PROOF_STARTUP_V1 {"status":"ROLE_FAILED","stage":"prepare"}')
        with self.assertRaisesRegex(RuntimeError, "ROLE_FAILED/prepare"):
            self.serial.receive("ready", timeout=1)
