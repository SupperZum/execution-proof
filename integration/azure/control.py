"""Framed preparation control and attested management transport."""
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
import json
import os
import re
import select
import signal
import socket
import ssl
import struct
import subprocess
import threading
import time
import zlib

CONTROL = "qlad.execution-proof.gcp-preparation-control.v1"
RESPONSE = "qlad.execution-proof.gcp-preparation-publication.v1"
MAX_PUBLIC = 17 << 20


def require(value, what):
    if not value:
        raise RuntimeError(what)


def read(path):
    return json.loads(path.read_bytes())


def wire(value):
    return json.dumps(value, separators=(",", ":")).encode()


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


@contextmanager
def child(command, **options):
    proc = subprocess.Popen(command, start_new_session=True, **options)
    try:
        yield proc
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(timeout=8)


class Serial:
    def __init__(self, process):
        self.process = process
        self.buf = bytearray()

    def fill(self, deadline):
        left = max(0, deadline - time.monotonic())
        require(left and select.select([self.process.stdout], [], [], left)[0], "serial deadline")
        block = os.read(self.process.stdout.fileno(), 65536)
        require(block, "serial disconnected")
        self.buf.extend(block)

    def through(self, marker, timeout=60):
        deadline = time.monotonic() + timeout
        while marker not in self.buf:
            require(len(self.buf) < 1 << 20, "unframed serial limit")
            hard_fail = re.search(rb'ONB17_PROOF_STARTUP_V1 \{"status":"(STARTUP_REJECTED|ROLE_FAILED|ROLE_TIMEOUT_OR_WAIT_ERROR)","stage":"([a-zA-Z0-9_-]+)"', self.buf)
            if hard_fail:
                raise RuntimeError(hard_fail[1].decode() + "/" + hard_fail[2].decode())
            self.fill(deadline)
        end = self.buf.index(marker) + len(marker)
        del self.buf[:end]

    def fetch(self, size, deadline):
        while len(self.buf) < size:
            self.fill(deadline)
        value = bytes(self.buf[:size])
        del self.buf[:size]
        return value

    def receive(self, phase, timeout=75, *, until=None):
        if until is not None:
            timeout = min(timeout, max(0, until - time.monotonic()))
        self.through(b"ONB2", timeout=timeout)
        deadline = time.monotonic() + timeout
        if until is not None:
            deadline = min(deadline, until)
        compressed, plain = struct.unpack("!II", self.fetch(8, deadline))
        require(0 < compressed <= MAX_PUBLIC + 65536 and 0 < plain <= MAX_PUBLIC, "public frame bounds")
        dec = zlib.decompressobj()
        raw = dec.decompress(self.fetch(compressed, deadline), plain + 1)
        require(dec.eof and not dec.unused_data and len(raw) == plain, "public frame integrity")
        obj = json.loads(raw)
        phases = (phase,) if isinstance(phase, str) else phase
        require(obj["version"] == 1 and obj["purpose"] == RESPONSE and obj["phase"] in phases,
                f"unexpected serial phase while waiting for {phase}: {obj.get('phase')}")
        return obj["publication"] if isinstance(phase, str) else (obj["phase"], obj["publication"])

    def send(self, value):
        encoded = wire({"version": 1, "purpose": CONTROL, "request": value})
        require(0 < len(encoded) < 4 << 20, "control frame bound")
        self.process.stdin.write(struct.pack("!I", len(encoded)) + encoded)
        self.process.stdin.flush()

    def confirm_archive(self, receipt, deadline):
        """Repeat only an identical receipt on the original, still silent AKS channel."""
        request = {"archive_receipt": receipt}
        require(time.monotonic() < deadline, "archive deadline")
        self.send(request)
        # The guest accepts the same verified pack repeatedly before Stop. Never
        # reopen a transport or discard even a partial reply. EOF is readable.
        remaining = max(0, deadline - time.monotonic())
        if not self.buf and remaining > 3 and not select.select([self.process.stdout], [], [], 3)[0]:
            require(time.monotonic() < deadline, "archive deadline")
            self.send(request)
        return self.receive("archive-acknowledged", until=deadline)


class RelayBridge:
    def __init__(self, path, port, keys, *, host="127.0.0.1"):
        self.path, self.port = path, port
        self.host = host
        context = ssl.create_default_context(cafile=keys/"ca.pem")
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(keys/"client.pem", keys/"client.key")
        self.context = context
        self.listener = socket.socket(socket.AF_UNIX)
        self.listener.bind(str(path))
        self.listener.listen(2)
        self.listener.settimeout(0.25)
        self.stopping = threading.Event()
        self.executor = ThreadPoolExecutor(max_workers=2)
        self.thread = threading.Thread(target=self.accept)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stopping.set()
        self.thread.join(timeout=3)
        self.listener.close()
        self.executor.shutdown()
        self.path.unlink()

    def accept(self):
        while not self.stopping.is_set():
            try:
                pipe, _ = self.listener.accept()
            except TimeoutError:
                continue
            self.executor.submit(self.connect, pipe)

    def connect(self, pipe):
        with pipe:
            try:
                with socket.create_connection((self.host, self.port), timeout=12) as net:
                    with self.context.wrap_socket(net, server_hostname="podvm-server") as tls:
                        while not self.stopping.is_set():
                            ready, _, _ = select.select([pipe, tls], [], [], 0.25)
                            if tls.pending() or tls in ready:
                                data = tls.recv(65536)
                                if not data:
                                    return
                                pipe.sendall(data)
                            if pipe in ready:
                                data = pipe.recv(65536)
                                if not data:
                                    return
                                tls.sendall(data)
            except OSError:
                return
