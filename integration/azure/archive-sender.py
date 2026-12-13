"""Recover pending Azure outbox entries through independent mTLS enrollment and delivery."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import socket
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from archive_delivery import Endpoint, Outbox
from deliver import SubmissionError


def flush(queue, verifier, collector, public):
    def register(attempt, pack):
        with closing(verifier.connection()) as conn:
            conn.request("PUT", "/v1/attempts/" + attempt + "/pack", pack)
            response = conn.getresponse()
            if response.status != 204:
                raise SubmissionError(response.status)
    return queue.flush(collector, public, before_submit=register)


def ready(cfg, controller, job):
    if (cfg["job"] != job or controller["pod"]["job_id"] != job
            or any(cfg[key] != controller["archive"][key] for key in ("outbox", "public_key"))
            or Path(cfg["outbox"]).name != job + ".outbox"):
        raise ValueError("sender job or queue differs")
    Path(cfg["outbox"]).mkdir(mode=0o700, exist_ok=True)
    queue = Outbox(Path(cfg["outbox"]))
    public = serialization.load_pem_public_key(Path(cfg["public_key"]).read_bytes())
    if not isinstance(public, Ed25519PublicKey):
        raise ValueError("invalid collector public key")
    verifier, collector = (Endpoint(Path(cfg[k])) for k in ("verifier_tls", "sender_tls"))
    if (verifier.host, verifier.port) == (collector.host, collector.port):
        raise ValueError("archive route collision")
    for endpoint, method, path, status in (
            (verifier, "HEAD", "/v1/ready", 204),
            (collector, "GET", "/v1/attempts/az-preflight/verdict", 404)):
        with closing(endpoint.connection()) as conn:
            conn.timeout = 5
            conn.request(method, path)
            if conn.getresponse().status != status:
                raise ValueError("archive sender route unavailable")
    return queue, verifier, collector, public


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--drained", action="store_true")
    args = parser.parse_args()
    cfg = json.loads(args.config.read_bytes())
    if "job" in cfg and (cfg["job"] != args.config.stem or Path(cfg["outbox"]).name != cfg["job"] + ".outbox"):
        raise ValueError("sender job or queue differs")
    if args.drained:
        import sqlite3
        path = Path(cfg["outbox"]) / "outbox.sqlite"
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            raise SystemExit(bool(db.execute("SELECT 1 FROM deliveries WHERE ack IS NULL").fetchone()))
    if "job" in cfg:
        controller = args.config.parent.parent / "controller" / args.config.name
        inputs = ready(cfg, json.loads(controller.read_bytes()), args.config.stem)
    else:
        inputs = (Outbox(Path(cfg["outbox"])), Endpoint(Path(cfg["verifier_tls"])),
                  Endpoint(Path(cfg["sender_tls"])),
                  serialization.load_pem_public_key(Path(cfg["public_key"]).read_bytes()))
    if "NOTIFY_SOCKET" in os.environ:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
            notify.sendto(b"READY=1", os.environ["NOTIFY_SOCKET"].replace("@", "\0", 1))
    while True:
        pending = flush(*inputs)
        if args.once:
            raise SystemExit(1 if pending else 0)
        time.sleep(2)
