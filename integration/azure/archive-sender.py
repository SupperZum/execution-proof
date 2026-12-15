"""Recover pending Azure outbox entries through independent mTLS enrollment and delivery."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import socket
import sqlite3
import time

from archive_delivery import Endpoint, Outbox, check_committed, collector_key, origin, published_manifest, recover
from deliver import SubmissionError


def flush(queue, verifier, collector, public):
    def register(attempt, pack):
        with closing(verifier.connection()) as conn:
            conn.request("PUT", "/v1/attempts/" + attempt + "/pack", pack)
            response = conn.getresponse()
            if response.status != 204:
                raise SubmissionError(response.status)
    return queue.flush(collector, public, before_submit=register)


def drained(cfg):
    folder = Path(cfg["outbox"])
    path = folder / "outbox.sqlite"
    manifest = published_manifest(cfg) if "publication" in cfg else None
    if manifest is None and any(folder.glob(".publishing-*")):
        return False
    if manifest is None and "origin" in cfg:
        root = origin(cfg)
        if any((root/name).exists() or (root/name).is_symlink() for name in ("archive-ready.json","pack.json")):
            return False
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        if "publication" not in cfg:
            return not db.execute("SELECT 1 FROM deliveries WHERE ack IS NULL").fetchone()
        rows = db.execute("SELECT attempt,pack_hash,trust_hash,challenge_hash,ack,"
                          "pack IS NULL AND trust IS NULL AND challenge IS NULL "
                          "FROM deliveries LIMIT 2").fetchall()
    if manifest is None:
        return not rows and published_manifest(cfg) is None
    expected = (manifest["attempt_id"], *(manifest["sha384"][k] for k in ("pack", "trust", "challenge")))
    if len(rows) != 1 or rows[0][:4] != expected or rows[0][4] is None or not rows[0][5]:
        return False
    check_committed(cfg, manifest, rows[0][4])
    return True


def ready(cfg, controller, job):
    if (cfg["job"] != job or controller["pod"]["job_id"] != job
            or cfg.get("origin") != controller["archive"].get("origin")
            or any(cfg[key] != controller["archive"][key] for key in ("outbox", "public_key", "publication"))
            or cfg["publication"]["job"] != job
            or cfg["publication"]["uid"] != controller["pod"]["selection"]["uid"]
            or cfg["publication"]["manifest_sha256"] != controller["pod"]["selection"]["manifest_sha256"]
            or Path(cfg["outbox"]).name != job + ".outbox"):
        raise ValueError("sender job or queue differs")
    Path(cfg["outbox"]).mkdir(mode=0o700, exist_ok=True)
    queue = Outbox(Path(cfg["outbox"]))
    public = collector_key(cfg)
    verifier, collector = (Endpoint(Path(cfg[k])) for k in ("verifier_tls", "sender_tls"))
    if (verifier.host, verifier.port) == (collector.host, collector.port):
        raise ValueError("archive route collision")
    recover(cfg, queue)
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
        raise SystemExit(0 if drained(cfg) else 1)
    if "job" in cfg:
        controller = args.config.parent.parent / "controller" / args.config.name
        inputs = ready(cfg, json.loads(controller.read_bytes()), args.config.stem)
    else:
        inputs = (Outbox(Path(cfg["outbox"])), Endpoint(Path(cfg["verifier_tls"])),
                  Endpoint(Path(cfg["sender_tls"])),
                  collector_key(cfg))
    if "NOTIFY_SOCKET" in os.environ:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
            notify.sendto(b"READY=1", os.environ["NOTIFY_SOCKET"].replace("@", "\0", 1))
    recovered = "publication" not in cfg
    while True:
        if not recovered:
            recovered = recover(cfg, inputs[0]) is not None
        pending = flush(*inputs)
        if args.once:
            raise SystemExit(1 if pending else 0)
        time.sleep(2)
