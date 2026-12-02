"""Recover pending Azure outbox entries through independent mTLS enrollment and delivery."""
import argparse
from contextlib import closing
import http.client
import json
from pathlib import Path
import time

from cryptography.hazmat.primitives import serialization
from archive_delivery import Endpoint, Outbox


def flush(queue, verifier, collector, public):
    with closing(queue.connect()) as db:
        pending = db.execute("SELECT attempt FROM deliveries WHERE ack IS NULL ORDER BY rowid").fetchall()
        for attempt, in pending:
            row = db.execute("SELECT pack FROM deliveries WHERE attempt=? AND ack IS NULL", (attempt,)).fetchone()
            if row is None:
                continue
            try:
                with closing(verifier.connection()) as conn:
                    conn.request("PUT", "/v1/attempts/" + attempt + "/pack", row[0])
                    response = conn.getresponse()
                    if response.status != 204:
                        continue
            except (OSError, http.client.HTTPException):
                continue
    return queue.flush(collector, public)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    cfg = json.loads(args.config.read_bytes())
    queue = Outbox(Path(cfg["outbox"]))
    verifier, collector = (Endpoint(Path(cfg[k])) for k in ("verifier_tls", "sender_tls"))
    public = serialization.load_pem_public_key(Path(cfg["public_key"]).read_bytes())
    while True:
        pending = flush(queue, verifier, collector, public)
        if args.once:
            raise SystemExit(1 if pending else 0)
        time.sleep(2)
