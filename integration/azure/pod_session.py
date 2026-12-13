"""Reconcile one enrolled AKS job while a separate service owns its live guest connection."""
import argparse
from contextlib import closing
import fcntl
from hashlib import sha384
from importlib import import_module
import json
import os
from pathlib import Path
import socket
import sqlite3
import time

from control import require


def identity(config, out):
    return sha384(json.dumps([str(out.resolve()), config], sort_keys=True, separators=(",", ":"),
                             allow_nan=False).encode()).hexdigest()


def connect(path):
    db = sqlite3.connect(path, timeout=10)
    db.execute("PRAGMA synchronous=FULL")
    db.execute("CREATE TABLE IF NOT EXISTS session (id INTEGER PRIMARY KEY CHECK (id=1), "
               "job TEXT NOT NULL, state TEXT NOT NULL, result TEXT)")
    return db


def check_selection(config):
    from pod_binding import run
    job = config["pod"]
    scope = job["selection"]
    pod = run("kubectl", "--kubeconfig", job["kubeconfig"], "-n", scope["namespace"],
              "get", "pod", scope["name"], "-o", "json")
    from pod_binding import selected_pod, compare, audit
    audit("controller.selection", job=job["job_id"], uid=scope["uid"])
    compare("kubernetes.spec", selected_pod(scope, pod), {"nodeName":job["node_name"]})


def ready():
    endpoint = os.environ.get("NOTIFY_SOCKET")
    if endpoint:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notification:
            notification.sendto(b"READY=1", endpoint.replace("@", "\0", 1))


def reconcile(config, out, verify=check_selection):
    verify(config)
    job = identity(config, out)
    with closing(connect(config["pod"]["session_database"])) as db:
        with db:
            db.execute("INSERT OR IGNORE INTO session VALUES(1,?,'requested',NULL)", (job,))
        announced = False
        while True:
            owner, state, result = db.execute("SELECT job,state,result FROM session WHERE id=1").fetchone()
            require(owner == job, "session belongs to another job or Pod incarnation")
            if not announced and state in ("requested","running","complete"):
                ready()
                announced = True
            if state == "complete":
                verify(config)
                return json.loads(result)
            require(state in ("requested", "running"), "guest session was lost or failed; a fresh attempt is required")
            time.sleep(0.25)


def serve(config, out, execute):
    path = Path(config["pod"]["session_database"])
    job = identity(config, out)
    # One local worker holds the lock for the lifetime of the authenticated transport.
    with path.with_name(path.name + ".lock").open("a") as lock, closing(connect(path)) as db:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        ready()
        while True:
            row = db.execute("SELECT job,state FROM session WHERE id=1").fetchone()
            if row:
                break
            time.sleep(0.25)
        require(row[0] == job, "worker enrollment differs from requested job")
        if row[1] == "complete":
            return
        if row[1] != "requested" or out.exists():
            with db:
                db.execute("UPDATE session SET state='lost' WHERE id=1")
            raise RuntimeError("previous guest transport cannot be reopened")
        with db:
            db.execute("UPDATE session SET state='running' WHERE id=1")
        try:
            result = execute(config, out)
            require(result["private_control_closed"] is True and result["status"] in ("unproven", "exec_committed"),
                    "guest session did not reach a terminal decision")
        except Exception:
            with db:
                db.execute("UPDATE session SET state='failed' WHERE id=1")
            raise
        with db:
            db.execute("UPDATE session SET state='complete',result=? WHERE id=1", (json.dumps(result),))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("job", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    require(os.getuid() > 0, "session worker requires an unprivileged UID")
    serve(json.loads(args.job.read_bytes()), args.out, import_module("compute-attempt").execute)


if __name__ == "__main__":
    main()
