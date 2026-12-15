"""Durable, single-capacity handoff between the AKS scheduler and its worker."""

from contextlib import closing, contextmanager
import fcntl
from hashlib import sha384
import json
import os
import sqlite3


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def checksum(value):
    return sha384(encode(value)).hexdigest()


NEXT = {
    "queued": {"claimed"},
    "claimed": {"arming", "expired"},
    "arming": {"armed", "expired"},
    "armed": {"opening", "expired"},
    "opening": {"opened", "expired"},
    "opened": {"consumed", "expired"},
    "consumed": {"observed"},
    "observed": {"activating", "retiring"},
    "activating": {"active", "retiring"},
    "active": {"retiring"},
    "retiring": {"retired"},
}
ACTIVE = "phase NOT IN ('queued','retired','expired')"


class LaunchQueue:
    def __init__(self, directory, deployment):
        if (
            not directory.is_absolute()
            or directory.resolve() != directory
            or not directory.is_dir()
            or directory.stat().st_uid != os.geteuid()
            or directory.stat().st_mode & 0o077
        ):
            raise ValueError("expected a private, persistent AKS state directory")
        self.path = directory / "launch.sqlite"
        self.deployment = deployment
        with self.transaction() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS deployment (id INTEGER PRIMARY KEY CHECK(id=1), pin TEXT NOT NULL)"
            )
            db.execute("INSERT OR IGNORE INTO deployment VALUES(1,?)", (deployment,))
            if db.execute("SELECT pin FROM deployment").fetchall() != [(deployment,)]:
                raise ValueError("queue belongs to another deployment")
            db.execute("""CREATE TABLE IF NOT EXISTS jobs (
                uid TEXT PRIMARY KEY, job TEXT UNIQUE NOT NULL, request BLOB NOT NULL,
                ticket BLOB NOT NULL, digest TEXT UNIQUE NOT NULL, phase TEXT NOT NULL,
                expires INTEGER NOT NULL, state BLOB NOT NULL)""")
            db.execute(f"CREATE UNIQUE INDEX IF NOT EXISTS one_worker ON jobs((1)) WHERE {ACTIVE}")
            db.execute("""CREATE TABLE IF NOT EXISTS transitions (
                uid TEXT NOT NULL REFERENCES jobs(uid), phase TEXT NOT NULL, at INTEGER NOT NULL,
                receipt TEXT NOT NULL, PRIMARY KEY(uid, phase))""")
        fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    @contextmanager
    def transaction(self):
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            db.execute("PRAGMA synchronous=EXTRA")
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("BEGIN IMMEDIATE")
            yield db

    @contextmanager
    def worker(self):
        # The OS releases the lock on process death. The job remains claimed.
        with self.path.with_suffix(".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield

    def issue_once(self, request, now, expires):
        uid = request["uid"]
        if request["deployment"] != self.deployment or not now < expires:
            raise ValueError("unauthorized or expired deployment")
        wire = encode(request)
        with self.transaction() as db:
            row = db.execute("SELECT request,ticket,digest FROM jobs WHERE uid=?", (uid,)).fetchone()
            if row:
                if row[0] != wire or sha384(row[1]).hexdigest() != row[2]:
                    raise ValueError("different reservation for this Pod UID")
                return json.loads(row[1])
            job = "aks-" + checksum(request)[:28]
            ticket = dict(request=request, job=job, issued=now, expires=expires)
            db.execute(
                "INSERT INTO jobs VALUES (?,?,?,?,?,'queued',?,?)",
                (uid, job, wire, encode(ticket), checksum(ticket), expires, encode({})),
            )
            db.execute("INSERT INTO transitions VALUES (?,'queued',?,?)", (uid, now, checksum(ticket)))
            return ticket

    def _read(self, db, uid):
        row = db.execute(
            "SELECT ticket,digest,phase,state,request,job,expires FROM jobs WHERE uid=?", (uid,)
        ).fetchone()
        if not row:
            return None
        ticket, state = json.loads(row[0]), json.loads(row[3])
        request = ticket["request"]
        if (
            checksum(ticket) != row[1]
            or request["uid"] != uid
            or request["deployment"] != self.deployment
            or encode(request) != row[4]
            or ticket["job"] != row[5]
            or ticket["expires"] != row[6]
            or ticket["job"] != "aks-" + checksum(request)[:28]
        ):
            raise ValueError("damaged launch reservation")
        last = db.execute(
            "SELECT phase,receipt FROM transitions WHERE uid=? ORDER BY rowid DESC LIMIT 1", (uid,)
        ).fetchone()
        if last != (row[2], checksum(ticket if row[2] == "queued" else state)):
            raise ValueError("inconsistent launch state")
        return dict(ticket=ticket, phase=row[2], state=state)

    def get(self, uid):
        with self.transaction() as db:
            return self._read(db, uid)

    def _step(self, db, current, target, now, fields):
        uid = current["ticket"]["request"]["uid"]
        phase = current["phase"]
        if (
            target not in NEXT.get(phase, ())
            or current != self._read(db, uid)
            or set(fields).intersection(current["state"])
        ):
            raise ValueError("stale or conflicting AKS transition")
        state = {**current["state"], **fields}
        db.execute("UPDATE jobs SET phase=?,state=? WHERE uid=?", (target, encode(state), uid))
        db.execute("INSERT INTO transitions VALUES (?,?,?,?)", (uid, target, now, checksum(state)))
        return self._read(db, uid)

    def step(self, current, target, now, **fields):
        with self.transaction() as db:
            return self._step(db, current, target, now, fields)

    def next_job(self, now):
        with self.transaction() as db:
            row = db.execute(f"SELECT uid FROM jobs WHERE {ACTIVE}").fetchone()
            if row:
                return self._read(db, row[0])
            row = db.execute("SELECT uid FROM jobs WHERE phase='queued' ORDER BY rowid LIMIT 1").fetchone()
            if row:
                # Even expired requests need a durable cancellation and removal
                # of their gated Pod before the name can safely be reused.
                return self._step(db, self._read(db, row[0]), "claimed", now, {})
