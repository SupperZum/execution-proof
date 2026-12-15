"""Role-local Azure AKS job decisions. The controller never receives another service's keys."""

from contextlib import closing
import fcntl
import json
import os
import sqlite3
import time

from aks_guard import check as activation_guard, observed
from aks_lifecycle import allocation
from aks_queue import checksum, encode
from aks_scheduler import guest_scope, check, policy_check, verify_ticket
from aks_services import ROLES, request_body


class RoleAgent:
    """Persist a single reservation per Pod and a single activation intent before dispatch."""

    def __init__(self, role, policy, pin, state, programs, clock=time.time):
        policy_check(policy, pin)
        check(
            role in ROLES
            and state.is_absolute()
            and state.resolve() == state
            and state.is_dir()
            and state.stat().st_uid == os.geteuid()
            and not state.stat().st_mode & 0o077,
            "private role state",
        )
        self.role, self.policy, self.programs, self.clock = role, policy, programs, clock
        self.state = state
        with closing(self.open()) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS deployment(id INTEGER PRIMARY KEY CHECK(id=1), role, pin)")
            db.execute("INSERT OR IGNORE INTO deployment VALUES(1,?,?)", (role, pin))
            check(db.execute("SELECT role,pin FROM deployment").fetchall() == [(role, pin)], "different role")
            db.execute("""CREATE TABLE IF NOT EXISTS jobs (
                uid TEXT PRIMARY KEY, job TEXT UNIQUE NOT NULL, reservation TEXT NOT NULL, arm BLOB NOT NULL,
                phase TEXT NOT NULL, activation TEXT, retirement TEXT)""")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS in_use ON jobs((1)) WHERE phase != 'closed'")
            db.execute("CREATE TABLE IF NOT EXISTS restore(uid TEXT PRIMARY KEY, data BLOB NOT NULL)")
        fd = os.open(state, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def open(self):
        db = sqlite3.connect(self.state / "roles.sqlite", timeout=3)
        db.execute("PRAGMA synchronous=EXTRA")
        return db

    def restore(self):
        """Recover a prepared listener or the sender, never the guest transport."""
        with (self.state / "role.lock").open("a") as lock, closing(self.open()) as db:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            row = db.execute("""SELECT jobs.uid,job,reservation,arm,phase,data,activation FROM jobs
                LEFT JOIN restore ON jobs.uid=restore.uid WHERE phase!='closed'""").fetchone()
            if not row or row[4] == "preparing" or (row[4] == "closing" and not row[6]):
                return self.programs.restore(None)
            uid, job, reservation, arm, phase, wire, activation = row
            dispatched = self.role == "controller" and bool(activation)
            check(
                wire is not None
                and (
                    (phase == "prepared" and activation is None)
                    or (phase in ("dispatch", "closing") and dispatched)
                ),
                "missing prepared service state",
            )
            saved = json.loads(wire)
            ticket = saved["ticket"]
            verify_ticket(self.policy, ticket, int(self.clock()), allow_closed=True)
            check(
                ticket["request"]["uid"] == uid
                and ticket["job"] == job
                and checksum(ticket) == reservation
                and saved["allocation"] == checksum(json.loads(arm)),
                "unbound service state",
            )
            return self.programs.restore(dict(saved, dispatched=dispatched))

    def readback(self, ticket):
        from aks_services import READBACK_ROLES

        verify_ticket(self.policy, ticket, int(self.clock()), allow_closed=True)
        check(self.role in READBACK_ROLES, "no evidence for this role")
        with (self.state / "role.lock").open("a") as lock, closing(self.open()) as db:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            row = db.execute(
                "SELECT job,reservation,phase,activation FROM jobs WHERE uid=?", (ticket["request"]["uid"],)
            ).fetchone()
            if not row:
                return {"state": "not-dispatched"} if self.role == "controller" else None
            job, reservation, phase, activation = row
            check(job == ticket["job"] and reservation == checksum(ticket), "unrelated evidence request")
            if self.role == "controller" and not activation:
                return {"state": "not-dispatched"}
            if phase == "preparing":
                return None
            return self.programs.readback(ticket)

    def receipt(self, ticket):
        return dict(
            role=self.role,
            job=ticket["job"],
            package_sha384=self.policy["packages"][self.role],
            profile_sha384=self.policy["profile_sha384"],
        )

    def __call__(self, action, ticket, **fields):
        request_body(action, ticket, fields)
        prepare = action == "prepare-" + self.role
        finish = action == "finish-" + self.role
        expire = action == "expire"
        check(
            prepare or finish or (self.role == "controller" and action in ("activate", "session", "expire")),
            "wrong job service",
        )
        now = int(self.clock())
        verify_ticket(self.policy, ticket, now, allow_closed=finish or expire or action == "session")
        check(not expire or now >= ticket["expires"], "cannot expire a live ticket")
        arm, request = fields["arm"], ticket["request"]
        uid, job = request["uid"], ticket["job"]
        allocation(guest_scope(self.policy), request["name"], uid, arm["sandbox"], arm)
        check(
            arm["region"] == self.policy["gallery"]["region"] and arm["stop_epoch"] == ticket["expires"],
            "unexpected Azure region or lease",
        )
        with (self.state / "role.lock").open("a") as lock, closing(self.open()) as db:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            row = db.execute(
                "SELECT job,reservation,arm,phase,activation,retirement FROM jobs WHERE uid=?", (uid,)
            ).fetchone()
            if expire:
                from aks_retirement import expire_consumed

                if row:
                    check(
                        row[:3] == (job, checksum(ticket), encode(arm))
                        and row[3] in ("preparing", "prepared", "dispatch"),
                        "different or closed reservation",
                    )
                return expire_consumed(self.programs, self.policy, ticket, arm, bool(row and row[4]), now)
            if not row:
                # A retired reservation must not be deliverable later, even if
                # this role was unreachable throughout the preparation phase.
                check(prepare or finish, "unknown activation")
                if prepare:
                    observed(arm, self.clock())
                phase = "closed" if finish else "preparing"
                with db:
                    db.execute(
                        "INSERT INTO jobs VALUES(?,?,?,?,?,NULL,?)",
                        (uid, job, checksum(ticket), encode(arm), phase, fields.get("retirement_sha384")),
                    )
                if finish:
                    return self.receipt(ticket)
                initial, activation, retirement = arm, None, None
            else:
                owner, pin, original, phase, activation, retirement = row
                check(owner == job and pin == checksum(ticket), "different reservation for the same Pod")
                initial = json.loads(original)
                if action != "activate":
                    check(encode(arm) == original, "incarnation differs from reservation")

            if finish:
                pin = fields["retirement_sha384"]
                check(retirement is None or retirement == pin, "changed retirement")
                if phase == "closed":
                    return self.receipt(ticket)
                if phase != "closing":
                    with db:
                        db.execute("UPDATE jobs SET phase='closing',retirement=? WHERE uid=?", (pin, uid))
                if not self.programs.finish(ticket, initial, activation is not None):
                    return None
                with db:
                    db.execute("UPDATE jobs SET phase='closed' WHERE uid=?", (uid,))
                return self.receipt(ticket)

            check(phase not in ("closing", "closed"), "retired job")
            if prepare:
                check(phase in ("preparing", "prepared"), "past preparation")
                if phase == "preparing":
                    observed(initial, self.clock())
                    prepared = self.programs.prepare(ticket, initial)
                    if not prepared:
                        return None
                    with db:
                        if isinstance(prepared, dict):
                            check(set(prepared) == {"profile"}, "unexpected service checkpoint")
                            wire = encode(dict(ticket=ticket, allocation=checksum(initial), **prepared))
                            db.execute("INSERT INTO restore VALUES(?,?)", (uid, wire))
                        db.execute("UPDATE jobs SET phase='prepared' WHERE uid=?", (uid,))
                if not self.programs.ready(ticket):
                    return None
                return self.receipt(ticket)

            if action == "session":
                if not activation:
                    return {"state": "prepared"} if phase == "prepared" else None
                return self.programs.session(ticket) or {"state": "dispatching"}
            if activation:
                check(activation == checksum(arm), "different activation")
                result = self.programs.session(ticket)
                if result and result["state"] != "requested":
                    return result
                activation_guard(initial, arm, self.clock())
                self.programs.confirm(ticket, arm)
                verify_ticket(self.policy, ticket, int(self.clock()))
                activation_guard(initial, arm, self.clock())
                self.programs.resume(ticket, arm)
                return self.programs.session(ticket)
            check(phase == "prepared", "incomplete role preparation")
            activation_guard(initial, arm, self.clock())
            check(all(initial[k].lower() == arm[k].lower() for k in ("disk", "nic")), "different disk or NIC")
            self.programs.confirm(ticket, arm)
            verify_ticket(self.policy, ticket, int(self.clock()))
            activation_guard(initial, arm, self.clock())
            with db:
                db.execute("UPDATE jobs SET phase='dispatch',activation=? WHERE uid=?", (checksum(arm), uid))
            # Reconcile only the same named units before the durable guest
            # session transitions from requested to running.
            self.programs.activate(ticket, arm)
            return self.programs.session(ticket)
