"""Install immutable per-job inputs and operate only the local Azure service units."""

from contextlib import closing
import fcntl
from hashlib import file_digest
import importlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory

from aks_queue import checksum, encode
from aks_scheduler import check
from aks_units import unit
from arm_identity import readback

HERE = Path(__file__).resolve().parent
# Below the read-back channel limit after JSON escaping.
FAULT_LIMIT = 192 << 10


def immutable(base, relative, data):
    check(not relative.is_absolute() and ".." not in relative.parts, "invalid generated path")
    parent = base
    check(parent.is_absolute() and base.resolve() == base and base.is_dir(), "invalid install root")
    for component in relative.parent.parts:
        parent = parent / component
        parent.mkdir(mode=0o700, exist_ok=True)
        check(parent.is_dir() and not parent.is_symlink(), "invalid service directory")
    target = base / relative
    with NamedTemporaryFile(dir=parent) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
        try:
            os.link(tmp.name, target)
        except FileExistsError:
            check(
                not target.is_symlink()
                and target.is_file()
                and not target.stat().st_mode & 0o077
                and target.read_bytes() == data,
                "different job input already installed",
            )
    fd = os.open(parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def local_unit(name, ticket):
    return "onb17-" + name + "@" + ticket["job"] + ".service"


class Programs:
    def __init__(
        self,
        role,
        policy,
        inputs,
        pki,
        approval,
        package,
        *,
        config=Path("/etc/onb17"),
        activation=Path("/run/onb17-activation"),
        persistent=Path("/var/lib"),
        retirement=None,
    ):
        self.role, self.policy, self.inputs, self.pki, self.approval = role, policy, inputs, pki, approval
        self.config, self.activation, self.persistent = config, activation, persistent
        self.retirement = retirement
        with package.open("rb") as archive:
            check(
                file_digest(archive, "sha384").hexdigest() == policy["packages"][role], "role archive mismatch"
            )
        with (inputs / "stand.json").open("rb") as stream:
            check(file_digest(stream, "sha384").hexdigest() == approval, "wrong deployment")
        check(json.loads((inputs / "scheduler-policy.json").read_bytes()) == policy, "wrong scheduler policy")

    def render(self, ticket=None, arm=None):
        preflight = ticket is None and arm is None
        check(preflight or (ticket and arm), "missing allocation")
        check(not preflight or self.role in ("controller", "collector"), "wrong preflight host")
        job = "accept-preflight" if preflight else ticket["job"]
        with TemporaryDirectory() as temp:
            directory = Path(temp)
            public = directory / "reservation.json"
            public.write_bytes(encode({} if preflight else dict(ticket=ticket, arm=arm)))
            root = directory / "roles"
            try:
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        HERE / "build-service-configs.py",
                        self.inputs,
                        public,
                        self.pki,
                        root,
                        "--role",
                        self.role,
                        *(["--collector-preflight"] if preflight else []),
                    ],
                    capture_output=True,
                    timeout=20,
                    env={"PATH": "/usr/bin:/bin", "ONB17_APPROVED_STAND_SHA384": self.approval},
                )
            except subprocess.TimeoutExpired:
                raise TimeoutError("role rendering timed out") from None
            check(
                proc.returncode == 0 and {p.name for p in root.iterdir()} == {self.role}, "role input rejected"
            )
            scope = root / self.role / "etc/onb17"
            primary = scope / self.role / (job + ".json")
            if preflight and self.role == "controller":
                primary = scope / "acceptance/tls/archive-sender-to-collector.json"
            check(primary.is_file(), "missing local service configuration")
            # Install the service entry point last. Nothing mutable is shared
            # between jobs except the mounted identity for this role.
            for path in sorted(scope.rglob("*")):
                if path == primary or path.is_dir():
                    continue
                check(path.is_file() and not path.is_symlink(), "invalid renderer output")
                immutable(self.config, path.relative_to(scope), path.read_bytes())
            immutable(self.config, primary.relative_to(scope), primary.read_bytes())
            if not preflight:
                files = sorted(str(p.relative_to(scope)) for p in scope.rglob("*") if p.is_file())
                immutable(self.config, Path("inventory", job + ".json"), encode(files))
            return self.config / primary.relative_to(scope)

    def profile(self, ticket):
        """Bind the private, installed inputs without writing their contents into the queue."""
        job = ticket["job"]
        index = self.config / "inventory" / (job + ".json")
        check(index.resolve(strict=True) == index and index.is_file(), "unexpected inventory")
        files = json.loads(index.read_bytes())
        check(
            isinstance(files, list) and files == sorted(set(files)) and f"{self.role}/{job}.json" in files,
            "incomplete input inventory",
        )
        digests = {}
        for name in files:
            path = self.config / name
            check(
                not Path(name).is_absolute()
                and ".." not in Path(name).parts
                and path.is_file()
                and path.resolve() == path
                and not path.stat().st_mode & 0o077
                and path.stat().st_uid == os.geteuid(),
                "invalid installed job input",
            )
            with path.open("rb") as stream:
                digests[name] = file_digest(stream, "sha384").hexdigest()
        return checksum(dict(job=job, approval=self.approval, files=digests))

    def restore(self, saved):
        if saved is None:
            if self.role in ("collector", "controller"):
                self.render()
            if self.role == "collector":
                unit("start", "onb17-collector@accept-preflight.service")
            return
        ticket = saved["ticket"]
        check(self.profile(ticket) == saved["profile"], "different installed service inputs")
        if self.role == "controller":
            if not saved["dispatched"]:
                return
            name = "outbox"
        else:
            check(not saved["dispatched"], "unexpected activation on service")
            name = self.role
        target = local_unit(name, ticket)
        if unit("is-active", target) in ("inactive", "failed"):
            unit("start", target)

    def prepare(self, ticket, arm):
        self.render(ticket, arm)
        profile = self.profile(ticket)
        if self.role == "collector":
            unit("stop", "onb17-collector@accept-preflight.service")
        if self.role != "controller":
            unit("start", local_unit(self.role, ticket))
        return {"profile": profile}

    def ready(self, ticket):
        if self.role == "controller":
            return (self.config / "controller" / (ticket["job"] + ".json")).is_file()
        return unit("is-active", local_unit(self.role, ticket)) == "active"

    def controller(self, ticket):
        check(self.role == "controller", "wrong role for guest session")
        path = self.config / "controller" / (ticket["job"] + ".json")
        cfg = json.loads(path.read_bytes())
        pod = cfg["pod"]
        check(
            pod["job_id"] == ticket["job"]
            and pod["selection"]["uid"] == ticket["request"]["uid"]
            and pod["node_identity"] == self.policy["node"],
            "controller configuration changed",
        )
        return cfg

    def confirm(self, ticket, arm):
        cfg = self.controller(ticket)
        params = cfg["azure"]
        live = readback(
            arm["resource_id"].lower(),
            params["image_id"],
            params["location"],
            params["sku"],
            managed_identity=True,
            client_id=params["client_id"],
        )
        check(live["vm"] == {k: arm[k].lower() for k in ("resource_id", "vm_id")}, "controller ARM mismatch")

    def activate(self, ticket, arm):
        self.controller(ticket)
        unit("start", local_unit("outbox", ticket))
        immutable(self.activation, Path(ticket["job"] + ".json"), encode(arm))
        for name in ("pod-session", "pod-controller"):
            unit("start", local_unit(name, ticket))

    def resume(self, ticket, arm):
        # A systemd unit is a singleton. The session holds the transport lock
        # and commits running before it permits the first guest operation.
        # Do not re-open a transport or replace an existing output directory.
        cfg = self.controller(ticket)
        out = self.persistent / "onb17-controller" / ticket["job"]
        path = Path(cfg["pod"]["session_database"])
        check(path == out.with_suffix(".session.sqlite"), "unexpected session database")
        current = self.session(ticket)
        if current and current["state"] != "requested":
            return
        check(not out.exists() and not out.is_symlink(), "guest session already has output")
        immutable(self.activation, Path(ticket["job"] + ".json"), encode(arm))
        for name in ("outbox", "pod-session", "pod-controller"):
            target = local_unit(name, ticket)
            if unit("is-active", target) in ("inactive", "failed"):
                unit("start", target)

    def seal_transport(self, ticket):
        """After lease expiry fence only this transport and retain its outbox and decisions."""
        from pod_session import connect, identity

        cfg = self.controller(ticket)
        out = self.persistent / "onb17-controller" / ticket["job"]
        path = Path(cfg["pod"]["session_database"])
        check(path == out.with_suffix(".session.sqlite") and not path.is_symlink(), "foreign session database")
        for role in ("pod-controller", "pod-session"):
            name = local_unit(role, ticket)
            if unit("is-active", name) not in ("inactive", "failed"):
                unit("stop", name)
            check(unit("is-active", name) in ("inactive", "failed"), "guest service still running")
        lockfile = path.with_name(path.name + ".lock")
        check(not lockfile.is_symlink(), "invalid session lock")
        with lockfile.open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            owner = identity(cfg, out)
            with closing(connect(path)) as db, db:
                db.execute("INSERT OR IGNORE INTO session VALUES(1,?,'lost',NULL)", (owner,))
                row = db.execute("SELECT job,state FROM session WHERE id=1").fetchone()
                check(
                    row[0] == owner and row[1] in ("requested", "running", "complete", "failed", "lost"),
                    "unbound session",
                )
                db.execute("UPDATE session SET state='lost' WHERE id=1 AND state IN ('requested','running')")
        # A completed delivery raced the deadline. Preserve its original ACK
        # for the auditor even if the Worker missed the final session response.
        if row[1] == "complete":
            self.session(ticket)

    def session(self, ticket):
        from aks_retirement import confirmed_stop, release
        from pod_session import identity

        cfg = self.controller(ticket)
        path = Path(cfg["pod"]["session_database"])
        if not path.exists():
            return None
        out = self.persistent / "onb17-controller" / ticket["job"]
        check(path == out.with_suffix(".session.sqlite") and not path.is_symlink(), "foreign session database")
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            row = db.execute("SELECT job,state,result FROM session WHERE id=1").fetchone()
        if not row:
            return None
        check(
            row[0] == identity(cfg, out) and row[1] in ("requested", "running", "complete", "failed", "lost"),
            "unbound session",
        )
        if row[1] != "complete":
            return dict(state=row[1])
        if json.loads(row[2])["status"] == "unproven":
            return dict(state="failed")
        for name in ("pod-session", "pod-controller"):
            if unit("is-active", local_unit(name, ticket)) not in ("inactive", "failed"):
                return dict(state="running")
        proof = confirmed_stop(cfg, out, json.loads(row[2]))
        immutable(out, Path("confirmed-stop.json"), encode(proof))
        check(self.retirement is not None, "missing retirement identity")
        release(self.retirement, self.policy, ticket)
        return dict(state="complete", stop=proof)

    def readback(self, ticket):
        """Read the original decisions only. Never repeat enrollment, delivery or deletion."""
        from archive_delivery import bounded

        job = ticket["job"]
        if self.role == "controller":
            from aks_retirement import confirmed_stop
            from pod_session import identity

            cfg = self.controller(ticket)
            out = self.persistent / "onb17-controller" / job
            store = Path(cfg["pod"]["session_database"])
            check(
                store == out.with_suffix(".session.sqlite") and not store.is_symlink(),
                "different controller state",
            )
            if not store.is_file():
                return None
            with closing(sqlite3.connect(store.as_uri() + "?mode=ro", uri=True)) as db:
                row = db.execute("SELECT job,state,result FROM session WHERE id=1").fetchone()
            if not row:
                return None
            check(row[0] == identity(cfg, out), "unrelated guest session")
            if row[1] in ("lost", "failed"):
                return {"state": row[1]}
            if row[1] != "complete":
                return None
            if json.loads(row[2])["status"] == "unproven":
                return self.fault(cfg, out, ticket)
            proof = json.loads(bounded(out / "confirmed-stop.json", 16 << 10))
            check(proof == confirmed_stop(cfg, out, json.loads(row[2])), "unconfirmed controller stop")
            return dict(
                state="complete", stop=proof, guest=json.loads(bounded(out / "archive-ack.json", 16 << 10))
            )
        if self.role == "verifier":
            path = self.persistent / "onb17-verifier" / (job + ".challenge.json")
            return json.loads(bounded(path, 128 << 10))
        check(self.role == "pod-issuer", "wrong evidence role")
        from pod_issuer import Issuer

        cfg = json.loads(bounded(self.config / "pod-issuer" / (job + ".json"), 128 << 10))
        issuer = Issuer(cfg)
        if issuer.log.request("signed-intent") is None:
            return None
        row = issuer.registered()
        saved = issuer.log.request("confirmed-binding")
        if saved is None:
            # Confirmed only after exec. A qualification fault stops before it: the registered
            # binding is all it has, and only the fault audit accepts it without readback.
            return dict(binding=row["binding"], intent=row["intent"], readback=None)
        proof = json.loads(saved)
        check(proof["binding"] == row["binding"] and proof["policy"] == issuer.policy, "wrong issuer journal")
        return dict(binding=row["binding"], intent=row["intent"], readback=proof["readback"])

    def fault(self, cfg, out, ticket):
        """A qualification Pod ends unproven by design: return its public projection.

        The relay log is written by the registry UID. The controller may only read it."""
        scenario = cfg["pod"]["scenario"]
        check(scenario == ticket["request"]["scenario"], "scenario differs from ticket")
        if scenario == "stock":
            return {"state": "failed"}
        from qualification.fault_export import objects

        log = self.persistent / "onb17-registry" / "service.jsonl"
        found = objects(out, log, scenario)
        check(sum(map(len, found.values())) <= FAULT_LIMIT, "fault evidence too large")
        return dict(state="fault", scenario=scenario, objects={k: v.decode() for k, v in sorted(found.items())})

    def finish(self, ticket, arm, dispatched):
        if self.role != "controller":
            unit("stop", local_unit(self.role, ticket))
            if unit("is-active", local_unit(self.role, ticket)) != "inactive":
                return False
            if self.role == "collector":
                name = "onb17-collector@accept-preflight.service"
                unit("start", name)
                return unit("is-active", name) == "active"
            return True
        if not dispatched:
            return True
        for name in ("pod-session", "pod-controller"):
            if unit("is-active", local_unit(name, ticket)) not in ("inactive", "failed"):
                return False
        cfg = self.controller(ticket)
        archive = cfg["archive"]
        if not importlib.import_module("archive-sender").drained(archive):
            return False
        unit("stop", local_unit("outbox", ticket))
        return unit("is-active", local_unit("outbox", ticket)) == "inactive"
