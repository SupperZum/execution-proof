"""Run the Collector or registration verifier as a single unprivileged AKS role."""

from hashlib import sha384
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import threading
import time

from aks_config import FOLDERS, ROLE_CERTS, public_pins
from aks_programs import Programs, immutable
from aks_queue import checksum, encode
from aks_receipts import ReceiptSigner
from aks_scheduler import check
from aks_trust import public_policy
from arm_identity import uuid_text
from caa_binding import PRIVATE_V4
from qualification.stand import check as approved_stand, verify_tls

ROLES = ("collector", "verifier")


def pod_ip():
    ip = IPv4Address(os.environ["POD_IP"])
    check(any(ip in block for block in PRIVATE_V4), "role must bind a private Pod address")
    return str(ip)


def check_sandbox(runtime):
    """Do not start a role whose isolated archive verifier will fail to run."""
    from azure_verifier import CLI

    check(runtime == Path("/opt/onb17/runtime") and (runtime / CLI).is_file(), "missing verifier runtime")
    # Only mount public tools. The service identity and secrets are absent.
    result = subprocess.run(
        [
            "bwrap",
            "--die-with-parent",
            "--unshare-net",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/lib",
            "/lib",
            "--ro-bind",
            "/lib64",
            "/lib64",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--",
            "/usr/bin/python3",
            "-I",
            "-B",
            "-c",
            "import os,sys;sys.exit(os.readlink('/proc/self/ns/net')==sys.argv[1])",
            os.readlink("/proc/self/ns/net"),
        ],
        env={"PATH": "/usr/bin"},
        capture_output=True,
        timeout=10,
    )
    check(result.returncode == 0, "offline replay sandbox unavailable")


def check_replay(pin=None):
    runtime = Path("/opt/onb17/runtime")
    if pin is None:
        check_sandbox(runtime)
    else:
        from aks_replay import ready

        ready(runtime, runtime.with_suffix(".sha384"), pin)


def mount_role(role, options):
    check(role in ROLES and os.environ["SERVICE_ACCOUNT"] == "proof-" + role, "unapproved workload")
    check_replay(options.get("replay_sha384"))
    state = Path(options["state"])
    check(state == Path("/var/lib/onb17-" + role + "/control"), "unexpected durable storage")
    state.mkdir(mode=0o700, exist_ok=True)
    directory = Path(options["pki"])
    check(directory == Path("/etc/onb17/private"), "unexpected key storage")
    names = {"ca.crt"} | {n + suffix for n in ROLE_CERTS[role] for suffix in (".crt", ".key")}
    materialize(Path("/run/role-credentials"), directory, names)
    return dict(
        identity=options["workload_identity"],
        ip=pod_ip(),
        checkpoint=state,
        replay_pin=options.get("replay_sha384"),
    )


def materialize(source, directory, names):
    """Read only a single revision of a projected Secret into a memory-backed directory."""
    check(source.is_absolute() and source.is_dir() and source.resolve() == source, "invalid projected volume")
    revision = (source / "..data").resolve(strict=True)
    check(revision.parent == source and revision.name.startswith(".."), "invalid secret projection")
    check({p.name for p in revision.iterdir()} == set(names), "unapproved TLS bundle")
    directory.mkdir(mode=0o700, exist_ok=True)
    for name in names:
        path = revision / name
        check(
            path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 32768,
            "bad projected certificate or key",
        )
        immutable(directory, Path(name), path.read_bytes())
    check((source / "..data").resolve(strict=True) == revision, "projection changed while reading")
    return directory


class Listener:
    """One admission or archive listener tied to the lifetime of its management service."""

    def __init__(self):
        self.server = self.thread = self.key = None

    def start(self, key, create):
        if self.thread is not None:
            check(self.key == key, "cannot replace a running job")
            if self.thread.is_alive():
                return
            self.stop()
        server = create()
        server.context.minimum_version = ssl.TLSVersion.TLSv1_3
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        try:
            thread.start()
        except BaseException:
            server.server_close()
            raise
        self.server, self.thread, self.key = server, thread, key

    def ready(self, key):
        return self.key == key and self.thread is not None and self.thread.is_alive()

    def stop(self):
        if self.thread is not None:
            self.server.shutdown()
            self.thread.join(10)
            check(not self.thread.is_alive(), "unfinished service")
            self.server.server_close()
            self.thread = self.server = self.key = None


class PodPrograms(Programs):
    def __init__(self, *args, identity, ip, checkpoint, replay_pin=None, **kwargs):
        super().__init__(*args, **kwargs)
        check(self.role in ROLES and self.retirement is None, "unauthorized cluster role")
        self.stand = json.loads((self.inputs / "stand.json").read_bytes())
        trusted, dep = approved_stand(self.stand, time.time())
        self.engine = {}
        if replay_pin is not None:
            check(replay_pin == trusted["runtime_manifest_sha384"], "foreign replay engine")
            self.engine = dict(sidecar=True)
        settings = self.stand["autonomous"]
        check(
            settings["scheduler_sha384"] == checksum(self.policy)
            and settings["inputs"] == public_pins(self.inputs)
            and trusted["tls"] == json.loads((self.inputs / "pki-pins.json").read_bytes()),
            "unapproved cluster profile",
        )
        check(
            identity == settings["workloads"][self.role]
            and identity["account"] == "proof-" + self.role
            and uuid_text(identity["client_id"]) == uuid_text(dep["clients"][self.role])
            and uuid_text(identity["tenant"]) == uuid_text(dep["tenant"])
            and dep["caa_client"] not in dep["clients"].values(),
            "wrong federated role",
        )
        verify_tls(self.pki, trusted["tls"], ROLE_CERTS[self.role])
        check(any(IPv4Address(ip) in block for block in PRIVATE_V4), "invalid listener address")
        self.ip, self.identity, self.checkpoint = ip, identity, checkpoint
        self.listener = Listener()
        self.shared_policy = None

    def collector(self):
        from blob_journal import BlobJournal
        from journal_collector import listener

        primary = self.render()
        cfg = json.loads(primary.read_bytes())
        # Use only the external collector key. No private key or VM relay is mounted.
        check("key" not in cfg, "exportable Collector key")
        cfg.pop("signing_agent")
        cfg.pop("signing_binary")
        cfg["workload_identity"] = self.identity
        tls = json.loads(Path(cfg["tls"]).read_bytes())
        check(tls["host"] == self.stand["deployment"]["addresses"]["collector"], "wrong collector route")
        tls["host"] = self.ip
        path = Path("collector") / (self.ip + ".tls.json")
        immutable(self.config, path, encode(tls))
        cfg["tls"] = str(self.config / path)
        journal = BlobJournal(cfg, "collector-v1", 24 << 20)
        signer = ReceiptSigner(
            journal.workload,
            self.stand["autonomous"]["signer_address"],
            self.stand["deployment"]["signer_resource"],
            self.inputs / "signer-ca.pem",
            self.stand["policy"]["keys"]["collector"],
            "/run/management-tls/signing.crt",
            "/run/management-tls/signing.key",
        )
        self.shared_policy = sha384(Path(cfg["policy"]).read_bytes()).hexdigest()
        self.receipt_signer = signer
        return listener(cfg, journal, signer, **self.engine)

    def verifier(self, job):
        from registration_service import server

        cfg = json.loads((self.config / "verifier" / (job + ".json")).read_bytes())
        check(
            cfg["host"] == self.stand["deployment"]["addresses"]["verifier"]
            and cfg["reader_context"] == "/var/lib/onb17-verifier/" + job + ".challenge.json",
            "wrong verifier route",
        )
        return server(dict(cfg, host=self.ip), **self.engine)

    def public_files(self, job):
        check(self.role == "verifier" and re.fullmatch(r"aks-[a-f0-9]{28}", job), "not an AKS verifier job")
        return (
            f"verifier/{job}.json",
            f"acceptance/{job}/policy.json",
            f"acceptance/{job}/trust.json",
            "acceptance/tls/verifier-registrar-to-collector.json",
            "acceptance/tls/verifier-issuer-to-pod-issuer.json",
            "acceptance/tls/verifier-authority-to-authority.json",
        )

    def prepare(self, ticket, arm):
        self.render(ticket, arm)
        job = ticket["job"]
        if self.role == "collector":
            raw = (self.config / "acceptance" / job / "policy.json").read_bytes()
            profile = ticket["request"]["profile"]
            if profile == "stock":
                same = self.shared_policy == sha384(raw).hexdigest()
            else:
                # A qualification fault stops before exec, so it never delivers a pack. The
                # listener keeps verifying with the stock policy only and rejects any fault image.
                same = profile in FOLDERS and json.loads(raw) == public_policy(self.inputs, FOLDERS[profile])
            check(same, "different Collector policy")
            return {"profile": self.shared_policy}
        # Only public, renderer-produced records. Never serialize the TLS directory.
        public = {key: (self.config / key).read_text() for key in self.public_files(job)}
        for value in public.values():
            check(isinstance(json.loads(value), dict) and "PRIVATE KEY" not in value, "invalid verifier input")
        immutable(self.checkpoint, Path(job + ".public.json"), encode(public))
        self.listener.start(job, lambda: self.verifier(job))
        return {"profile": checksum(public)}

    def restore(self, saved):
        if self.role == "collector":
            self.listener.start(self.approval, self.collector)
            check(saved is None or self.shared_policy == saved["profile"], "different Collector after recovery")
        elif saved:
            job = saved["ticket"]["job"]
            public = json.loads((self.checkpoint / (job + ".public.json")).read_bytes())
            check(
                checksum(public) == saved["profile"] and set(public) == set(self.public_files(job)),
                "changed verifier checkpoint",
            )
            for name, value in public.items():
                immutable(self.config, Path(name), value.encode())
            for name in ("ca.crt", *(n + suffix for n in ROLE_CERTS[self.role] for suffix in (".crt", ".key"))):
                immutable(self.config, Path("acceptance/tls") / name, (self.pki / name).read_bytes())
            self.listener.start(job, lambda: self.verifier(job))

    def ready(self, ticket):
        return self.listener.ready(self.approval if self.role == "collector" else ticket["job"])

    def finish(self, ticket, arm, dispatched):
        check(not dispatched, "unexpected guest dispatch in a cluster service")
        if self.role == "verifier":
            check(self.listener.key in (None, ticket["job"]), "different active verifier")
            self.listener.stop()
        return True

    def close(self):
        self.listener.stop()
