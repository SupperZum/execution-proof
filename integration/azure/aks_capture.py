"""Audit one retired AKS Pod using independently observed inputs and five archived objects."""

import fcntl
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from aks_audit import audit
from aks_fault import observe
from aks_lifecycle import instant, retired
from aks_programs import immutable
from aks_queue import checksum, encode
from aks_reader import LIMITS, download
from aks_release import runtime_pins
from aks_scheduler import check, guest_scope
from aks_services import Services
from caa_binding import digest_syntax
from collector import TRUST_LIMIT, bounded, digest


class Capture:
    """Only the auditor can supply these inputs or read the role evidence.

    A successful marker is written last. An interrupted read can be repeated
    against the same immutable inputs. Once complete, replay is fully offline.
    """

    def __init__(self, options, scheduler):
        self.scheduler = scheduler
        self.options = options
        self.runtime = Path(options["runtime"])
        self.manifest = Path(options["manifest"])
        self.pin = options["runtime_manifest_sha384"]
        runtime_pins(self.runtime, self.manifest, self.pin)
        self.policy = self.approved("policy", TRUST_LIMIT)
        self.key = self.approved("public_key", 8192)
        self.repository = options["registry_repository"]
        self.server = digest_syntax(options["server_der_sha256"], 64)
        base = json.loads(self.policy)
        check(
            base["profile_sha384"] == scheduler["profile_sha384"]
            and "vm" not in base["hardware"]
            and base["key_release"]
            and re.fullmatch(r"[a-z0-9.-]+(?::[0-9]{1,5})?/[a-z0-9._/-]+", self.repository),
            "unapproved archive profile",
        )
        self.approved("routes", 64 << 10)
        self.reader = Services(options["routes"], reader=True)
        # Qualification faults: the approved fault profile and the signed registry closure.
        self.profiles = {"stock": self.policy}
        if "fault_policy" in options:
            self.profiles["fault"] = self.approved("fault_policy", TRUST_LIMIT)
            fault = json.loads(self.profiles["fault"])
            check(fault["profile_sha384"] == base["profile_sha384"], "unapproved fault profile")
        self.registry = options.get("registry")

    def check_live(self):
        if self.options.get("sidecar"):
            from aks_replay import check_live

            check_live(self.pin)

    def approved(self, name, limit):
        raw = bounded(Path(self.options[name]), limit)
        check(digest(raw) == self.options[name + "_sha384"], "changed auditor input")
        return raw

    def __call__(self, directory, saved, retirement):
        ticket, arm = saved["ticket"], saved["arm"]
        check(
            directory.name == ticket["job"]
            and re.fullmatch("aks-[0-9a-f]{28}", directory.name)
            and directory.is_dir()
            and directory.resolve() == directory,
            "invalid auditor job",
        )
        request = ticket["request"]
        check(
            request["node"] == self.scheduler["node"]
            and request["uid"] == arm["pod_uid"]
            and request["deployment"] == checksum(self.scheduler),
            "wrong observation",
        )
        retired(request["uid"], arm["resource_id"], arm["vm_id"], retirement, after=instant(arm["observed_at"]))
        with (directory / "audit.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return self.complete(directory, saved, retirement)

    def complete(self, directory, saved, retirement):
        ticket = saved["ticket"]
        identity = dict(
            job=ticket["job"], witness_sha384=checksum(saved), retirement_sha384=checksum(retirement)
        )
        marker = directory / "audit.json"
        if marker.exists():
            result = json.loads(bounded(marker, 128 << 10))
            if result.get("status") == "FAULT":
                check(result == self.fault_review(directory, saved, retirement, identity), "changed fault audit")
                return result
            if result.get("status") == "NOT PROVEN":
                check(result == self.incomplete(identity, result["state"]), "changed incomplete outcome")
                return result
            reviewed = self.review(directory, saved, retirement, identity)
            check(result == reviewed, "changed offline audit")
            return reviewed

        controller = self.reader.call("read-controller", ticket)
        if controller is None:
            return None
        if controller["state"] == "fault":
            result = self.fault(directory, saved, retirement, identity, controller)
            if result is None:
                return None
        elif controller["state"] != "complete":
            result = self.incomplete(identity, controller["state"])
        else:
            issuer = self.reader.call("read-pod-issuer", ticket)
            challenge = self.reader.call("read-verifier", ticket)
            # An executed workload waits for the issuer's confirmed CRI readback.
            if issuer is None or issuer["readback"] is None or challenge is None:
                return None
            with TemporaryDirectory(dir=directory) as scratch:
                stage = Path(scratch)
                entries = self.inputs(saved, retirement, controller, issuer, challenge)
                for name, data in entries.items():
                    immutable(stage, Path("independent") / name, data)
                # No archive bytes are trusted to select a job, VM, policy,
                # public key, event or guest acknowledgment.
                self.approved("endpoint", 64 << 10)
                download(
                    Path(self.options["endpoint"]),
                    issuer["binding"]["attempt_id"],
                    stage / "collector",
                    server_der_sha256=self.server,
                )
                result = self.review(stage, saved, retirement, identity)
                for name, data in entries.items():
                    immutable(directory, Path("independent") / name, data)
                for name, limit in LIMITS.items():
                    rel = Path("collector") / (name + ".json")
                    immutable(directory, rel, bounded(stage / rel, limit))
                check(self.review(directory, saved, retirement, identity) == result, "changed persisted audit")
        immutable(directory, Path("audit.json"), encode(result))
        return result

    @staticmethod
    def incomplete(identity, state):
        check(state in ("not-dispatched", "lost", "failed"), "nonterminal controller state")
        return dict(identity, status="NOT PROVEN", state=state)

    def fault(self, directory, saved, retirement, identity, controller):
        """A qualification Pod that ended unproven by design. Only its evidence comes from the
        controller; every pin comes from the ticket, ARM, retirement and the other two roles."""
        # A qualification fault stops the guest before exec, so it never registers a pack and
        # the verifier holds no challenge for it. The issuer's confirmed binding and ARM select
        # the attempt; the exported intent and launch challenge are replayed offline against it.
        issuer = self.reader.call("read-pod-issuer", saved["ticket"])
        if issuer is None:
            return None
        objects = {name: data.encode() for name, data in controller["objects"].items()}
        pins = self.fault_pins(saved, retirement, controller["scenario"], issuer)
        pins["objects"] = {name: digest(data) for name, data in objects.items()}
        with TemporaryDirectory(dir=directory) as scratch:
            stage = Path(scratch)
            for target in (stage, directory):
                for name, data in objects.items():
                    immutable(target, Path("fault") / name, data)
                immutable(target, Path("fault-pins.json"), encode(pins))
                result = self.fault_review(target, saved, retirement, identity)
        return result

    def fault_pins(self, saved, retirement, scenario, issuer):
        ticket, arm = saved["ticket"], saved["arm"]
        r = ticket["request"]
        b = issuer["binding"]
        scope, vm = self.selection(saved, issuer)
        check(
            scenario == r["scenario"] != "stock"
            and self.registry is not None
            and (r["profile"] in self.profiles),
            "unapproved qualification fault",
        )
        base = json.loads(self.profiles[r["profile"]])
        trust = dict(base, hardware=dict(base["hardware"], vm=vm))
        return dict(
            scenario=scenario,
            job=ticket["job"],
            # The registered Pod names its node; the ticket's node object stays in "node".
            scope=dict(scope, node=r["node"]["name"]),
            node=self.scheduler["node"],
            resource_group=guest_scope(self.scheduler),
            allocation=arm,
            retirement=retirement,
            not_before=ticket["issued"],
            expires=min(ticket["expires"], arm["stop_epoch"]),
            attempt_id=b["attempt_id"],
            container_id=b["caa"]["container_id"],
            image_version_id=self.scheduler["gallery"][r["profile"]].lower(),
            manifest_sha256=r["manifest_sha256"],
            signature_artifact_sha256=self.registry["signature"],
            registry_objects=self.registry["objects"],
            trust=trust,
            trust_sha384=checksum(trust),
            files_sha384=self.pin,
        )

    def fault_review(self, directory, saved, retirement, identity):
        raw = bounded(directory / "fault-pins.json", 2 << 20)
        pins = json.loads(raw)
        check(
            pins["job"] == identity["job"]
            and pins["allocation"] == saved["arm"]
            and pins["retirement"] == retirement
            and pins["scenario"] == saved["ticket"]["request"]["scenario"],
            "fault pins belong to another job",
        )
        mode = observe(directory / "fault", pins)
        # The signed key-release checkpoint is replayed offline with the approved
        # release verifier: aks_fault.py fault fault-pins.json (plus its pin).
        return dict(
            identity,
            status="FAULT",
            scenario=pins["scenario"],
            checkpoint=mode,
            fault_pins_sha384=digest(raw),
            attempt_id=pins["attempt_id"],
            container_id=pins["container_id"],
            signed_release="offline",
        )

    def selection(self, saved, issuer, challenge=None):
        """The registered Pod and VM, checked against the ticket and ARM observation.

        challenge is None only for a qualification fault, which ends before registration."""
        arm, ticket = saved["arm"], saved["ticket"]
        r = ticket["request"]
        b = issuer["binding"]
        vm = {k: arm[k].lower() for k in ("resource_id", "vm_id")}
        gallery = self.scheduler["gallery"]
        scope = {
            k: r[k]
            for k in ("name", "namespace", "uid", "container_name", "image", "manifest_sha256", "config_sha256")
        }
        scope.update(
            sandbox_id=arm["sandbox"], internal_image=self.repository + "@sha256:" + r["manifest_sha256"]
        )
        expected = dict(
            vm,
            private_ip=arm["private_ip"],
            sandbox_id=arm["sandbox"],
            image_version_id=gallery[r["profile"]].lower(),
            size=gallery["sku"].lower(),
            location=gallery["region"].lower(),
        )
        check(
            b["job_id"] == ticket["job"]
            and all(b["caa"][k] == v for k, v in expected.items())
            and all(b["pod"][k] == v for k, v in scope.items())
            and (
                challenge is None
                or challenge["signed_intent"] == issuer["intent"] and challenge["attempt_id"] == b["attempt_id"]
            ),
            "wrong allocation or registration",
        )
        return scope, vm

    def inputs(self, saved, retirement, controller, issuer, challenge):
        ticket = saved["ticket"]
        r = ticket["request"]
        b = issuer["binding"]
        scope, vm = self.selection(saved, issuer, challenge)
        base = json.loads(self.policy)
        hardware = base["hardware"]
        check(
            controller["state"] == "complete" and controller["guest"]["guest"]["attempt_id"] == b["attempt_id"],
            "wrong allocation or registration",
        )
        trust = dict(base, hardware=dict(hardware, vm=vm))
        entries = {
            "policy.json": self.policy,
            "collector.pem": self.key,
            "trust.json": encode(trust),
            "challenge.json": encode(challenge),
            "issuer-confirmed.json": encode(issuer),
            "retirement-proven.json": encode(retirement),
            "guest.json": encode(controller["guest"]),
            "stop.json": encode(controller["stop"]),
        }
        pins = dict(
            job=ticket["job"],
            selection=scope,
            vm=vm,
            node_identity=r["node"],
            boot={k: hardware[k] for k in ("uki_pe_sha256", "boot_pcrs_hex", "secure_boot_db_signer_sha256")},
            runtime_manifest_sha384=self.pin,
            confirmed=checksum(issuer),
            guest=checksum(controller["guest"]),
            retirement=checksum(retirement),
            stop=checksum(controller["stop"]),
            witness=checksum(saved),
        )
        for key in ("policy.json", "trust.json", "collector.pem", "challenge.json"):
            pins[key] = digest(entries[key])
        entries["pins.json"] = encode(pins)
        return entries

    def review(self, directory, saved, retirement, identity):
        inputs = directory / "independent"

        def read(name):
            return json.loads(bounded(inputs / (name + ".json"), 2 << 20))

        stop, issuer = read("stop"), read("issuer-confirmed")
        original = self.inputs(
            saved, retirement, dict(state="complete", guest=read("guest"), stop=stop), issuer, read("challenge")
        )
        for name, data in original.items():
            path = inputs / name
            check(not path.is_symlink() and bounded(path, 2 << 20) == data, "changed independent inputs")
        pin = digest(original["pins.json"])
        runtime_pins(self.runtime, self.manifest, self.pin)
        replay = audit(
            [directory], [pin], self.runtime, self.manifest, sidecar=self.options.get("sidecar", False)
        )
        (item,) = replay["results"]
        check(
            stop["uid"] == item["uid"]
            and stop["attempt_id"] == item["attempt_id"]
            and stop["event_id"] == item["event_id"]
            and stop["container_id"] == item["container_id"]
            and stop["guest_ack_sha384"] == digest(original["guest.json"])
            and type(stop["stop"]) is int
            and issuer["readback"]["observed_at_unix"] <= stop["stop"] <= instant(retirement["checked_utc"])
            and stop["liveness"] in ("PASS", "FAIL"),
            "unrelated controller completion",
        )
        return dict(
            identity,
            status=stop["liveness"],
            pins_sha384=pin,
            replay=replay,
            liveness=stop["liveness"],
            stop_sha384=checksum(stop),
        )
