"""Container replacement with new ephemeral TLS storage and the same private volume."""

from hashlib import sha384
from pathlib import Path
import json
import ssl
import tempfile
import unittest
from unittest.mock import patch

from aks_agent import RoleAgent
from aks_compact import PodPrograms, materialize
from aks_queue import checksum, encode
import test_aks_config
from tls_api import PrivateServer
from http.server import BaseHTTPRequestHandler


def installation(test):
    setup = test_aks_config.LocalConfiguration()
    setup.setUp()
    test.addCleanup(setup.doCleanups)
    doc = json.loads((setup.root / "stand.json").read_bytes())
    dep = doc["deployment"]
    workloads = {
        name: dict(
            namespace="control", account="proof-" + name, tenant=dep["tenant"], client_id=dep["clients"][name]
        )
        for name in ("collector", "verifier")
    }
    doc["autonomous"]["workloads"] = workloads
    data = encode(doc)
    for role in workloads:
        (setup.root / role / "stand.json").write_bytes(data)
    return setup, workloads, sha384(data).hexdigest()


class ClusterService(unittest.TestCase):
    def setUp(self):
        self.setup_record, self.workloads, self.pin = installation(self)
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.job = self.setup_record.request["ticket"]["job"]
        self.started = []

    def entry(self, role, identity=None):
        test = self.setup_record
        config = Path(self.enterContext(tempfile.TemporaryDirectory()))
        base = test.root / role
        data = PodPrograms(
            role,
            test.policy,
            base,
            base / "tls",
            self.pin,
            test.root / (role + ".package"),
            config=config,
            identity=identity or self.workloads[role],
            ip="10.3.3.4",
            checkpoint=self.state,
        )
        self.addCleanup(data.close)
        self.programs = data
        return RoleAgent(role, test.policy, checksum(test.policy), self.state, data)

    def local(self, config):
        def relocate(path):
            return self.programs.config / Path(path).relative_to("/etc/onb17")

        if isinstance(config, Path):
            config = json.loads(config.read_bytes())
        principal = self.programs.role
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(relocate(config["cert"]), relocate(config.get("tls_key") or config["key"]))
        context.load_verify_locations(cafile=str(relocate(config["client_ca"])))
        context.verify_mode = ssl.CERT_REQUIRED
        server = PrivateServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
        server.context = context
        self.started.append(principal)
        return server

    def test_verifier_restart_does_not_need_operator_or_a_new_ticket(self):
        self.enterContext(patch("registration_service.server", side_effect=self.local))
        agent = self.entry("verifier")
        agent.restore()
        self.assertEqual(self.started, [])
        result = agent("prepare-verifier", **self.setup_record.request)
        self.assertEqual(result["job"], self.job)
        saved = self.state / (self.job + ".public.json")
        self.assertTrue(saved.exists())
        self.assertFalse(any(b"PRIVATE KEY" in p.read_bytes() for p in self.state.iterdir()))
        old = self.programs.config
        self.programs.close()
        agent = self.entry("verifier")
        agent.restore()
        self.assertNotEqual(old, self.programs.config)
        self.assertEqual(agent("prepare-verifier", **self.setup_record.request), result)
        self.assertEqual(self.started, ["verifier", "verifier"])
        self.programs.close()
        before = saved.read_bytes()
        saved.write_bytes(b"{}")
        with self.assertRaises(ValueError):
            self.entry("verifier").restore()
        saved.write_bytes(before)
        final = self.entry("verifier")
        final.restore()
        final("finish-verifier", **self.setup_record.request, retirement_sha384="a" * 96)
        self.entry("verifier").restore()
        self.assertEqual(len(self.started), 3)

    def test_collector_is_persistent_and_never_uses_the_vm_relay(self):
        self.enterContext(patch("blob_journal.BlobJournal"))
        self.enterContext(patch("aks_compact.ReceiptSigner"))

        def local(cfg, journal, signer):
            self.assertEqual(cfg["workload_identity"], self.workloads["collector"])
            self.assertFalse({"key", "signing_agent", "signing_binary"} & cfg.keys())
            return self.local(Path(cfg["tls"]))

        self.enterContext(patch("journal_collector.listener", side_effect=local))
        # Only the fixture redirects the renderer's absolute /etc paths.
        original = Path.read_bytes

        def read(path):
            if path.is_relative_to("/etc/onb17"):
                path = self.programs.config / path.relative_to("/etc/onb17")
            return original(path)

        self.enterContext(patch.object(Path, "read_bytes", read))
        agent = self.entry("collector")
        agent.restore()
        result = agent("prepare-collector", **self.setup_record.request)
        self.programs.close()
        agent = self.entry("collector")
        agent.restore()
        self.assertEqual(agent("prepare-collector", **self.setup_record.request), result)
        agent("finish-collector", **self.setup_record.request, retirement_sha384="a" * 96)
        self.assertTrue(self.programs.ready(self.setup_record.request["ticket"]))
        self.assertEqual(self.started, ["collector", "collector"])

    def test_reject_cross_role_identity_and_foreign_projection(self):
        with self.assertRaises(ValueError):
            self.entry("verifier", identity=self.workloads["collector"])
        directory = self.state / "source"
        source = directory / "..revision"
        source.mkdir(parents=True)
        (directory / "..data").symlink_to("..revision")
        (source / "test.crt").write_bytes(b"public")
        materialize(directory, self.state / "tmpfs", {"test.crt"})
        (source / "extra").write_bytes(b"unexpected")
        with self.assertRaises(ValueError):
            materialize(directory, self.state / "tmpfs", {"test.crt"})
        self.assertEqual((self.state / "tmpfs/test.crt").stat().st_mode & 0o777, 0o600)

class CollectorProfiles(unittest.TestCase):
    """One collector serves stock and qualification-fault jobs; only the stock policy verifies exec."""

    def prepare(self, profile, policy):
        programs = PodPrograms.__new__(PodPrograms)
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        programs.role, programs.config, programs.inputs = "collector", root, root / "inputs"
        stock, fault = dict(hardware=dict(uki="stock")), dict(hardware=dict(uki="fault"))
        programs.shared_policy = sha384(encode(stock)).hexdigest()
        (root / "acceptance/job").mkdir(parents=True)
        (root / "acceptance/job/policy.json").write_bytes(encode(dict(stock=stock, fault=fault)[policy]))
        ticket = dict(job="job", request=dict(profile=profile))
        approved = {"aks": stock, "fault": fault}
        with patch.object(PodPrograms, "render"), \
                patch("aks_compact.public_policy", side_effect=lambda inputs, folder: approved[folder]):
            return programs.prepare(ticket, {})

    def test_each_profile_needs_its_own_approved_policy(self):
        for profile in ("stock", "fault"):
            self.assertEqual(self.prepare(profile, profile), {"profile": self.prepare("stock", "stock")["profile"]})
        for profile, policy in (("stock", "fault"), ("fault", "stock"), ("other", "fault")):
            with self.assertRaisesRegex(ValueError, "different Collector policy"):
                self.prepare(profile, policy)
