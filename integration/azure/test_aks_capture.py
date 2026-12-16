"""Read back a retired A, B and A-prime over separate, authenticated endpoints."""

from contextlib import closing
from copy import deepcopy
import json
from pathlib import Path
from threading import Thread
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives import hashes

from aks_audit import audit
from aks_capture import Capture
from aks_queue import checksum, encode
from aks_services import PREFIX, READBACK_ROLES, server
from aks_witness import Witness
from collector import digest
from tls_api import Endpoint, service
import test_aks_audit
from test_tls_api import issue


def fingerprint(cert):
    return cert.fingerprint(hashes.SHA256()).hex()


def read(path):
    return json.loads(path.read_bytes())


class Reader(unittest.TestCase):
    def setUp(self):
        f = self.fixture = test_aks_audit.Auditor()
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.state = f.root / "witness"
        self.state.mkdir(mode=0o700)
        self.replies = {}
        self.files = {}
        for case in f.cases:
            inputs = case / "independent"
            confirmed = read(inputs / "issuer-confirmed.json")
            guest = read(inputs / "guest.json")
            b = confirmed["binding"]
            attempt = b["attempt_id"]
            stop = dict(
                uid=b["pod"]["uid"],
                attempt_id=attempt,
                container_id=b["caa"]["container_id"],
                event_id=read(case / "collector/verdict.json")["event_id"],
                guest_ack_sha384=checksum(guest),
                liveness="PASS",
                stop=confirmed["readback"]["observed_at_unix"] + 1,
            )
            self.replies[case.name] = {
                "read-controller": dict(state="complete", stop=stop, guest=guest),
                "read-verifier": read(inputs / "challenge.json"),
                "read-pod-issuer": confirmed,
            }
            self.files[attempt] = case / "collector"
        self.fetches = []
        self.pending = None
        self.base = f.root
        self.ca = issue(f.root, "ca")
        self.clients = {n: fingerprint(issue(f.root, n, self.ca)[0]) for n in ("worker", "reader", "archive")}
        self.roles = {}
        for name in READBACK_ROLES:
            opts = self.listener()
            opts.update(
                role=name,
                deployment=checksum(f.policy),
                worker_der_sha256=self.clients["worker"],
                auditor_der_sha256=self.clients["reader"],
            )
            http = server(opts, f.policy, self.answer)
            self.roles[name] = self.start(http, "reader", name)
        routes = self.base / "routes.json"
        routes.write_bytes(encode(self.roles))
        opts = self.listener()
        opts["clients"] = {self.clients["archive"]: dict(roles=["reader"], attempts=list(self.files))}
        archive = self.base / "collector.json"
        archive.write_bytes(encode(opts))
        store = Mock()
        store.fetch.side_effect = self.fetch
        remote = self.start(service(archive, store, f.key, None), "archive", "objects")
        self.options = dict(
            runtime=str(f.root),
            manifest=str(f.manifest),
            runtime_manifest_sha384=digest(f.manifest.read_bytes()),
            registry_repository="private/app",
            server_der_sha256=remote["server_der_sha256"],
        )
        for name, path in (
            ("public_key", inputs / "collector.pem"),
            ("policy", inputs / "policy.json"),
            ("endpoint", Path(remote["tls"])),
            ("routes", routes),
        ):
            self.options[name] = str(path)
            self.options[name + "_sha384"] = digest(path.read_bytes())
        self.enterContext(patch("aks_capture.runtime_pins"))
        self.capture = Capture(self.options, f.policy)
        self.observer = Mock(policy=f.policy)
        self.observer.clock.return_value = 2000
        self.witness = Witness(self.observer, self.state, capture=self.capture)

    def listener(self):
        self.cert = issue(self.base, "server", self.ca)[0]
        return dict(
            host="127.0.0.1",
            port=0,
            client_ca=str(self.base / "ca.crt"),
            cert=str(self.base / "server.crt"),
            key=str(self.base / "server.key"),
        )

    def start(self, http, client, name):
        self.addCleanup(http.server_close)
        thread = Thread(target=http.serve_forever, args=(0.02,))
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(http.shutdown)
        path = self.base / (name + ".tls")
        path.write_bytes(
            encode(
                dict(
                    url="https://127.0.0.1:" + str(http.server_port),
                    ca=str(self.base / "ca.crt"),
                    cert=str(self.base / (client + ".crt")),
                    key=str(self.base / (client + ".key")),
                )
            )
        )
        return dict(tls=str(path), server_der_sha256=fingerprint(self.cert))

    def answer(self, action, ticket, **fields):
        return self.replies[ticket["job"]][action]

    def fetch(self, attempt, name):
        self.fetches.append((attempt, name))
        if name == self.pending:
            return None
        return (self.files[attempt] / (name + ".json")).read_bytes()

    def observe(self, index=0):
        case = self.fixture.cases[index]
        ticket, observed = self.fixture.jobs[case.name]
        self.observer.observe.return_value = observed
        self.observer.retirement.return_value = read(case / "independent/retirement-proven.json")
        self.assertEqual(self.witness("witness", ticket, sandbox=observed["arm"]["sandbox"]), observed)
        return self.state / case.name, lambda: self.witness("retirement", ticket, arm=observed["arm"])

    def test_one_immutable_read_after_retirement_then_offline_matrix(self):
        cases, pins = [], []
        for index in range(3):
            path, finish = self.observe(index)
            self.assertEqual(finish()["status"], "PASS")
            self.assertEqual(len(self.fetches), 5 * (index + 1))
            cases.append(path)
            outcome = read(path / "audit.json")
            self.assertEqual(outcome["status"], "PASS")
            pins.append(outcome["pins_sha384"])
            del self.replies[path.name]
            self.assertEqual(finish()["status"], "PASS")
            self.assertEqual(len(self.fetches), 5 * (index + 1))
        result = audit(cases, pins, self.fixture.root, self.fixture.manifest)
        self.assertEqual((result["claims"], result["rejected_cross_attempt"]), (3, 6))
        (path / "independent/stop.json").write_bytes(b"{}")
        with self.assertRaises(ValueError):
            finish()

    def test_partial_fetch_retry_and_foreign_or_unavailable_inputs(self):
        path, finish = self.observe()
        original = deepcopy(self.replies[path.name])
        self.replies[path.name]["read-verifier"] = None
        self.assertIsNone(finish())
        # Registered but not yet confirmed after exec: an executed workload waits.
        self.replies[path.name] = deepcopy(original)
        self.replies[path.name]["read-pod-issuer"] = dict(original["read-pod-issuer"], readback=None)
        self.assertIsNone(finish())
        self.replies[path.name] = deepcopy(original)
        self.replies[path.name]["read-verifier"] = None
        self.replies[path.name]["read-verifier"] = self.replies[self.fixture.cases[1].name]["read-verifier"]
        with self.assertRaisesRegex(ValueError, "wrong allocation"):
            finish()
        self.assertFalse(self.fetches)
        self.replies[path.name] = original
        self.pending = "challenge"
        with self.assertRaisesRegex(ValueError, "challenge HTTP"):
            finish()
        self.assertTrue((path / "retirement.json").exists())
        for target in ("collector", "independent", "audit.json"):
            self.assertFalse((path / target).exists())
        self.pending = None
        self.assertEqual(finish()["status"], "PASS")
        self.assertEqual(read(path / "audit.json")["status"], "PASS")
        self.assertEqual(self.observer.retirement.call_count, 1)

    def test_readback_and_launch_are_disjoint_at_the_server(self):
        cfg = read(Path(self.roles["controller"]["tls"]))
        for name, action in (
            ("worker", "read-controller"),
            ("reader", "activate"),
            ("archive", "read-controller"),
        ):
            settings = dict(cfg, cert=str(self.base / (name + ".crt")), key=str(self.base / (name + ".key")))
            test = self.base / "probe.json"
            test.write_bytes(encode(settings))
            with closing(Endpoint(test).connection()) as conn:
                conn.request("POST", PREFIX + action, b"{}")
                self.assertEqual(conn.getresponse().status, 403)
        with self.assertRaisesRegex(ValueError, "caller scope"):
            self.capture.reader.call("activate", {})
        with self.assertRaisesRegex(ValueError, "overlapping"):
            server(
                dict(
                    self.listener(),
                    deployment=checksum(self.fixture.policy),
                    role="controller",
                    worker_der_sha256=self.clients["worker"],
                    auditor_der_sha256=self.clients["worker"],
                ),
                self.fixture.policy,
                self.answer,
            )

    def test_no_success_with_foreign_collector_stop_or_mutated_config(self):
        path, finish = self.observe()
        self.capture.server = "1" * 64
        with self.assertRaisesRegex(ValueError, "Collector peer"):
            finish()
        self.assertFalse(self.fetches)
        self.capture.server = self.options["server_der_sha256"]
        self.replies[path.name]["read-controller"]["stop"]["container_id"] = "a" * 64
        with self.assertRaisesRegex(ValueError, "controller completion"):
            finish()
        self.assertFalse((path / "audit.json").exists())
        for key in ("policy", "routes", "public_key"):
            with self.assertRaisesRegex(ValueError, "auditor input"):
                Capture(dict(self.options, **{key + "_sha384": "1" * 96}), self.fixture.policy)

    def test_retirement_itself_never_proves_a_lost_session(self):
        for i, state in enumerate(("not-dispatched", "failed", "lost")):
            path, finish = self.observe(i)
            self.replies[path.name] = {"read-controller": {"state": state}}
            self.assertEqual(finish()["status"], "PASS")
            self.assertEqual(read(path / "audit.json")["status"], "NOT PROVEN")
            self.assertFalse(self.fetches)
