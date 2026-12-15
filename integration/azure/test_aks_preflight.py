from io import BytesIO
import json
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from aks_preflight import combine, collector_probe, node_probe, staging
from aks_queue import checksum
from aks_readiness import worker_ready
from aks_scheduler import reservation
from aks_service import create
import test_aks_config
from test_aks_lifecycle import iso
from test_aks_scheduler import Api, fixture, probes, uid


class Readiness(unittest.TestCase):
    def setUp(self):
        policy, _ = fixture(1000)
        api = Api(policy, 1000)
        self.p, self.api = policy, api
        self.pod = api.pod["metadata"]["uid"]
        container = api.caa["spec"]["containers"][0]
        container["readinessProbe"] = {"exec": {"command": ["/opt/onb17/bin/azure-aks-ready"]}}
        container["env"].append(dict(name="AZURE_SNP_OUTSIDE_IMAGE_ID", value=policy["gallery"]["outside"]))
        request = reservation(policy, "app", self.pod, 1000)
        self.ticket = dict(request=request, job="aks-" + checksum(request)[:28], issued=1000, expires=1300)
        self.facts = probes(policy, self.ticket, api.caa, 1006)
        self.raw = dict(
            self.facts["gallery"]["probe"],
            uid=api.caa["metadata"]["uid"],
            node="worker",
            boot_id=policy["node"]["bootID"],
        )
        self.reader = Mock(api=api, policy=policy)
        self.reader.arm.fetch.return_value = {"id": policy["gallery"]["outside"]}
        self.reader.clock.return_value = 1006

    def check(self):
        with patch("aks_preflight.readiness", return_value={"node": self.p["node"], "probe": self.raw}):
            return node_probe(self.reader, self.ticket, "tls")

    def test_shared_host_requires_distinct_attached_observers(self):
        from aks_readiness import controller

        pins = self.p["controller"]
        pins["canary"] = pins["controller"]
        proof = probes(self.p, self.ticket, self.api.caa, 1006)["controller"]
        issuer = dict(client=uid(), object=uid())
        clients = {"controller": pins["identity"], "retirement": pins["identity"], "pod-issuer": issuer}
        proof["attachments"] = {
            pins["identity"]["client"]: pins["identity"]["object"],
            issuer["client"]: issuer["object"],
            uid(): uid(),
            uid(): uid(),
        }
        args = self.p["scope"], pins, proof, 1007
        controller(*args, clients=clients)
        with self.assertRaises(ValueError):
            controller(*args)
        original = proof["attachments"][issuer["client"]]
        proof["attachments"][issuer["client"]] = uid()
        with self.assertRaises(ValueError):
            controller(*args, clients=clients)
        proof["attachments"][issuer["client"]] = original
        proof["canary"] = dict(proof["canary"], vm_id=uid())
        with self.assertRaises(ValueError):
            controller(*args, clients=clients)

    def test_reacquire_only_the_current_caa_after_reservation(self):
        result = self.check()
        facts = self.facts["environment"]
        control = dict(
            controller=self.facts["controller"],
            **{
                k: facts[k]
                for k in (
                    "private_transport",
                    "collector_sender_mtls",
                    "controller_environment",
                    "pod_uid",
                    "checked_utc",
                )
            },
        )
        with (
            patch("aks_preflight.unit", return_value="active"),
            patch("aks_preflight.time.time", return_value=1006),
        ):
            collector = collector_probe(self.ticket)
        signing = {
            name: dict(role=name, keys=keys, pod_uid=self.pod, checked_utc=iso(1006))
            for name, keys in facts["signing"].items()
        }
        data = combine(self.ticket, result, collector, control, signing, now=1007)
        worker_ready(self.api, self.p, self.ticket, data, 1008)
        with self.assertRaises(ValueError):
            combine(self.ticket, result, dict(collector, pod_uid=uid()), control, signing, now=1007)
        with self.assertRaises(ValueError):
            combine(self.ticket, result, collector, dict(control, checked_utc=iso(999)), signing, now=1007)
        with self.assertRaises(ValueError):
            combine(
                self.ticket,
                result,
                collector,
                control,
                dict(signing, authority=signing["collector"]),
                now=1007,
            )
        with self.assertRaises(ValueError):
            combine(self.ticket, result, collector, control, {}, now=1007)
        with patch.dict(self.raw, started_utc=iso(999)):
            self.assertIsNone(self.check())
        with patch.dict(self.raw, uid=uid()), self.assertRaises(ValueError):
            self.check()
        with patch.dict(self.raw["results"]["outside"], http=404), self.assertRaises(ValueError):
            self.check()
        self.reader.arm.fetch.return_value = {"id": self.p["gallery"]["stock"]}
        with self.assertRaises(ValueError):
            self.check()

    def test_no_access_when_preflight_collector_or_relay_down(self):
        for vals in (["inactive"], ["active", "inactive"]):
            with patch("aks_preflight.unit", side_effect=vals), self.assertRaises(ValueError):
                collector_probe(self.ticket)

    def test_staging_removes_only_its_own_marker_and_requires_final_readback(self):
        options = dict(
            storage_account="aksstaging",
            storage_ip="10.0.0.5",
            api_name="api.cluster.test",
            api_ip="10.0.0.4",
            ca="fixture",
        )
        self.enterContext(patch("aks_preflight.private_host"))
        self.enterContext(patch("aks_preflight.socket.create_connection"))
        self.enterContext(patch("aks_preflight.ssl.create_default_context"))
        opener = Mock()
        self.enterContext(patch("aks_preflight._managed_session", return_value=(opener, {})))

        def call(request, timeout):
            method = request.get_method()
            if method == "HEAD":
                raise HTTPError("test", 404, "fixture", {"x-ms-error-code": "BlobNotFound"}, BytesIO())
            data = BytesIO()
            data.headers = {"ETag": '"current"'}
            data.status = {"GET": 200, "PUT": 201, "DELETE": 202}[method]
            if method == "PUT":
                self.assertEqual(request.get_header("If-none-match"), "*")
                self.marker = request.data
            if method == "GET":
                data.write(self.marker)
                data.seek(0)
            if method == "DELETE":
                self.assertEqual(request.get_header("If-match"), '"current"')
            return data

        opener.open.side_effect = call
        staging(options, uid())
        ops = [c.args[0] for c in opener.open.call_args_list]
        self.assertEqual([r.get_method() for r in ops], ["PUT", "GET", "DELETE", "HEAD"])
        self.assertEqual(len({r.full_url for r in ops}), 1)

        def ambiguous(request, timeout):
            if request.get_method() == "HEAD":
                raise HTTPError("test", 404, "ambiguous", {}, BytesIO())
            return call(request, timeout)

        opener.open.side_effect = ambiguous
        with self.assertRaisesRegex(ValueError, "ambiguous staging"):
            staging(options, uid())


class AgentOptions(unittest.TestCase):
    def test_role_scoped_inputs(self):
        fixture = test_aks_config.LocalConfiguration()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        p = fixture.policy
        pin = checksum(p)
        clients = json.loads((fixture.root / "stand.json").read_bytes())["deployment"]["clients"]
        self.enterContext(patch("aks_service.Kubernetes"))
        self.enterContext(patch("aks_role_access.install"))
        self.enterContext(patch("aks_role_access.check_identity"))
        self.enterContext(patch("aks_capture.Capture"))
        self.enterContext(patch("aks_service.STATE_ROOT", fixture.root))
        self.enterContext(patch("aks_programs.Programs.render"))
        self.enterContext(patch("aks_programs.unit"))
        for role in (*p["packages"], "auditor"):
            state = fixture.root / ("onb17-" + role) / "control"
            state.mkdir(mode=0o700, parents=True)
            root = fixture.root / role
            cfg = dict(role=role, state=str(state), deployment=pin, tls=dict(role=role, deployment=pin))
            cfg["control_namespace"] = "control"
            if role in ("controller", "pod-issuer"):
                cfg["pod_api"] = {}
            if role in ("controller", "verifier", "pod-issuer"):
                cfg["tls"]["auditor_der_sha256"] = "1" * 64
            if role == "auditor":
                cfg["audit"] = {}
            if role != "auditor":
                cfg.update(
                    inputs=str(root),
                    pki=str(root / "tls"),
                    stand=fixture.pin,
                    package=str(fixture.root / (role + ".package")),
                )
            if role in ("controller", "verifier", "auditor"):
                cfg["api"] = {}
            if role in ("verifier", "auditor"):
                cfg.update(
                    arm_reader=clients.get(role, uid()),
                    subnet=p["scope"] + "/providers/microsoft.network/virtualnetworks/test/subnets/guests",
                )
            self.assertTrue(callable(create(cfg, p)))
            if role != "auditor":
                with self.assertRaisesRegex(ValueError, "wrong role state location"):
                    create(dict(cfg, state=str(fixture.root)), p)
            with self.assertRaises(ValueError):
                create(dict(cfg, tls=dict(cfg["tls"], role="other")), p)
            if role == "auditor":
                with self.assertRaises(ValueError):
                    create(dict(cfg, package="other"), p)
            with self.assertRaises(ValueError):
                create(dict(cfg, arm_reader=p["gallery"]["client"]), p)
