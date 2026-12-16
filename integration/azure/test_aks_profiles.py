"""Fault scenarios on one AKS deployment: signed Pod binding, CAA profile switch and KBS control."""

from copy import deepcopy
from hashlib import sha384
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

import aks_kbs
from aks_hosts import kbs_units
from aks_node import resources
from aks_queue import checksum
from aks_readiness import GALLERY_READER, worker_ready
from aks_scheduler import policy_check, reservation
from qualification.release_log import attempt_rows, observation
from test_aks_node import inputs
from test_aks_scheduler import Api, caa_pod, fixture, probes, uid
from test_aks_lifecycle import iso


def with_fault(policy, scenario="post-pull-eperm"):
    pins = policy["gallery"]
    image = pins["stock"].rsplit("/versions/", 1)[0] + "fault"
    pins["fault"] = image + "/versions/1.0.0"
    pins["assignments"]["fault"] = dict(
        principal=pins["object"],
        role=GALLERY_READER,
        id=image + "/providers/microsoft.authorization/roleassignments/" + uid(),
    )
    policy["scenarios"] = {"app": scenario}
    return policy


def ticket_for(policy, pod_uid, now):
    request = reservation(policy, "app", pod_uid, now)
    return dict(request=request, job="aks-" + checksum(request)[:28], issued=now, expires=now + 300)


def switched(api, policy, profile, name):
    """Model the DaemonSet rollout: a new CAA Pod with a new name and container."""
    pins = policy["gallery"]
    pod = caa_pod(pins, policy["node"]["name"])
    pod["metadata"].update(uid=uid(), name=pins["daemonset"] + "-" + name)
    pod["spec"]["containers"][0]["env"] = [
        dict(row, value=pins[profile]) if row["name"] == "AZURE_IMAGE_ID" else row
        for row in pod["spec"]["containers"][0]["env"]
    ]
    pod["status"]["containerStatuses"][0]["containerID"] = "containerd://" + name[0] * 64
    api.caa = pod
    return pod


def evidence(policy, ticket, caa, now, profile):
    ready = probes(policy, ticket, caa, now)
    gallery = ready["gallery"]
    gallery["profile"] = profile
    image = policy["gallery"][profile]
    gallery["probe"].update(active=image)
    gallery["probe"]["results"]["stock"].update(requested_id=image, returned_id=image)
    return ready


class SignedBinding(unittest.TestCase):
    def test_policy_binds_the_scenario_to_the_pod_name(self):
        policy = with_fault(fixture(1000)[0])
        policy_check(policy, checksum(policy))
        request = reservation(policy, "app", uid(), 1000)
        self.assertEqual((request["scenario"], request["profile"]), ("post-pull-eperm", "fault"))
        stock = fixture(1000)[0]
        request = reservation(stock, "app", uid(), 1000)
        self.assertEqual((request["scenario"], request["profile"]), ("stock", "stock"))

    def test_unapproved_scenarios_are_rejected(self):
        for change in ("unknown", "missing_name", "no_fault_grant", "fault_without_grant_pin"):
            policy = with_fault(fixture(1000)[0])
            if change == "unknown":
                policy["scenarios"]["app"] = "pod-choice"
            elif change == "missing_name":
                policy["scenarios"] = {}
            elif change == "no_fault_grant":
                del policy["gallery"]["assignments"]["fault"]
            else:
                del policy["gallery"]["fault"]
            with self.subTest(change), self.assertRaises((ValueError, KeyError)):
                policy_check(policy, checksum(policy))

    def test_the_pod_cannot_choose_its_scenario(self):
        policy = with_fault(fixture(1000)[0], "kbs-denial")
        with self.assertRaises(ValueError):
            reservation(policy, "other", uid(), 1000)
        # Pod labels or annotations never enter the reservation.
        request = reservation(policy, "app", uid(), 1000)
        self.assertEqual(request["scenario"], "kbs-denial")
        self.assertEqual(request["profile"], "stock")


class ProfileSwitch(unittest.TestCase):
    def setUp(self):
        self.policy = with_fault(fixture(1000)[0])
        self.policy["scenarios"] = {"app": "post-pull-eperm"}
        self.stock_policy = fixture(1000)[0]
        self.api = Api(self.policy, 1000)

    def test_fault_ticket_opens_only_on_the_fault_caa(self):
        ticket = ticket_for(self.policy, self.api.pod["metadata"]["uid"], 1000)
        caa = switched(self.api, self.policy, "fault", "f2")
        worker_ready(self.api, self.policy, ticket, evidence(self.policy, ticket, caa, 1006, "fault"), 1007)

    def test_stock_caa_never_serves_a_fault_ticket(self):
        ticket = ticket_for(self.policy, self.api.pod["metadata"]["uid"], 1000)
        caa = self.api.caa
        for profile in ("fault", "stock"):
            with self.subTest(profile), self.assertRaises(ValueError):
                worker_ready(self.api, self.policy, ticket, evidence(self.policy, ticket, caa, 1006, profile), 1007)

    def test_fault_caa_never_serves_a_stock_ticket(self):
        policy = deepcopy(self.policy)
        policy["scenarios"] = {"app": "kbs-denial"}
        api = Api(policy, 1000)
        ticket = ticket_for(policy, api.pod["metadata"]["uid"], 1000)
        caa = switched(api, policy, "fault", "f3")
        for profile in ("stock", "fault"):
            with self.subTest(profile), self.assertRaises(ValueError):
                worker_ready(api, policy, ticket, evidence(policy, ticket, caa, 1006, profile), 1007)

    def test_probe_before_the_switch_does_not_open_the_gate(self):
        ticket = ticket_for(self.policy, self.api.pod["metadata"]["uid"], 1000)
        old = switched(self.api, self.policy, "fault", "e1")
        ready = evidence(self.policy, ticket, old, 1006, "fault")
        switched(self.api, self.policy, "fault", "d4")
        with self.assertRaisesRegex(ValueError, "CAA restarted since probe"):
            worker_ready(self.api, self.policy, ticket, ready, 1007)

    def test_rollout_with_two_caa_pods_waits(self):
        ticket = ticket_for(self.policy, self.api.pod["metadata"]["uid"], 1000)
        caa = switched(self.api, self.policy, "fault", "c5")
        ready = evidence(self.policy, ticket, caa, 1006, "fault")
        old = caa_pod(self.policy["gallery"], "worker")
        self.api.caa_pods = lambda: [old, self.api.caa]
        with self.assertRaisesRegex(ValueError, "rollout in progress"):
            worker_ready(self.api, self.policy, ticket, ready, 1007)

    def test_node_renders_only_an_approved_active_profile(self):
        spec = inputs(self.policy)
        spec["gallery"]["active_profile"] = "fault"
        daemon = resources(spec)["objects"]["items"][-2]
        env = {r["name"]: r.get("value") for r in daemon["spec"]["template"]["spec"]["containers"][0]["env"]}
        self.assertEqual(env["AZURE_IMAGE_ID"], self.policy["gallery"]["fault"])
        unapproved = inputs(self.stock_policy)
        unapproved["gallery"]["active_profile"] = "fault"
        with self.assertRaises(ValueError):
            resources(unapproved)
        foreign = deepcopy(spec)
        foreign["gallery"]["fault"] = foreign["gallery"]["outside"]
        with self.assertRaises(ValueError):
            resources(foreign)


class KbsControl(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        settings = dict(version=1, policy=dict(workload_id="snp-encrypted-oci", manifest_sha256="1" * 64))
        self.stock = json.dumps(settings).encode()
        self.control = aks_kbs.control(self.stock)

    def write(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return path

    def test_control_differs_only_in_the_expected_workload(self):
        aks_kbs.paired(self.stock, self.control)
        self.assertEqual(json.loads(self.control)["policy"]["workload_id"], aks_kbs.CONTROL_WORKLOAD)
        other = json.loads(self.control)
        other["policy"]["manifest_sha256"] = "2" * 64
        with self.assertRaises(ValueError):
            aks_kbs.paired(self.stock, json.dumps(other).encode())
        with self.assertRaises(ValueError):
            aks_kbs.control(self.control)

    def serve(self, selection):
        stock, control = self.write("kbs.json", self.stock), self.write("kbs-control.json", self.control)
        options = self.write("options", b"local-test-only")
        pins = [sha384(p.read_bytes()).hexdigest() for p in (stock, control)]
        with patch("aks_kbs.subprocess.Popen") as popen, patch("aks_kbs.sys.exit"), patch("builtins.print"):
            popen.return_value.wait.return_value = 0
            aks_kbs.serve(self.root / "server", stock, options, pins[0], control, pins[1], selection)
        return popen.call_args.args[0][2]

    def test_selection_chooses_between_pinned_configurations(self):
        selection = self.root / "selected"
        self.assertEqual(self.serve(selection), str(self.root / "kbs.json"))
        selection.write_text("control")
        self.assertEqual(self.serve(selection), str(self.root / "kbs-control.json"))
        selection.write_text("stock")
        self.assertEqual(self.serve(selection), str(self.root / "kbs.json"))
        selection.write_text("open")
        with self.assertRaises(ValueError):
            self.serve(selection)

    def test_unpinned_control_is_refused(self):
        stock, control = self.write("kbs.json", self.stock), self.write("kbs-control.json", self.control)
        with self.assertRaisesRegex(ValueError, "unapproved KBS control"):
            aks_kbs.serve(self.root / "server", stock, stock, sha384(self.stock).hexdigest(), control,
                          "0" * 96, self.root / "selected")

    def test_units_pin_both_configurations_only_when_requested(self):
        stock = "a" * 96
        unit = kbs_units(stock)["etc/systemd/system/onb17-kbs.service"][0].decode()
        self.assertNotIn("--control", unit)
        unit = kbs_units(stock, "b" * 96)["etc/systemd/system/onb17-kbs.service"][0].decode()
        self.assertIn("--control /etc/onb17-kbs/kbs-control.json --control-sha384 " + "b" * 96, unit)
        self.assertIn("--selection /etc/onb17-kbs/selected", unit)
        with self.assertRaises(ValueError):
            kbs_units(stock, stock)


def add_fault_profile(root, plan, actual, scenarios=None):
    """Approve the fault image next to stock in a prepared deployment (tests and the shared VM lab)."""
    from aks_config import GUEST, public_pins

    for name in GUEST:
        raw = (root / "aks" / name).read_bytes()
        if name == "boot-reference.json":
            raw = json.dumps(dict(json.loads(raw), uki_pe_sha256="6" * 64)).encode()
        (root / "fault").mkdir(mode=0o700, exist_ok=True)
        (root / "fault" / name).write_bytes(raw)
    stock = plan["gallery"]["stock"]
    image = stock.rsplit("/versions/", 1)[0] + "fault"
    plan["gallery"] = dict(plan["gallery"], fault=image + "/versions/1.0.0")
    grant = actual["gallery_assignment"]
    actual["fault_gallery_assignment"] = dict(
        grant,
        id=image + "/providers/microsoft.authorization/roleassignments/" + uid(),
        scope=image,
    )
    plan["scenarios"] = scenarios or {"proof-a": "kbs-denial", "proof-b": "post-pull-eperm"}
    plan["inputs"] = public_pins(root)


class FaultDeployment(unittest.TestCase):
    """One deployment with both image profiles; each approved Pod name renders its own scenario."""

    def setUp(self):
        from test_aks_deployment import prepare

        self.root, self.folder, self.plan, self.actual, self.tls = prepare(self)
        add_fault_profile(self.root, self.plan, self.actual)

    def test_scenarios_and_profiles_reach_the_role_configuration(self):
        from qualification.aks_deployment import enroll
        from qualification.host_payload import material, plan as host_plan
        from qualification.stand import read
        import test_aks_config

        result = enroll(self.root, self.plan, self.actual, self.tls)
        stand = read(self.root / "stand.json")
        self.assertEqual(stand["autonomous"]["scenarios"], ["kbs-denial", "post-pull-eperm"])
        self.assertEqual(set(stand["policy"]["profiles"]), {"stock", "fault"})
        policy = read(self.root / "scheduler-policy.json")
        self.assertEqual(policy["scenarios"], self.plan["scenarios"])
        self.assertEqual(set(policy["gallery"]["assignments"]), {"stock", "fault"})
        f = test_aks_config.LocalConfiguration()
        f.root, f.pin, f.policy = self.root, result["stand_sha384"], policy
        # Role inputs exactly as the host payload builder delivers them to the service VM.
        for role in ("controller", "pod-issuer", "authority"):
            dest = f.root / role
            dest.mkdir(mode=0o700)
            shutil.copytree(self.folder / role / "credentials", dest / "tls")
            host = result["hosts"][role]
            profile = host_plan(role, self.root, result["layout"], host["settings"], host["sha384"])
            api_ca = self.folder / "node-evidence/ca.crt" if role != "authority" else None
            files = material(profile, self.root, self.folder / role / "credentials",
                             self.folder / role / "management", api_ca)
            for name, (body, _) in files.items():
                if name.startswith("etc/onb17-managed/approved/"):
                    target = dest / name.removeprefix("etc/onb17-managed/approved/")
                    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    target.write_bytes(body)
            self.assertTrue((dest / "fault/config.json").is_file())
        for name, flag in (("proof-a", "expected_rejection"), ("proof-b", "qualification_exec_errno")):
            request = reservation(policy, name, uid(), int(__import__("time").time()))
            ticket = dict(request=request, job="aks-" + checksum(request)[:28], issued=request["created"],
                          expires=request["created"] + policy["lease_seconds"])
            from test_aks_scheduler import observed_vm

            f.request = dict(ticket=ticket, arm=observed_vm(policy, ticket, "a" * 64, request["created"])["arm"])
            out = f.render("controller", name="out-" + name)
            cfg = json.loads((out / "controller" / (ticket["job"] + ".json")).read_bytes())
            self.assertIn(flag, cfg)
            self.assertEqual(cfg["pod"]["scenario"], policy["scenarios"][name])
            other = "qualification_exec_errno" if flag == "expected_rejection" else "expected_rejection"
            self.assertNotIn(other, cfg)

    def test_payloads_carry_every_public_input_the_stand_pins(self):
        """Role payloads on the service VM and in AKS hold the fault inputs the stand pins."""
        from aks_config import public_pins
        from aks_workloads import role_inputs
        from qualification.aks_deployment import enroll
        from qualification.host_payload import material, plan as host_plan
        from qualification.stand import read

        result = enroll(self.root, self.plan, self.actual, self.tls)
        stand = read(self.root / "stand.json")
        pins = stand["autonomous"]["inputs"]
        self.assertTrue({"fault/config.json", "fault/snp-role.json", "fault/boot-reference.json"} <= set(pins))
        for role in ("controller", "pod-issuer", "authority"):
            host = result["hosts"][role]
            profile = host_plan(role, self.root, result["layout"], host["settings"], host["sha384"])
            api_ca = self.folder / "node-evidence/ca.crt" if role != "authority" else None
            files = material(profile, self.root, self.folder / role / "credentials",
                             self.folder / role / "management", api_ca)
            prefix = "etc/onb17-managed/approved/"
            delivered = Path(tempfile.mkdtemp())
            self.addCleanup(shutil.rmtree, delivered)
            for name, (body, _) in files.items():
                if name.startswith(prefix):
                    target = delivered / name.removeprefix(prefix)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(body)
            self.assertEqual(public_pins(delivered), pins, role)
        policy = read(self.root / "scheduler-policy.json")
        raw = (self.root / "stand.json").read_bytes()
        _, entries, _ = role_inputs("verifier", self.root, raw, policy, stand, result["layout"])
        self.assertTrue({"fault_config.json", "fault_snp-role.json", "fault_boot-reference.json"} <= set(entries))

    def test_fault_profile_requires_its_own_grant(self):
        from qualification.aks_deployment import enroll

        del self.actual["fault_gallery_assignment"]
        with self.assertRaises(KeyError):
            enroll(self.root, self.plan, self.actual, self.tls)
        self.actual["fault_gallery_assignment"] = dict(self.actual["gallery_assignment"])
        with self.assertRaisesRegex(ValueError, "unverified Gallery grant"):
            enroll(self.root, self.plan, self.actual, self.tls)


class SharedReleaseLog(unittest.TestCase):
    def permit(self, attempt):
        recipient = {"kty": "RSA", "n": attempt}
        return dict(authorization=dict(statement=dict(attempt_id=attempt)), recipient=recipient)

    def test_one_attempt_is_cut_from_a_shared_log(self):
        rows = []
        for attempt, status in (("a", 200), ("denied", 403), ("b", 200)):
            message = self.permit(attempt)
            row = observation(json.dumps(message).encode(), 403, b"")
            if status == 200:
                row.update(status=200, receipt_sha384="c" * 96, response_bytes=10)
            rows.append(row)
            if status == 200:
                rows.append(dict(kind="registry", namespace="blobs", sha256="d" * 64))
        raw = b"\n".join(json.dumps(r).encode() for r in rows)
        denied = rows[2]
        self.assertEqual(attempt_rows(raw, denied["authorization_sha384"]), [denied])
        first = attempt_rows(raw, rows[0]["authorization_sha384"])
        self.assertEqual(first, rows[:2])
        with self.assertRaises(ValueError):
            attempt_rows(raw + b"\n" + json.dumps(denied).encode(), denied["authorization_sha384"])
        with self.assertRaises(ValueError):
            attempt_rows(raw, "e" * 96)


if __name__ == "__main__":
    unittest.main()
