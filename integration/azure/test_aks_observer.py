"""Exercise the observer against the shape of Azure and Kubernetes readbacks."""

import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from aks_api import ApiError
from aks_lifecycle import instant
from aks_observer import ArmReader, Observer, iso
from aks_readiness import fresh
from aks_scheduler import base, reservation
from aks_queue import checksum
from aks_worker import arm_data
from aks_witness import Witness
from test_aks_scheduler import Api, fixture, observed_vm, uid


class ObservationTimeTest(unittest.TestCase):
    def test_serialized_sample_is_never_in_the_future(self):
        for now in (1797272400, 1797272400.0000007, 1797272400.9999998, 1797272400.123456):
            with self.subTest(now=now):
                stamp = iso(now)
                self.assertLessEqual(instant(stamp), now)
                self.assertLess(now - instant(stamp), 0.000001)
                self.assertEqual(fresh(stamp, now, 90), instant(stamp))
                with self.assertRaises(ValueError):
                    fresh(stamp, now - 0.000002, 90)
                with self.assertRaises(ValueError):
                    fresh(stamp, now + 91, 90)


class ModelArm:
    def __init__(self, policy, ticket, sid, now):
        self.policy, self.ticket = policy, ticket
        obj = observed_vm(policy, ticket, sid, now)
        self.arm, self.peer = obj["arm"], obj["peer"]
        self.subnet = policy["scope"] + "/providers/Microsoft.Network/virtualNetworks/test/subnets/guests"
        self.deleted = False
        self.when = now
        pins = policy["gallery"]
        v = self.arm
        self.vm = dict(
            id=v["resource_id"],
            location=v["region"],
            tags={"caa-snp-create": "d" * 32},
            properties=dict(
                provisioningState="Succeeded",
                vmId=v["vm_id"],
                hardwareProfile={"vmSize": pins["sku"]},
                storageProfile=dict(
                    imageReference=dict(id=pins["stock"]), osDisk=dict(managedDisk=dict(id=v["disk"]))
                ),
                securityProfile=dict(
                    securityType="ConfidentialVM", uefiSettings=dict(secureBootEnabled=True, vTpmEnabled=True)
                ),
                networkProfile=dict(networkInterfaces=[dict(id=v["nic"])]),
            ),
        )
        self.ip = dict(privateIPAddress=v["private_ip"], subnet={"id": self.subnet})
        self.nic = dict(
            id=v["nic"],
            properties=dict(
                provisioningState="Succeeded",
                virtualMachine=dict(id=v["resource_id"]),
                ipConfigurations=[dict(properties=self.ip)],
            ),
        )

    def resource(self, rid):
        if rid.lower() == self.policy["controller"]["canary"]["id"].lower():
            return dict(properties=dict(vmId=self.policy["controller"]["canary"]["vm_id"]))
        if self.deleted:
            return None
        return {self.arm["resource_id"].lower(): self.vm, self.arm["nic"].lower(): self.nic}[rid.lower()]

    def events(self, rid, start, end):
        return [
            dict(id=rid, t=iso(at), op="Microsoft.Compute/virtualMachines/" + op, s="Succeeded", c=op + "-1")
            for op, at in (("write", self.when), ("delete", end))
        ]


class ObserverTest(unittest.TestCase):
    def setUp(self):
        p, _ = fixture(1000)
        api = Api(p, 1000)
        api.pod["spec"].pop("schedulingGates")
        api.pod["spec"]["nodeSelector"]["kubernetes.io/hostname"] = p["node"]["name"]
        api.pod["spec"]["nodeName"] = p["node"]["name"]
        req = reservation(p, "app", api.pod["metadata"]["uid"], 1000)
        self.ticket = dict(request=req, issued=1000, expires=1300, job="aks-" + checksum(req)[:28])
        self.sid = "a" * 64
        api.slot["data"] = dict(arm_data(self.ticket, p["scope"]), sandbox=self.sid)
        self.arm = ModelArm(p, self.ticket, self.sid, 1002)

        def get(path, query=None):
            if path.endswith("/peerpods"):
                return dict(kind="PeerPodList", metadata={}, items=[] if self.arm.deleted else [self.arm.peer])
            if path == base(p) + "/pods/app" and self.arm.deleted:
                raise ApiError(404)
            return api.request(path)

        api2 = type("Reader", (), {"request": staticmethod(get)})()
        self.now = 1003
        self.reader = Observer(p, api2, self.arm, self.arm.subnet, lambda: self.now)

    def test_read_retire_and_replay(self):
        row = self.reader.observe(self.ticket, self.sid)["arm"]
        self.assertEqual(row["vm_id"], self.arm.arm["vm_id"])
        self.assertIsNone(self.reader.retirement(self.ticket, row))
        self.arm.deleted = True
        self.now += 15
        self.assertEqual(self.reader.retirement(self.ticket, row)["status"], "PASS")
        with patch.object(self.arm, "events", return_value=[]), self.assertRaises(ValueError):
            self.reader.retirement(self.ticket, row)
        with patch.object(self.arm, "resource", return_value=None), self.assertRaises(ValueError):
            self.reader.retirement(self.ticket, row)

    def test_durable_witness_cannot_be_reconstructed_from_worker_state(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))

        def call(action, **values):
            return Witness(self.reader, folder)(action, self.ticket, **values)

        original = self.reader.observe(self.ticket, self.sid)["arm"]
        with self.assertRaisesRegex(ValueError, "missing independent"):
            call("retirement", arm=original)
        call("witness", sandbox=self.sid)
        self.now += 1
        self.assertNotEqual(call("witness", sandbox=self.sid)["arm"]["observed_at"], original["observed_at"])
        with (
            patch.dict(self.arm.peer["metadata"], {"uid": uid()}),
            self.assertRaisesRegex(ValueError, "incarnation"),
        ):
            call("witness", sandbox=self.sid)
        self.arm.deleted = True
        self.now += 10
        with self.assertRaisesRegex(ValueError, "original allocation"):
            call("retirement", arm=dict(original, vm_id=uid()))
        receipt = call("retirement", arm=original)
        self.now += 5
        self.assertEqual(call("retirement", arm=original), receipt)
        with self.assertRaisesRegex(ValueError, "already retired"):
            call("witness", sandbox=self.sid)

    def test_peer_tag_security_and_network_cannot_be_substituted(self):
        properties = self.arm.vm["properties"]
        for mapping, key, value in (
            (self.arm.vm["tags"], "caa-snp-create", "3" * 32),
            (properties, "vmId", uid()),
            (properties["securityProfile"]["uefiSettings"], "vTpmEnabled", False),
            (properties["storageProfile"]["imageReference"], "id", "other"),
            (self.arm.peer["metadata"]["annotations"], "onb17.azure-snp/sandbox", "f" * 64),
            (self.arm.peer["metadata"]["ownerReferences"][0], "controller", False),
            (self.arm.ip, "publicIPAddress", {"id": "other"}),
            (self.arm.ip, "subnet", {"id": "other"}),
            (self.arm.ip, "privateIPAddress", "192.0.2.1"),
        ):
            with self.subTest(key=key), patch.dict(mapping, {key: value}), self.assertRaises(ValueError):
                self.reader.observe(self.ticket, self.sid)

    def test_only_exact_absence_and_complete_activity(self):
        reader = ArmReader(self.arm.policy["scope"], uid())
        rid = self.arm.arm["resource_id"]
        for code, reason in (
            (403, "AuthorizationFailed"),
            (404, "ResourceGroupNotFound"),
            (404, "ResourceNotFound"),
        ):
            body = io.BytesIO(json.dumps(dict(error=dict(code=reason))).encode())
            error = HTTPError("local", code, "fixture", {}, body)
            with patch.object(reader, "fetch", side_effect=error):
                if reason == "ResourceNotFound":
                    self.assertIsNone(reader.resource(rid))
                else:
                    with self.assertRaises((HTTPError, ValueError)):
                        reader.resource(rid)
        with (
            patch.object(reader, "fetch", return_value=dict(value=[], nextLink="more")),
            self.assertRaises(ValueError),
        ):
            reader.events(rid, 1000, 1100)
