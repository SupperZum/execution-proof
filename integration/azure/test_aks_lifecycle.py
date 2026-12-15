from copy import deepcopy
from datetime import datetime, timezone
import unittest

from aks_lifecycle import allocation, retired


def iso(second):
    return datetime.fromtimestamp(second, timezone.utc).isoformat()


def retirement(uid, resource, vm_id, at):
    def event(op, when):
        return dict(
            id=resource,
            c=op + "-operation",
            s="Succeeded",
            t=iso(when),
            op="Microsoft.Compute/virtualMachines/" + op,
        )

    return dict(
        status="PASS",
        uid=uid,
        vm=resource,
        vm_id=vm_id,
        checked_utc=iso(at + 3),
        exact_events=[event("write", at - 5), event("delete", at + 2)],
        pod_and_peerpod_absent=True,
        **{k: [404, "ResourceNotFound"] for k in ("vm_get", "disk_get", "nic_get")},
    )


class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.uid = "53041ede-d031-11ee-a506-0242ac120001"
        self.vm = "53041ede-d031-11ee-a506-0242ac120002"
        self.scope = "/subscriptions/53041ede-d031-11ee-a506-0242ac120003/resourceGroups/group"
        self.name, self.sandbox = "app", "a" * 64
        base = self.scope + "/providers/"
        suffix = "podvm-app-aaaaaaaa"
        self.resource = base + "Microsoft.Compute/virtualMachines/" + suffix
        self.row = dict(
            pod_uid=self.uid,
            vm_id=self.vm,
            state="Succeeded",
            sandbox=self.sandbox,
            resource_id=self.resource,
            disk=base + "Microsoft.Compute/disks/" + suffix + "-disk",
            nic=base + "Microsoft.Network/networkInterfaces/" + suffix + "-net-0",
        )
        self.proof = retirement(self.uid, self.resource, self.vm, 1000)

    def test_same_arm_id_replacement_and_unrelated_resources(self):
        args = self.scope, self.name, self.uid, self.sandbox
        self.assertEqual(allocation(*args, self.row), self.resource.lower())
        for key in ("resource_id", "disk", "nic", "sandbox", "pod_uid", "state"):
            bad = self.row[key].replace("/group/", "/other/") if "/" in self.row[key] else "wrong"
            with self.subTest(field=key), self.assertRaises(ValueError):
                allocation(*args, dict(self.row, **{key: bad}))
        with self.assertRaises(ValueError):
            retired(self.uid, self.resource, self.uid, self.proof, after=1000)

    def test_retirement_requires_three_exact_absences_and_complete_activity(self):
        def check(proof):
            return retired(self.uid, self.resource, self.vm, proof, after=1000)

        self.assertEqual(check(self.proof), 1003)
        for key in ("vm_get", "disk_get", "nic_get"):
            for response in ([404], [403, "AuthorizationFailed"], [404, "ResourceGroupNotFound"]):
                with self.subTest(field=key, response=response), self.assertRaises(ValueError):
                    check(dict(self.proof, **{key: response}))
        for key, bad in (
            ("pod_and_peerpod_absent", 1),
            ("checked_utc", iso(990)),
            ("uid", self.vm),
            ("exact_events", []),
            ("status", "NOT PROVEN"),
        ):
            with self.assertRaises(ValueError):
                check(dict(self.proof, **{key: bad}))
        for key, bad in (
            ("t", iso(999)),
            ("t", iso(1004)),
            ("c", ""),
            ("s", "Accepted"),
            ("id", self.resource + "-other"),
            ("op", "unrelated"),
        ):
            changed = deepcopy(self.proof)
            changed["exact_events"][1][key] = bad
            with self.subTest(field=key), self.assertRaises(ValueError):
                check(changed)
        self.proof["exact_events"].append(dict(self.proof["exact_events"][0], c="new"))
        with self.assertRaises(ValueError):
            check(self.proof)
