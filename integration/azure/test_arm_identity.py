import io
import json
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import arm_identity


SUBSCRIPTION = "01234567-89ab-4def-8123-456789abcdef"
GROUP = "/subscriptions/" + SUBSCRIPTION + "/resourcegroups/proof"
VM = GROUP + "/providers/microsoft.compute/virtualmachines/snp-a"
IMAGE = GROUP + "/providers/microsoft.compute/galleries/images1/images/snp/versions/1.0.0"
VM_ID = "01234567-89ab-4def-abcd-456789abcdef"


class ManagedReadback(unittest.TestCase):
    def document(self):
        return {
            "id": VM,
            "location": "eastus",
            "properties": {
                "vmId": VM_ID, "provisioningState": "Succeeded",
                "hardwareProfile": {"vmSize": "Standard_DC2as_v5"},
                "storageProfile": {"imageReference": {"id": IMAGE}},
                "securityProfile": {
                    "securityType": "ConfidentialVM",
                    "uefiSettings": {"secureBootEnabled": True, "vTpmEnabled": True},
                },
            },
        }

    @patch("arm_identity.build_opener")
    def test_managed_identity_selects_a_fresh_arm_read(self, opener):
        opener.return_value.open.side_effect = [
            io.BytesIO(b'{"token_type":"Bearer","access_token":"test.arm.jwt"}'),
            io.BytesIO(json.dumps(self.document()).encode()),
        ]
        readback = arm_identity.readback(
            VM.upper(), IMAGE, "eastus", "Standard_DC2as_v5",
            managed_identity=True, client_id=VM_ID,
        )
        self.assertEqual(readback["vm"], {"resource_id": VM, "vm_id": VM_ID})
        imds, arm = [call.args[0] for call in opener.return_value.open.call_args_list]
        self.assertEqual(urlsplit(imds.full_url).hostname, "169.254.169.254")
        self.assertEqual(imds.get_header("Metadata"), "true")
        parameters = parse_qs(urlsplit(imds.full_url).query)
        self.assertEqual(parameters["client_id"], [VM_ID])
        self.assertEqual(parameters["resource"], ["https://management.azure.com"])
        self.assertEqual(urlsplit(arm.full_url).hostname, "management.azure.com")
        self.assertEqual(urlsplit(arm.full_url).path, VM)
        self.assertEqual(arm.get_header("Authorization"), "Bearer test.arm.jwt")

    @patch("arm_identity._managed_readback")
    def test_rejects_other_vm_image_security_and_invalid_target(self, read):
        for changes in (
            {"id": VM.replace("snp-a", "snp-b")},
            {"storageProfile": {"imageReference": {"id": IMAGE.replace("1.0.0", "1.0.1")}}},
            {"securityProfile": {"securityType": "TrustedLaunch", "uefiSettings": {}}},
        ):
            with self.subTest(changes=changes):
                document = self.document()
                read.return_value = {
                    **document["properties"], "id": document["id"],
                    "location": document["location"], **changes,
                }
                with self.assertRaises(ValueError):
                    arm_identity.readback(VM, IMAGE, "eastus", "Standard_DC2as_v5", managed_identity=True)
        read.reset_mock()
        with self.assertRaises(ValueError):
            arm_identity.readback(VM + "/other", IMAGE, "eastus", "Standard_DC2as_v5", managed_identity=True)
        read.assert_not_called()

    @patch("arm_identity.time.sleep")
    @patch("arm_identity.build_opener")
    def test_power_state_waits_for_the_previous_boot_to_stop(self, opener, sleep):
        opener.return_value.open.side_effect = [
            io.BytesIO(b'{"token_type":"Bearer","access_token":"test.arm.jwt"}'),
            io.BytesIO(b'{"vmAgent":{}}'),
            io.BytesIO(b'{"statuses":[{"code":"PowerState/stopping"}]}'),
            io.BytesIO(b'{"statuses":[{"code":"PowerState/stopped"}]}'),
        ]
        arm_identity.wait_for_stopped_vm(VM.upper(), client_id=VM_ID)
        calls = opener.return_value.open.call_args_list
        self.assertEqual(len(calls), 4)
        for call in calls[1:]:
            request = call.args[0]
            self.assertEqual(urlsplit(request.full_url).path, VM + "/instanceView")
            self.assertEqual(request.get_header("Authorization"), "Bearer test.arm.jwt")
        self.assertEqual(sleep.call_args_list, [unittest.mock.call(2)] * 2)

    @patch("arm_identity.time.sleep")
    @patch("arm_identity.build_opener")
    def test_deleted_vm_ends_the_guest_only_when_the_owner_deletes_it(self, opener, sleep):
        from urllib.error import HTTPError

        def answers():
            return [
                io.BytesIO(b'{"token_type":"Bearer","access_token":"test.arm.jwt"}'),
                io.BytesIO(b'{"statuses":[{"code":"PowerState/running"}]}'),
                HTTPError(VM + "/instanceView", 404, "Not Found", {}, None),
            ]
        # CAA removes an AKS PodVM as soon as its Pod ends, right after Stop.
        opener.return_value.open.side_effect = answers()
        self.assertEqual(arm_identity.wait_for_stopped_vm(VM, client_id=VM_ID, deletion_ends_guest=True), "deleted")
        # Compute keeps its enrolled VM: a missing VM is still an error there.
        opener.return_value.open.side_effect = answers()
        with self.assertRaises(HTTPError):
            arm_identity.wait_for_stopped_vm(VM, client_id=VM_ID)
        # Other ARM failures are never read as deletion.
        opener.return_value.open.side_effect = [
            io.BytesIO(b'{"token_type":"Bearer","access_token":"test.arm.jwt"}'),
            HTTPError(VM + "/instanceView", 403, "Forbidden", {}, None),
        ]
        with self.assertRaises(HTTPError):
            arm_identity.wait_for_stopped_vm(VM, client_id=VM_ID, deletion_ends_guest=True)


if __name__ == "__main__":
    unittest.main()
