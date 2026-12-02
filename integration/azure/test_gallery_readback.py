from base64 import b64encode
import unittest

from gallery_readback import DB_TEMPLATE, SECURITY_TYPE, verify


class GalleryReadback(unittest.TestCase):
    def test_pins_standalone_disk_and_persisted_db_certificate(self):
        image_id = "/subscriptions/test/resourcegroups/rg/providers/microsoft.compute/galleries/one/images/snp"
        version_id = image_id + "/versions/1.0.0"
        disk = "/subscriptions/test/resourcegroups/rg/providers/microsoft.compute/disks/source"
        image = {
            "id": image_id,
            "properties": {
                "hyperVGeneration": "V2", "osType": "Linux", "osState": "Specialized",
                "features": [{"name": "SecurityType", "value": SECURITY_TYPE}],
            },
        }
        db = [{"type": "x509", "value": [b64encode(b"selected-cert").decode()]}]
        version = {
            "id": version_id,
            "properties": {
                "provisioningState": "Succeeded",
                "storageProfile": {"osDiskImage": {"source": {"id": disk}}},
                "securityProfile": {"uefiSettings": {
                    "signatureTemplateNames": [DB_TEMPLATE], "additionalSignatures": {"db": db},
                }},
            },
        }
        self.assertEqual(verify(image, version, version_id, disk, b"selected-cert")["security_type"],
                         SECURITY_TYPE)
        with self.assertRaisesRegex(ValueError, "certificate differs"):
            verify(image, version, version_id, disk, b"foreign")
        with self.assertRaisesRegex(ValueError, "source managed disk differs"):
            verify(image, version, version_id, disk + "-other", b"selected-cert")


if __name__ == "__main__":
    unittest.main()
