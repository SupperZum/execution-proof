"""Check the persisted Gen2 gallery version before creating confidential VMs."""

import argparse
import base64
from hashlib import sha384
import json
import re
import subprocess

from arm_identity import ARM, GALLERY_VERSION_ID

GALLERY_API = "2025-12-03"
SECURITY_TYPE = "TrustedLaunchAndConfidentialVmSupported"
DB_TEMPLATE = "MicrosoftUefiCertificateAuthorityTemplate"
DISK = re.compile(r"/subscriptions/[^/]+/resourcegroups/[^/]+/providers/microsoft\.compute/disks/[^/]+")
ACCOUNT = re.compile(r"/subscriptions/[^/]+/resourcegroups/[^/]+/providers/microsoft\.storage/storageaccounts/[a-z0-9]{3,24}")
BLOB = re.compile(r"https://[a-z0-9]{3,24}\.blob\.core\.windows\.net/[a-z0-9-]+/[a-zA-Z0-9._-]+")


def verify(image, version, version_id, source, expected_der, *, storage_account=None,
           public_qualification=False):
    image_id = version_id.rsplit("/versions/", 1)[0]
    if image["id"].lower() != image_id or version["id"].lower() != version_id:
        raise ValueError("gallery returned a different resource")
    definition = image["properties"]
    profile = version["properties"]
    if (definition["hyperVGeneration"] != "V2" or definition["osState"] != "Specialized"
            or definition["osType"] != "Linux" or profile["provisioningState"] != "Succeeded"):
        raise ValueError("gallery image is not a provisioned specialized Linux Gen2 image")
    kinds = [feature["value"] for feature in definition["features"]
             if feature["name"].lower() == "securitytype"]
    if kinds != [SECURITY_TYPE]:
        raise ValueError("gallery image confidential security type differs")
    origin = profile["storageProfile"]["osDiskImage"]["source"]
    if storage_account:
        if origin["uri"] != source or origin["storageAccountId"].lower() != storage_account:
            raise ValueError("gallery source VHD blob or storage account differs")
        source_result = {"source_blob_uri": source, "source_storage_account_id": storage_account}
    else:
        if origin["id"].lower() != source:
            raise ValueError("gallery source managed disk differs")
        source_result = {"source_disk_id": source}
    result = {"image_version_id": version_id, **source_result, "security_type": SECURITY_TYPE,
              "expected_secure_boot_db_der_sha384": sha384(expected_der).hexdigest()}
    if public_qualification and "securityProfile" not in profile:
        return {**result, "uefi_db_readback": "absent_from_arm_get"}
    uefi = profile["securityProfile"]["uefiSettings"]
    if uefi["signatureTemplateNames"] != [DB_TEMPLATE]:
        raise ValueError("gallery Secure Boot template differs")
    database = uefi["additionalSignatures"]["db"]
    if (len(database) != 1 or database[0]["type"] != "x509" or
            [base64.b64decode(value, validate=True) for value in database[0]["value"]] != [expected_der]):
        raise ValueError("gallery Secure Boot db certificate differs")
    return {**result, "uefi_db_readback": "verified",
            "secure_boot_db_der_sha384": sha384(expected_der).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version-id", required=True)
    sources = parser.add_mutually_exclusive_group(required=True)
    sources.add_argument("--source-disk-id")
    sources.add_argument("--source-blob-uri")
    parser.add_argument("--source-storage-account-id")
    parser.add_argument("--db-cert-der", required=True)
    parser.add_argument("--public-qualification", action="store_true",
                        help="report an omitted securityProfile for a boot without protected payloads")
    args = parser.parse_args()
    version_id = args.version_id.lower()
    source = args.source_blob_uri or args.source_disk_id.lower()
    account = args.source_storage_account_id and args.source_storage_account_id.lower()
    if not GALLERY_VERSION_ID.fullmatch(version_id):
        parser.error("expected an immutable gallery version")
    if args.source_blob_uri:
        if not (BLOB.fullmatch(source) and account and ACCOUNT.fullmatch(account)):
            parser.error("expected a plain VHD URL and its Azure Storage resource ID")
    elif account or not DISK.fullmatch(source):
        parser.error("expected a managed disk resource ID")
    with open(args.db_cert_der, "rb") as stream:
        expected_der = stream.read((16 << 10) + 1)
    if not 0 < len(expected_der) <= 16 << 10:
        parser.error("invalid expected Secure Boot public certificate size")

    def read(resource_id):
        result = subprocess.run(["az", "rest", "--method", "get", "--url",
                                 ARM.rstrip("/") + resource_id + "?api-version=" + GALLERY_API,
                                 "--only-show-errors", "-o", "json"],
                                capture_output=True, check=True, timeout=30)
        return json.loads(result.stdout)

    try:
        print(json.dumps(verify(read(version_id.rsplit("/versions/", 1)[0]), read(version_id),
                                version_id, source, expected_der, storage_account=account,
                                public_qualification=args.public_qualification)))
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Azure Gallery readback failed ({type(error).__name__}): {error}\n")


if __name__ == "__main__":
    main()
