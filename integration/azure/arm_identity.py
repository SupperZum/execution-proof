"""Read the selected Azure Confidential VM incarnation from Azure Resource Manager."""

import argparse
from datetime import datetime, timezone
import json
import os
import re
import subprocess
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
import uuid

ARM = "https://management.azure.com"
IMDS_TOKEN = "http://169.254.169.254/metadata/identity/oauth2/token"
COMPUTE_API_VERSION = "2025-04-01"

VM_RESOURCE_ID = re.compile(
    r"/subscriptions/(?P<subscription>[^/]+)/resourcegroups/[a-z0-9_.-]+"
    r"/providers/microsoft\.compute/virtualmachines/[a-z0-9_.-]+"
)
GALLERY_VERSION_ID = re.compile(
    r"/subscriptions/[^/]+/resourcegroups/[^/]+/providers/microsoft\.compute"
    r"/galleries/[^/]+/images/[^/]+/versions/[0-9]+\.[0-9]+\.[0-9]+"
)


def uuid_text(value):
    value = value.lower()
    parsed = uuid.UUID(value)
    if parsed.int == 0 or str(parsed) != value:
        raise ValueError("expected canonical nonzero UUID")
    return value


def normalize_vm(vm, resource_id, image_id, location, sku):
    if vm["id"].lower() != resource_id:
        raise ValueError("ARM returned a different VM resource")
    if vm["provisioningState"] != "Succeeded" or vm["location"].lower() != location:
        raise ValueError("VM provisioning state or region differs from the request")
    if vm["hardwareProfile"]["vmSize"].lower() != sku:
        raise ValueError("VM size differs from the requested AMD SNP SKU")
    image = vm["storageProfile"]["imageReference"]["id"].lower()
    if image != image_id:
        raise ValueError("VM source differs from the expected gallery image version")
    security = vm["securityProfile"]
    uefi = security["uefiSettings"]
    if (security["securityType"] != "ConfidentialVM"
            or uefi["secureBootEnabled"] is not True
            or uefi["vTpmEnabled"] is not True):
        raise ValueError("VM does not have ConfidentialVM, vTPM and Secure Boot enabled")
    observed = datetime.now(timezone.utc)
    return {
        "vm": {"resource_id": resource_id, "vm_id": uuid_text(vm["vmId"])},
        "image_version_id": image,
        "location": location,
        "size": vm["hardwareProfile"]["vmSize"],
        "readback_at": observed.isoformat(timespec="seconds"),
        "readback_unix": int(observed.timestamp()),
    }


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, url):
        return None


def _bounded_json(opener, url, headers, limit):
    with opener.open(Request(url, headers=headers), timeout=10) as response:
        data = response.read(limit + 1)
    if not 0 < len(data) <= limit:
        raise ValueError("unexpected Azure response size")
    return json.loads(data)


def _imds_token(opener, client_id, resource):
    parameters = {"api-version": "2018-02-01", "resource": resource}
    if client_id:
        parameters["client_id"] = uuid_text(client_id)
    return _bounded_json(opener, IMDS_TOKEN + "?" + urlencode(parameters), {"Metadata": "true"}, 32 << 10)


def _managed_session(client_id, resource=ARM):
    # Neither the link-local token request nor the ARM token follows redirects
    # or passes through an environment-configured proxy.
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    broker = os.environ.get("ONB17_IDENTITY_SOCKET")
    if broker:
        # Shared service VM: only the identity broker may reach IMDS. It selects
        # the managed identity from the caller's Unix account, never from input.
        from aks_identity_broker import request_token

        identity = request_token(broker, uuid_text(client_id), resource)
    else:
        identity = _imds_token(opener, client_id, resource)
    token = identity["access_token"]
    if identity["token_type"] != "Bearer" or not re.fullmatch(r"[A-Za-z0-9_.~+/-]+=*", token):
        raise ValueError("invalid managed-identity token response")
    return opener, {"Authorization": "Bearer " + token}


def _managed_readback(resource_id, client_id):
    opener, headers = _managed_session(client_id)
    document = _bounded_json(
        opener,
        ARM + resource_id + "?" + urlencode({"api-version": COMPUTE_API_VERSION}),
        headers,
        1 << 20,
    )
    return {**document["properties"], "id": document["id"], "location": document["location"]}


def start_enrolled_vm(resource_id, *, client_id=None):
    resource_id = resource_id.lower()
    vm_path = VM_RESOURCE_ID.fullmatch(resource_id)
    if not vm_path:
        raise ValueError("expected an enrolled ARM VM resource ID")
    uuid_text(vm_path.group("subscription"))
    opener, headers = _managed_session(client_id)
    url = ARM + resource_id + "/start?" + urlencode({"api-version": COMPUTE_API_VERSION})
    with opener.open(Request(url, data=b"", headers=headers, method="POST"), timeout=15) as response:
        if response.status not in (200, 202, 204):
            raise ValueError("unexpected Azure VM start status")


def wait_for_stopped_vm(resource_id, *, client_id=None, deletion_ends_guest=False):
    """Return "stopped" once ARM reports the VM stopped or deallocated.

    With deletion_ends_guest, a VM whose owner deletes it after the guest stops
    (an AKS PodVM removed by CAA) may instead disappear: ARM 404 returns "deleted".
    """
    resource_id = resource_id.lower()
    vm_path = VM_RESOURCE_ID.fullmatch(resource_id)
    if not vm_path:
        raise ValueError("expected an enrolled ARM VM resource ID")
    uuid_text(vm_path.group("subscription"))
    opener, headers = _managed_session(client_id)
    url = ARM + resource_id + "/instanceView?" + urlencode({"api-version": COMPUTE_API_VERSION})
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        try:
            view = _bounded_json(opener, url, headers, 1 << 20)
        except HTTPError as error:
            if deletion_ends_guest and error.code == 404:
                return "deleted"
            raise
        # A VM in transition can return an instance view without statuses.
        if any(status.get("code") in {"PowerState/stopped", "PowerState/deallocated"}
               for status in view.get("statuses", ())):
            return "stopped"
        time.sleep(2)
    raise TimeoutError("enrolled VM did not complete its previous shutdown")


def readback(resource_id, image_id, location, sku, *, managed_identity=False, client_id=None):
    resource_id, image_id = resource_id.lower(), image_id.lower()
    vm_path = VM_RESOURCE_ID.fullmatch(resource_id)
    if not vm_path or not GALLERY_VERSION_ID.fullmatch(image_id):
        raise ValueError("expected an ARM VM ID and a specific gallery version ID")
    uuid_text(vm_path.group("subscription"))
    if client_id is not None and not managed_identity:
        raise ValueError("a managed identity is required for a client ID")
    if managed_identity:
        vm = _managed_readback(resource_id, client_id)
    else:
        response = subprocess.run(
            ["az", "vm", "show", "--ids", resource_id, "--only-show-errors", "-o", "json"],
            check=True,
            stdout=subprocess.PIPE,
            timeout=30,
        )
        vm = json.loads(response.stdout)
    return normalize_vm(vm, resource_id, image_id, location.lower(), sku.lower())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vm-id", required=True, help="ARM VM resource ID")
    parser.add_argument("--image-id", required=True, help="immutable Compute Gallery version ID")
    parser.add_argument("--region", required=True)
    parser.add_argument("--sku", required=True)
    parser.add_argument("--managed-identity", action="store_true", help="use the Azure VM identity")
    parser.add_argument("--client-id", help="client ID of the selected user-assigned identity")
    args = parser.parse_args()
    try:
        result = readback(
            args.vm_id, args.image_id, args.region, args.sku,
            managed_identity=args.managed_identity, client_id=args.client_id,
        )
    except (URLError, TimeoutError) as error:
        parser.exit(2, f"ARM readback unavailable: {type(error).__name__}\n")
    except (KeyError, TypeError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(2, f"ARM readback failed: {error}\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
