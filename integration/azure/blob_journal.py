"""Conditional decisions in a tenant-operated locked Azure Blob container."""
from contextlib import closing
from email.utils import formatdate
from http.client import IncompleteRead, RemoteDisconnected
import os
import re
import ssl
import time
from urllib.error import HTTPError
from urllib.request import Request

from arm_identity import ARM, _bounded_json, _managed_session, uuid_text


def decision_request(endpoint, method, path, body, limit):
    """Retry one lost reply with the original request to an immutable decision slot."""
    deadline = time.monotonic() + 90
    for first in (True, False):
        try:
            with closing(endpoint.connection()) as conn:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("decision request expired")
                conn.timeout = remaining
                conn.request(method, path, body, {"Content-Type": "application/json"})
                response = conn.getresponse()
                if response.status != 200:
                    return response, None
                length = response.getheader("Content-Length", "")
                if (response.getheader("Transfer-Encoding") or not re.fullmatch("[0-9]{1,8}", length)
                        or not 0 < int(length) <= limit):
                    raise ValueError("invalid decision response length")
                raw = response.read(int(length))
                if len(raw) != int(length):
                    raise IncompleteRead(b"")
                return response, raw
        except (RemoteDisconnected, ConnectionResetError, BrokenPipeError, IncompleteRead, ssl.SSLEOFError):
            if not first:
                raise


class BlobJournal:
    def __init__(self, config, scope, limit):
        self.limit = limit
        account, container = config["storage_account"], config["container"]
        if (not re.fullmatch(r"[a-z0-9]{3,24}", account) or
                not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", container)):
            raise ValueError("invalid journal scope")
        self.url = f"https://{account}.blob.core.windows.net/{container}/{scope}/"
        self.client_id = uuid_text(config["identity_client_id"])
        self.workload = None
        if "workload_identity" in config:
            from aks_identity import Workload
            self.workload = Workload(config["workload_identity"],self.client_id)
        elif "AZURE_FEDERATED_TOKEN_FILE" in os.environ:
            raise ValueError("workload requires an explicit journal identity")
        subscription = uuid_text(config["subscription_id"])
        group = config["resource_group"]
        if not re.fullmatch(r"[A-Za-z0-9_.()-]{1,90}", group):
            raise ValueError("invalid journal resource group")
        resource = (f"/subscriptions/{subscription}/resourceGroups/{group}/providers/Microsoft.Storage/"
                    f"storageAccounts/{account}/blobServices/default/containers/{container}")
        opener, headers = self.session(ARM)
        def properties(path):
            uri = ARM + path + "?api-version=2024-01-01"
            document = _bounded_json(opener, uri, headers, 65536)
            if document["id"].lower() != path.lower():
                raise ValueError("unbound journal management response")
            return document["properties"]
        policy = properties(resource + "/immutabilityPolicies/default")
        service = properties(resource.split("/containers/")[0])
        minimum = config["minimum_retention_days"]
        if (type(minimum) is not int or minimum <= 0 or policy["state"] != "Locked"
                or policy["immutabilityPeriodSinceCreationInDays"] < minimum
                or policy.get("allowProtectedAppendWrites") or policy.get("allowProtectedAppendWritesAll")
                or service.get("isVersioningEnabled")):
            raise ValueError("journal requires locked container-wide retention without version replacement")

    def session(self, resource):
        if self.workload is not None:
            return self.workload.session(resource)
        return _managed_session(self.client_id,resource)

    def request(self, action, data=None):
        opener, headers = self.session("https://storage.azure.com/")
        headers["x-ms-version"] = "2023-11-03"
        headers["x-ms-date"] = formatdate(usegmt=True)
        if data is not None:
            headers.update({"x-ms-blob-type": "BlockBlob", "If-None-Match": "*"})
        request = Request(self.url + action, headers=headers, data=data,
                          method="GET" if data is None else "PUT")
        try:
            with opener.open(request, timeout=20) as response:
                raw = response.read(self.limit + 1)
                if len(raw) > self.limit:
                    raise ValueError("oversized journal entry")
                return raw
        except HTTPError as error:
            if data is None and error.code == 404 and error.headers.get("x-ms-error-code") == "BlobNotFound":
                return None
            if data is not None and error.code in (409, 412):
                return None
            raise
