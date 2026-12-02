"""Conditional decisions in a tenant-operated locked Azure Blob container."""
from email.utils import formatdate
import re
from urllib.error import HTTPError
from urllib.request import Request

from arm_identity import ARM, _bounded_json, _managed_session, uuid_text


class BlobJournal:
    def __init__(self, config, scope, limit):
        self.limit = limit
        account, container = config["storage_account"], config["container"]
        if (not re.fullmatch(r"[a-z0-9]{3,24}", account) or
                not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", container)):
            raise ValueError("invalid journal scope")
        self.url = f"https://{account}.blob.core.windows.net/{container}/{scope}/"
        self.client_id = uuid_text(config["identity_client_id"])
        subscription = uuid_text(config["subscription_id"])
        group = config["resource_group"]
        if not re.fullmatch(r"[A-Za-z0-9_.()-]{1,90}", group):
            raise ValueError("invalid journal resource group")
        resource = (f"/subscriptions/{subscription}/resourceGroups/{group}/providers/Microsoft.Storage/"
                    f"storageAccounts/{account}/blobServices/default/containers/{container}")
        opener, headers = _managed_session(self.client_id)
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

    def request(self, action, data=None):
        opener, headers = _managed_session(self.client_id, "https://storage.azure.com/")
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
