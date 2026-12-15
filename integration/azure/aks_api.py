"""Bounded Kubernetes API access for a single Azure proof namespace."""

from contextlib import closing
from http.client import HTTPSConnection
import json
from pathlib import Path
import re
import ssl
import time
from urllib.parse import urlencode, urlsplit

MAX_PAGE = 8 << 20
MAX_EVENT = 2 << 20
AKS_SERVER = "6dae42f8-4368-4678-94ff-3960e28e3630"


class ApiError(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(f"Kubernetes HTTP {code}")


class Kubernetes:
    """Authenticate with one declared identity and refresh it on every request."""

    def __init__(self, server, ca, token=None, managed_client=None):
        from arm_identity import uuid_text

        if (token is None) == (managed_client is None):
            raise ValueError("select one Kubernetes identity")
        self.client = uuid_text(managed_client) if managed_client is not None else None
        target = urlsplit(server)
        if (
            target.scheme != "https"
            or target.username is not None
            or not target.hostname
            or target.path not in ("", "/")
            or target.query
            or target.fragment
        ):
            raise ValueError("expected a fixed HTTPS Kubernetes API server")
        self.host = target.hostname
        self.port = target.port or 443
        self.context = ssl.create_default_context(cafile=str(ca))
        self.token = Path(token) if token is not None else None

    def authorization(self):
        if self.client is not None:
            from arm_identity import _managed_session

            _, headers = _managed_session(self.client, AKS_SERVER)
            return headers["Authorization"]
        with self.token.open("rb") as stream:
            token = stream.read(32769).strip()
        if not 0 < len(token) <= 32768 or not re.fullmatch(rb"[A-Za-z0-9_.~-]+", token):
            raise ValueError("invalid service account token")
        return "Bearer " + token.decode("ascii")

    def review(self, kind, *, attributes=None):
        if kind == "SelfSubjectReview" and attributes is None:
            version, path = "authentication.k8s.io/v1", "selfsubjectreviews"
            body = {}
        elif kind == "SelfSubjectAccessReview" and attributes:
            version, path = "authorization.k8s.io/v1", "selfsubjectaccessreviews"
            body = dict(spec=dict(resourceAttributes=attributes))
        else:
            raise ValueError("unknown self review")
        body.update(apiVersion=version, kind=kind)
        with closing(HTTPSConnection(self.host, self.port, context=self.context, timeout=10)) as conn:
            conn.request(
                "POST",
                "/apis/" + version + "/" + path,
                json.dumps(body),
                {
                    "Authorization": self.authorization(),
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
            )
            response = conn.getresponse()
            if response.status != 201:
                raise ApiError(response.status)
            raw = response.read(MAX_EVENT + 1)
            if not 0 < len(raw) <= MAX_EVENT:
                raise ValueError("invalid identity review")
            result = json.loads(raw)
            if (result["kind"], result["apiVersion"]) != (kind, version):
                raise ValueError("different identity review")
            return result["status"]

    def _request(self, conn, path, query, patch=None, *, preconditions=None):
        if not path.startswith(("/api/v1/", "/apis/")) or ".." in path or "?" in path:
            raise ValueError("invalid API path")
        headers = {"Authorization": self.authorization(), "Accept": "application/json"}
        if query:
            path += "?" + urlencode(query)
        if preconditions is not None:
            headers["Content-Type"] = "application/json"
            body = dict(apiVersion="v1", kind="DeleteOptions", preconditions=preconditions)
            conn.request("DELETE", path, json.dumps(body), headers)
        elif patch is None:
            conn.request("GET", path, headers=headers)
        else:
            headers["Content-Type"] = "application/json-patch+json"
            conn.request("PATCH", path, json.dumps(patch, allow_nan=False).encode(), headers)
        response = conn.getresponse()
        if response.status != 200 and not (preconditions is not None and response.status == 202):
            raise ApiError(response.status)
        return response

    def retire_pod(self, namespace, name, uid, version):
        from arm_identity import uuid_text

        if (
            not all(re.fullmatch("[a-z0-9][a-z0-9-]{0,62}", v) for v in (namespace, name))
            or uuid_text(uid) != uid
            or not isinstance(version, str)
            or not version
        ):
            raise ValueError("expected exact Pod identity and resource version")
        path = f"/api/v1/namespaces/{namespace}/pods/{name}"
        with closing(HTTPSConnection(self.host, self.port, context=self.context, timeout=10)) as conn:
            self._request(conn, path, None, preconditions=dict(uid=uid, resourceVersion=version))

    def request(self, path, *, query=None, patch=None):
        with closing(HTTPSConnection(self.host, self.port, context=self.context, timeout=10)) as conn:
            response = self._request(conn, path, query, patch)
            data = response.read(MAX_PAGE + 1)
            if not 0 < len(data) <= MAX_PAGE:
                raise ValueError("invalid API response size")
            return json.loads(data)

    def watch(self, path, version, seconds=8):
        if not 1 <= seconds <= 30:
            raise ValueError("invalid watch interval")
        query = dict(watch="true", resourceVersion=version, timeoutSeconds=seconds, allowWatchBookmarks="true")
        deadline = time.monotonic() + seconds + 2
        with closing(HTTPSConnection(self.host, self.port, context=self.context, timeout=seconds + 3)) as conn:
            response = self._request(conn, path, query)
            for _ in range(256):
                if time.monotonic() >= deadline:
                    break
                line = response.readline(MAX_EVENT + 1)
                if not line:
                    return
                if len(line) > MAX_EVENT:
                    raise ValueError("oversized Kubernetes event")
                yield json.loads(line)


def list_watch(api, path, consume, *, seconds=8):
    """A bounded watch always ends in another list. A 410 discards the old cursor."""
    query, seen, version = {"limit": 16}, set(), None
    try:
        for _ in range(256):
            page = api.request(path, query=query)
            meta = page["metadata"]
            cursor = meta["resourceVersion"]
            if (
                page["kind"] != "PodList"
                or not isinstance(cursor, str)
                or cursor in ("", "0")
                or version not in (None, cursor)
                or not isinstance(page["items"], list)
            ):
                raise ValueError("invalid or inconsistent PodList")
            version = cursor
            for item in page["items"]:
                consume({"kind": "Pod", **item})
            more = meta.get("continue")
            if not more:
                break
            if not isinstance(more, str) or more in seen:
                raise ValueError("invalid Kubernetes continuation")
            seen.add(more)
            query = {**query, "continue": more}
        else:
            raise ValueError("PodList exceeded the namespace bound")
        for event in api.watch(path, version, seconds):
            kind = event["type"]
            if kind == "ERROR":
                raise ApiError(event["object"]["code"])
            if kind in ("ADDED", "MODIFIED"):
                consume(event["object"])
            elif kind not in ("DELETED", "BOOKMARK"):
                raise ValueError("unknown watch event")
    except ApiError as error:
        if error.code != 410:
            raise
