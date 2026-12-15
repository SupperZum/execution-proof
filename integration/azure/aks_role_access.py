"""Bind kubectl and the AKS API client to the same scoped service identity."""

from hashlib import file_digest
import json
import os
from pathlib import Path
import subprocess

from aks_access import subjects
from aks_api import AKS_SERVER, Kubernetes
from aks_programs import immutable
from aks_queue import encode
from aks_identity_broker import SOCKET as IDENTITY_SOCKET
from aks_scheduler import LABEL, check
from arm_identity import uuid_text

PYTHON = "/opt/onb17/python/bin/python3"
AZURE = "/opt/onb17/integration/azure"


def username(policy, namespace, role):
    check(LABEL.fullmatch(namespace) and namespace != policy["namespace"], "wrong control namespace")
    identity = subjects(policy, namespace)[role]
    if identity["kind"] == "User":
        return identity["name"]
    return "system:serviceaccount:" + namespace + ":" + identity["name"]


def check_identity(api, policy, namespace, role):
    expected = username(policy, namespace, role)
    row = policy.get("kubernetes_clients", {}).get(role, {})
    check(
        api.client == row.get("client") and api.review("SelfSubjectReview")["userInfo"]["username"] == expected,
        "unapproved Kubernetes service identity",
    )
    return expected


def review(api, policy, role):
    check(role in ("controller", "pod-issuer"), "unsupported Pod observer")
    namespace = policy["namespace"]
    allowed = []
    denied = []

    def verify(resource, verb, name, expected, subresource=None):
        attrs = dict(group="", resource=resource, verb=verb, name=name, namespace=namespace)
        if subresource:
            attrs["subresource"] = subresource
        status = api.review("SelfSubjectAccessReview", attributes=attrs)
        check(
            not status.get("evaluationError")
            and status["allowed"] is expected
            and (not expected or not status.get("denied")),
            "unexpected Pod observer grant",
        )
        (allowed if expected else denied).append(dict(attrs))

    for name in policy["names"]:
        verify("pods", "get", name, True)
        for verb in ("get", "create"):
            verify("pods", verb, name, role == "controller", "attach")
            verify("pods", verb, name, False, "exec")
        verify("pods", "patch", name, False)
        verify(
            "pods",
            "delete",
            name,
            role == "controller"
            and "controller" in policy.get("kubernetes_clients", {})
            and policy["kubernetes_clients"].get("retirement") == policy["kubernetes_clients"]["controller"],
        )
        verify("configmaps", "patch", "alloc-" + name, False)
    other = "unselected"
    while other in policy["names"]:
        other += "x"
        check(len(other) < 62, "missing isolation control")
    verify("pods", "get", other, False)
    verify("pods", "create", other, False, "attach")
    verify("secrets", "get", other, False)
    return dict(allowed=len(allowed), denied=len(denied))


def credentials(cfg):
    if "managed_client" not in cfg:
        token = Path(cfg["token"])
        check(token.is_absolute(), "ambiguous mounted Pod identity")
        return {"tokenFile": str(token)}
    check("token" not in cfg, "ambiguous managed identity")
    # kubectl obtains the token from the shared VM's identity broker, which
    # selects the managed identity from this service account. No plugin binary
    # and no direct IMDS access from the role.
    return {
        "exec": dict(
            apiVersion="client.authentication.k8s.io/v1beta1",
            interactiveMode="Never",
            command=PYTHON,
            args=["-EB", AZURE + "/aks_identity_broker.py", "exec-credential", uuid_text(cfg["managed_client"]), AKS_SERVER],
            env=[dict(name="ONB17_IDENTITY_SOCKET", value=IDENTITY_SOCKET)],
        )
    }


def install(directory, policy, namespace, role, cfg):
    api = Kubernetes(**cfg)
    expected = check_identity(api, policy, namespace, role)
    result = review(api, policy, role)
    check(Path(cfg["ca"]).is_absolute(), "relative cluster CA")
    # Only references to a mounted token or a fixed MSI plugin. Never place a
    # bearer token, certificate key or operator context in a generated file.
    settings = {
        "apiVersion": "v1",
        "kind": "Config",
        "current-context": "aks",
        "clusters": [dict(name="aks", cluster={"server": cfg["server"], "certificate-authority": cfg["ca"]})],
        "users": [dict(name=role, user=credentials(cfg))],
        "contexts": [dict(name="aks", context=dict(cluster="aks", user=role, namespace=policy["namespace"]))],
    }
    target = Path("acceptance/tls/kubeconfig")
    immutable(directory, target, encode(settings))
    actual = subprocess.run(
        [
            "kubectl",
            "--kubeconfig",
            directory / target,
            "--request-timeout=10s",
            "auth",
            "whoami",
            "-o",
            "json",
        ],
        env={"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/nonexistent"},
        capture_output=True,
        timeout=30,
    )
    check(
        not actual.returncode
        and len(actual.stdout) <= 128 << 10
        and json.loads(actual.stdout)["status"]["userInfo"]["username"] == expected,
        "kubectl has a different Kubernetes identity",
    )
    return result
