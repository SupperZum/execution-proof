"""One-time cluster provisioning. Keep private inputs off command lines and out of reports."""

import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aks_config import ROLE_CERTS
from aks_queue import encode
from aks_scheduler import LABEL, check
from arm_identity import uuid_text
from qualification.aks_deployment import COMPACT, COORDINATORS
from qualification.stand import verify_tls


class Installer:
    """The operator context is only used for bootstrap and public acceptance readbacks."""

    def __init__(self, kubeconfig):
        check(
            kubeconfig.is_absolute()
            and kubeconfig.is_file()
            and not kubeconfig.is_symlink()
            and not kubeconfig.stat().st_mode & 0o077,
            "expected a private operator context",
        )
        self.cli = ["kubectl", "--kubeconfig", str(kubeconfig), "--request-timeout=28s"]

    def call(self, *args, body=None):
        try:
            proc = subprocess.run(
                [*self.cli, *args, "-o", "json"],
                input=encode(body) if body else b"",
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=36,
            )
        except subprocess.TimeoutExpired:
            raise TimeoutError("Kubernetes request did not complete") from None
        if proc.returncode:
            reasons = (
                "AlreadyExists",
                "Forbidden",
                "Unauthorized",
                "Invalid",
                "NotFound",
                "Conflict",
                "timeout",
                "validation",
                "denied",
                "too long",
                "unavailable",
                "connection refused",
            )
            reason = next((s for s in reasons if s.encode() in proc.stderr), "unclassified")
            raise ValueError(f"Kubernetes {args[0]} request failed ({reason})")
        check(len(proc.stdout) < 16 << 20, "oversized API reply")
        return json.loads(proc.stdout)

    def get(self, kind, name, namespace=None):
        return self.call("get", kind, name, *(("-n", namespace) if namespace else ()))

    def create(self, body, *, dry=False):
        args = ["--dry-run=server"] if dry else []
        response = self.call("create", "--validate=strict", *args, "-f", "-", body=body)
        self.compare(body, response)
        return response

    @staticmethod
    def compare(expected, actual):
        meta = expected["metadata"]
        current = actual["metadata"]
        check(
            expected["apiVersion"] == actual["apiVersion"]
            and expected["kind"] == actual["kind"]
            and all(current.get(k) == meta.get(k) for k in ("namespace", "name"))
            and not current.get("deletionTimestamp"),
            "foreign API response",
        )
        if expected["kind"] == "Secret":
            check(
                actual["type"] == "Opaque"
                and actual["immutable"] is True
                and actual["data"] == expected["data"]
                and not current.get("annotations", {}).get("kubectl.kubernetes.io/last-applied-configuration"),
                "credential readback mismatch",
            )
        elif expected["kind"] == "ConfigMap":
            check(
                all(expected.get(k) == actual.get(k) for k in ("immutable", "data", "binaryData")),
                "changed public configuration",
            )
        elif expected["kind"] == "ServiceAccount":
            check(
                all(current.get("annotations", {}).get(k) == v for k, v in meta.get("annotations", {}).items())
                and expected.get("automountServiceAccountToken") == actual.get("automountServiceAccountToken"),
                "changed account identity",
            )
        elif expected["kind"] in ("Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"):
            check(
                all(expected.get(k) == actual.get(k) for k in ("rules", "roleRef", "subjects")),
                "changed Kubernetes grants",
            )

    def install(self, body):
        kind, meta = body["kind"], body["metadata"]
        try:
            reply = self.create(body)
        except (ValueError, TimeoutError) as fault:
            if isinstance(fault, ValueError) and "(AlreadyExists)" not in str(fault):
                raise
            # A lost create reply permits a readback of the same object only.
            check(
                kind
                in (
                    "ConfigMap",
                    "Secret",
                    "ServiceAccount",
                    "Role",
                    "ClusterRole",
                    "RoleBinding",
                    "ClusterRoleBinding",
                ),
                "require an independent check after ambiguous installation",
            )
            reply = self.get(kind, meta["name"], meta.get("namespace"))
            self.compare(body, reply)
        return uuid_text(reply["metadata"]["uid"])


def pair(data, name, fp=None):
    leaf = x509.load_pem_x509_certificate(data[name + ".crt"])
    if fp is not None:
        check(leaf.fingerprint(hashes.SHA256()).hex() == fp, "unapproved TLS principal")
    key = serialization.load_pem_private_key(data[name + ".key"], password=None)
    fmt = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    check(
        key.public_key().public_bytes(*fmt) == leaf.public_key().public_bytes(*fmt), "different TLS private key"
    )
    return leaf


def collect(folder, allowed):
    check(
        folder.resolve() == folder
        and folder.is_dir()
        and not folder.stat().st_mode & 0o077
        and {p.name for p in folder.iterdir()} == set(allowed),
        "wrong private folder or file set",
    )
    materials = {}
    for name in allowed:
        path = folder / name
        check(
            path.name == name
            and path.is_file()
            and not path.is_symlink()
            and 0 < path.stat().st_size < 32768
            and (not name.endswith(".key") or not path.stat().st_mode & 0o077),
            "unsafe TLS input",
        )
        data = path.read_bytes()
        check(name.endswith(".key") or b"PRIVATE KEY" not in data, "unexpected secret field")
        materials[name] = data
    return materials


def provision(client, ns, name, data):
    check(LABEL.fullmatch(ns) and LABEL.fullmatch(name), "invalid Secret destination")
    body = dict(
        apiVersion="v1",
        kind="Secret",
        metadata=dict(name=name, namespace=ns),
        immutable=True,
        type="Opaque",
        data={k: base64.b64encode(v).decode() for k, v in data.items()},
    )
    return client.install(body)


def install_node(client, plan, parts, credentials, tls, guest_tls, management):
    ns = plan["system"]
    node = collect(credentials / "node-evidence", ("ca.crt", "server.crt", "server.key"))
    pair(node, "server", tls["roles"]["roles"]["node-evidence"]["der_sha256"])
    ca = x509.load_pem_x509_certificate(node["ca.crt"])
    check(ca.fingerprint(hashes.SHA256()).hex() == tls["roles"]["ca_der_sha256"], "unexpected evidence root")
    node["config.json"] = encode(parts["node_config"])
    caa = {}
    for name, source in (
        ("client.crt", "management-client.pem"),
        ("ca.crt", "management-ca.pem"),
        ("client.key", "management-client.key"),
    ):
        path = guest_tls / source
        check(
            path.resolve() == path
            and path.is_file()
            and (not name.endswith(".key") or not path.stat().st_mode & 0o077),
            "invalid management file",
        )
        caa[name] = path.read_bytes()
    cert = pair(caa, "client")
    ca = x509.load_pem_x509_certificate(caa["ca.crt"])
    cert.verify_directly_issued_by(ca)
    check(
        cert.fingerprint(hashes.SHA384()).hex() == management["client_leaf_der_sha384"]
        and hashlib.sha384(caa["ca.crt"]).hexdigest() == management["client_ca_pem_sha384"],
        "management chain differs from guest enrollment",
    )
    ids = [provision(client, ns, "proof-caa-tls", caa), provision(client, ns, "proof-node-tls", node)]
    ids.extend(client.install(obj) for obj in (*parts["slots"], *parts["objects"]["items"]))
    check(len(set(ids)) == len(ids), "duplicate object")
    return ids


def kube_readback(client, plan, parts):
    system, ns = plan["system"], plan["namespace"]
    daemon = client.get("daemonset", "proof-adaptor", system)
    uid = uuid_text(daemon["metadata"]["uid"])

    def active(item):
        owners = item["metadata"].get("ownerReferences", [])
        return not item["metadata"].get("deletionTimestamp") and any(
            r.get("controller") and r["uid"] == uid and r["kind"] == "DaemonSet" for r in owners
        )

    (caa,) = [p for p in client.call("get", "pods", "-n", system)["items"] if active(p)]
    return dict(
        namespace=client.get("namespace", ns),
        runtime=client.get("runtimeclass", "kata-remote"),
        caa=caa,
        daemonset_uid=uid,
        slots={name: client.get("configmap", "alloc-" + name, ns) for name in plan["names"]},
        admission={name: client.create(parts["requests"][name], dry=True) for name in plan["names"]},
    )


def secret_bundles(result, tls, credentials):
    ns = result["layout"]["control"]
    entries = {}
    for obj in result["objects"]["items"]:
        if obj["kind"] != "Deployment":
            continue
        meta = obj["metadata"]
        role = meta["name"].removeprefix("proof-")
        check(role in (*COMPACT, *COORDINATORS) and meta["namespace"] == ns, "unexpected deployment")
        for volume in obj["spec"]["template"]["spec"]["volumes"]:
            if "secret" not in volume:
                continue
            secret = volume["secret"]
            name = secret["secretName"]
            kind = name.removeprefix("proof-" + role + "-")
            check(
                kind in (("credentials", "management") if role in COMPACT else ("tls",))
                and name == "proof-" + role + "-" + kind
                and name not in entries,
                "foreign mount",
            )
            folder = credentials / role / kind
            required = {p["key"] for p in secret["items"]}
            data = collect(folder, required)
            if kind == "credentials":
                verify_tls(folder, tls["roles"], ROLE_CERTS[role])
            else:
                for k in required:
                    if not k.endswith(".key"):
                        continue
                    stem = k[:-4]
                    pins = {
                        "client": tls.get(role + "_der_sha256"),
                        "server": tls["peers"][role],
                        "inbox": tls["peers"]["worker"],
                        "scheduler": tls["peers"]["scheduler"],
                        "signing": tls["signing"].get(role),
                        "readiness": tls["roles"]["roles"]["readiness"]["der_sha256"],
                        "archive-reader": tls["roles"]["roles"]["independent-reader"]["der_sha256"],
                    }
                    check(pins.get(stem), "unexpected key")
                    pair(data, stem, pins[stem])
            entries[name] = data
    check(len(entries) == 7, "incomplete cluster credentials")
    return entries


def install_services(client, result, credentials, tls):
    control = result["layout"]["control"]
    contents = secret_bundles(result, tls, credentials)
    ids = [provision(client, control, name, data) for name, data in contents.items()]
    objects = result["objects"]["items"]
    for obj in sorted(objects, key=lambda body: body["kind"] == "Deployment"):
        ids.append(client.install(obj))
    check(len(set(ids)) == len(ids), "duplicate cluster objects")
    return ids


def workload_admission(deployment, pod):
    """Verify service and offline scopes after Kubernetes admission, including all injected mounts."""
    template = deployment["spec"]["template"]
    expected, actual = template["spec"], pod["spec"]
    name = deployment["metadata"]["name"]
    check(
        pod["metadata"]["namespace"] == deployment["metadata"]["namespace"]
        and pod["metadata"]["labels"] == template["metadata"]["labels"]
        and actual["serviceAccountName"] == expected["serviceAccountName"] == name
        and actual["automountServiceAccountToken"] is False
        and actual["enableServiceLinks"] is False
        and actual["nodeSelector"] == expected["nodeSelector"]
        and not any(
            actual.get(k)
            for k in (
                "initContainers",
                "ephemeralContainers",
                "shareProcessNamespace",
                "hostPID",
                "hostIPC",
                "hostNetwork",
                "runtimeClassName",
            )
        )
        and len(actual["containers"]) == len(expected["containers"])
        and actual["securityContext"] == expected["securityContext"]
        and actual["volumes"] == expected["volumes"],
        "changed service account, token or placement",
    )
    for item, original in zip(actual["containers"], expected["containers"], strict=True):
        for k in (
            "name",
            "image",
            "imagePullPolicy",
            "args",
            "command",
            "securityContext",
            "volumeMounts",
            "volumeDevices",
            "envFrom",
            "lifecycle",
            "workingDir",
            "stdin",
            "tty",
        ):
            check(item.get(k) == original.get(k), f"changed service {name} container field {k}")
        check(
            item["securityContext"]["allowPrivilegeEscalation"] is False
            and item["securityContext"]["readOnlyRootFilesystem"] is True
            and item["securityContext"]["capabilities"] == {"drop": ["ALL"]},
            "altered cluster container",
        )
        env = []
        for entry in item.get("env", []):
            if "valueFrom" in entry:
                ref = entry["valueFrom"]["fieldRef"]
                check(ref.get("apiVersion", "v1") == "v1", "unknown downward API revision")
                entry = dict(name=entry["name"], valueFrom=dict(fieldRef=dict(fieldPath=ref["fieldPath"])))
            env.append(entry)
        check(env == original.get("env", []), "injected environment or credential")
        if item["name"] == "archive":
            check(
                item["volumeMounts"] == [dict(name="archive-ipc", mountPath="/run/azure-replay")]
                and not env
                and item["securityContext"]["runAsUser"] == 18310
                and item["securityContext"]["seccompProfile"] == dict(type="RuntimeDefault"),
                "offline service was granted unrelated access",
            )


def verify_services(client, result):
    control = result["layout"]["control"]
    installed = {
        obj["metadata"]["name"]: obj for obj in client.call("get", "deployments", "-n", control)["items"]
    }
    roles = {}
    for deployment in result["objects"]["items"]:
        if deployment["kind"] != "Deployment":
            continue
        name = deployment["metadata"]["name"]
        record = installed[name]
        spec = record["spec"]
        check(
            spec["replicas"] == 1
            and spec["strategy"]["type"] == "Recreate"
            and spec["selector"] == deployment["spec"]["selector"],
            "unapproved replica policy",
        )
        template = spec["template"]
        pod = dict(
            apiVersion="v1",
            kind="Pod",
            spec=template["spec"],
            metadata=dict(name=name + "-check", namespace=control, labels=template["metadata"]["labels"]),
        )
        admitted = client.create(pod, dry=True)
        workload_admission(deployment, admitted)
        roles[name] = dict(
            uid=uuid_text(record["metadata"]["uid"]),
            images=[row["image"] for row in admitted["spec"]["containers"]],
        )
    check(
        set(roles) == set(installed) == {"proof-" + n for n in (*COMPACT, *COORDINATORS)},
        "incomplete deployment",
    )
    return roles
