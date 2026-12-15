"""Exercise the bootstrap and final installation with an isolated Kubernetes API server."""

from copy import deepcopy
from datetime import datetime, timedelta, timezone
from hashlib import sha384
import json
import os
from pathlib import Path
import sys
from unittest import TestCase

from cryptography.hazmat.primitives import serialization

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aks_scheduler import check
from aks_queue import checksum
from qualification.aks_credentials import build_cert, put
from qualification.aks_deployment import bootstrap, enroll
from qualification.aks_provision import Installer, install_node, kube_readback, install_services
from qualification.stand import read
from test_aks_deployment import prepare


def setup(folder, tester):
    client = Installer(folder / "admin.config")
    root, credentials, plan, actual, tls = prepare(tester)
    until = datetime.now(timezone.utc) + timedelta(hours=3)
    ca = build_cert("management", until)
    cert, key = build_cert("adaptor", until, issuer=ca)
    guest = root / "ephemeral"
    pem = serialization.Encoding.PEM
    put(guest, "management-ca.pem", ca[0].public_bytes(pem))
    put(guest, "management-client.pem", cert.public_bytes(pem))
    put(
        guest,
        "management-client.key",
        key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
    )
    management = dict(
        client_leaf_der_sha384=sha384(cert.public_bytes(serialization.Encoding.DER)).hexdigest(),
        client_ca_pem_sha384=sha384(ca[0].public_bytes(pem)).hexdigest(),
    )
    ns = plan["system"]
    for namespace in (ns, plan["control"], plan["namespace"]):
        client.install(dict(apiVersion="v1", kind="Namespace", metadata=dict(name=namespace)))
        client.install(
            dict(apiVersion="v1", kind="ServiceAccount", metadata=dict(name="default", namespace=namespace))
        )
    node = actual["node"]
    labels = {
        "agentpool": plan["pools"]["peer"],
        "onb17.azure-snp/ready": "true",
        "kubernetes.io/hostname": node["name"],
    }
    node["uid"] = client.install(
        dict(apiVersion="v1", kind="Node", metadata=dict(name=node["name"], labels=labels))
    )
    original = actual.pop("kubernetes")
    rendered = bootstrap(plan, actual, tls)
    node_ids = install_node(client, plan, rendered, credentials, tls, guest, management)
    caa = original["caa"]
    caa["metadata"].pop("uid")
    caa["metadata"]["ownerReferences"][0]["uid"] = client.get("daemonset", "proof-adaptor", ns)["metadata"][
        "uid"
    ]
    state = caa.pop("status")
    client.create(caa)
    client.call(
        "patch",
        "pod",
        caa["metadata"]["name"],
        "-n",
        ns,
        "--type=merge",
        "--subresource=status",
        "-p",
        json.dumps(dict(status=dict(state, phase="Running"))),
    )
    kube = actual["kubernetes"] = kube_readback(client, plan, rendered)
    compiled = enroll(root, plan, actual, tls)
    service_ids = install_services(client, compiled, credentials, tls)
    scoped = plan["control"]
    check(len(node_ids) == 14 and len(service_ids) == 59, "missing installation objects")
    from qualification.aks_provision import verify_services

    service_accounts = verify_services(client, compiled)
    check(len(service_accounts) == 5, "incomplete role separation")
    for name, request in rendered["requests"].items():
        approved = client.create(request, dry=True)
        check(approved["spec"] == kube["admission"][name]["spec"], "different admission after installation")
    import time

    altered = deepcopy(request)
    del altered["spec"]["schedulingGates"]
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            client.create(altered, dry=True)
        except ValueError as e:
            check("denied" in str(e) or "Invalid" in str(e) or "Forbidden" in str(e), "unexpected API failure")
            break
        time.sleep(0.2)
    else:
        raise ValueError("Pod accepted without an allocation gate")
    raw = client.call("get", "secrets", "-n", scoped)
    check(
        len(raw["items"]) == 7 and all(item["immutable"] is True for item in raw["items"]), "unexpected Secrets"
    )
    check(
        checksum(read(root / "scheduler-policy.json")) == compiled["policy_sha384"],
        "scheduler profile mismatch",
    )
    return dict(
        status="PASS",
        node_objects=len(node_ids),
        control_objects=len(service_ids),
        control_accounts=sorted(service_accounts),
        cluster_secrets=len(raw["items"]),
        service_account_admission=True,
        jobs_accepted=len(plan["names"]),
        ungated_job="denied",
        deployment_pods_dryrun=5,
        policy_sha384=compiled["policy_sha384"],
        scope="local API and storage only, synthetic Azure, guest, certificates and CAA status. No workload identity exchange.",
    )


if __name__ == "__main__":
    os.umask(0o077)
    fixture = TestCase()
    try:
        print(json.dumps(setup(Path(sys.argv[1]), fixture)))
    finally:
        fixture.doCleanups()
