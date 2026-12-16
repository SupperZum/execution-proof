from copy import deepcopy
from hashlib import sha384
import json
import unittest
from uuid import uuid4
import base64

from aks_queue import checksum, encode
from aks_workloads import build, PROJECTED, WORKER_LABEL
import test_aks_config


def prepare(root, policy, roles=("collector", "verifier")):
    stand = json.loads((root / "stand.json").read_bytes())
    dep = stand["deployment"]
    workloads = {
        name: dict(
            namespace="control", account="proof-" + name, tenant=dep["tenant"], client_id=dep["clients"][name]
        )
        for name in roles
    }
    stand["autonomous"]["workloads"] = workloads
    raw = encode(stand)
    (root / "stand.json").write_bytes(raw)
    for name in dep["packages"]:
        (root / name / "stand.json").write_bytes(raw)
    layout = dict(
        worker="10.2.1.7",
        reader="10.2.1.6",
        node_ip="10.3.0.9",
        control="control",
        caa_account="adaptor",
        subnet=policy["scope"] + "/providers/Microsoft.Network/virtualNetworks/cluster/subnets/peer",
        azure_https=["192.0.2.0/24"],
        worker_der_sha256="7" * 64,
        auditor_der_sha256="8" * 64,
        roles={},
    )
    for n, role in enumerate(roles, 1):
        layout["roles"][role] = dict(
            pool="services",
            storage_class="managed-csi",
            image=dep["loginServer"] + "/applications/" + role + "@sha256:" + str(n) * 64,
            apiserver="10.3.0.2",
            api_backend="10.4.0.3",
        )
    pin = sha384(raw).hexdigest()
    return layout, pin, checksum(dict(stand_sha384=pin, layout=layout))


def complete(root, policy):
    layout, pin, _ = prepare(root, policy)
    stand = json.loads((root / "stand.json").read_bytes())
    dep = stand["deployment"]
    for old in ("worker", "reader"):
        layout.pop(old)
    ids = ("scheduler", "worker", "auditor")
    layout["coordination"] = dict(
        images={r: dep["loginServer"] + "/roles/" + r + "@sha256:" + str(i) * 64 for i, r in enumerate(ids, 3)},
        storage_class="managed-csi",
        pools={"coordination": "services", "auditor": "services"},
        runtime_manifest_sha384="1" * 96,
        apiserver="10.3.0.2",
        api_backend="10.4.0.3",
        peers={name: sha384(name.encode()).hexdigest()[:64] for name in (*ids, *dep["packages"])},
        identity=dict(
            client_id=str(uuid4()), tenant=dep["tenant"], namespace="control", account="proof-auditor"
        ),
    )
    return layout, pin, checksum(dict(stand_sha384=pin, layout=layout))


class Deployment(unittest.TestCase):
    def setUp(self):
        setup = test_aks_config.LocalConfiguration()
        setup.setUp()
        self.addCleanup(setup.doCleanups)
        self.root, self.policy = setup.root, setup.policy

    def test_stateless_scheduler_and_independent_reader_mounts(self):
        layout, pin, rollout = complete(self.root, self.policy)
        resources = build(self.root, layout, rollout)["items"]
        expected = {"scheduler", "worker", "auditor", "collector", "verifier"}
        deployments = {
            r["metadata"]["name"]: r["spec"]["template"]["spec"] for r in resources if r["kind"] == "Deployment"
        }
        self.assertEqual(set(deployments), {"proof-" + r for r in expected})
        self.assertEqual(len({p["securityContext"]["runAsUser"] for p in deployments.values()}), 5)
        self.assertEqual(len({p["serviceAccountName"] for p in deployments.values()}), 5)
        maps = {r["metadata"]["name"]: r["binaryData"] for r in resources if r["kind"] == "ConfigMap"}
        for role in ("scheduler", "worker", "auditor"):
            pod = deployments["proof-" + role]
            (container,) = pod["containers"]
            volumes = {v["name"]: v for v in pod["volumes"]}
            self.assertFalse(pod["automountServiceAccountToken"])
            data = {k: base64.b64decode(v) for k, v in maps[volumes["approved"]["configMap"]["name"]].items()}
            self.assertFalse(any(b"PRIVATE KEY" in payload for payload in data.values()))
            self.assertEqual("state" in volumes, role != "scheduler")
            if role != "scheduler":
                self.assertEqual(volumes["state"]["persistentVolumeClaim"]["claimName"], "proof-" + role)
            self.assertEqual(volumes["tls"]["secret"]["secretName"], "proof-" + role + "-tls")
            if role == "auditor":
                cfg = json.loads(data["options.json"])
                self.assertEqual(cfg["arm_reader"], layout["coordination"]["identity"]["client_id"])
                self.assertEqual(set(json.loads(data["routes.json"])), {"pod-issuer", "controller", "verifier"})
                for key in ("policy", "public_key", "endpoint", "routes"):
                    path = cfg["audit"][key].split("/")[-1]
                    self.assertEqual(sha384(data[path]).hexdigest(), cfg["audit"][key + "_sha384"])
                self.assertNotIn("vm", json.loads(data["archive-policy.json"])["hardware"])
                stand = json.loads((self.root / "stand.json").read_bytes())["policy"]
                self.assertEqual(
                    cfg["audit"]["registry"],
                    dict(signature=stand["cosign"], objects=sorted(stand["registry_objects"])),
                )
                self.assertNotIn("fault_policy", cfg["audit"])
            else:
                self.assertEqual("--state" in container["args"], role == "worker")
                self.assertEqual(
                    checksum(json.loads(data["inbox.json"])),
                    container["args"][container["args"].index("--inbox-sha384") + 1],
                )
                self.assertNotIn("archive-policy.json", data)
                if role == "worker":
                    self.assertEqual(len(json.loads(data["routes.json"])), 6)
                else:
                    self.assertNotIn("routes.json", data)
        for label in ("peer-pool", "duplicate-client", "duplicate-peer", "foreign-image"):
            bad = deepcopy(layout)
            coord = bad["coordination"]
            if label == "peer-pool":
                coord["pools"]["auditor"] = self.policy["spec"]["nodeSelector"]["agentpool"]
            if label == "duplicate-client":
                coord["identity"]["client_id"] = self.policy["gallery"]["client"]
            if label == "duplicate-peer":
                coord["peers"]["auditor"] = bad["worker_der_sha256"]
            if label == "foreign-image":
                coord["images"]["worker"] = "foreign.azurecr.io/work@sha256:" + "3" * 64
            with self.assertRaises(ValueError):
                build(self.root, bad, checksum(dict(stand_sha384=pin, layout=bad)))

    def test_auditor_receives_the_fault_profile_only_when_approved(self):
        from aks_config import GUEST

        (self.root / "fault").mkdir(mode=0o700)
        for name in GUEST:
            raw = json.loads((self.root / "aks" / name).read_bytes())
            if name == "boot-reference.json":
                raw["uki_pe_sha256"] = "6" * 64
            (self.root / "fault" / name).write_bytes(json.dumps(raw).encode())
        from aks_coordination import settings

        layout, _, _ = complete(self.root, self.policy)
        stand = json.loads((self.root / "stand.json").read_bytes())
        data = settings("auditor", self.root, self.policy, stand, layout)[2]
        audit = json.loads(data["options.json"])["audit"]
        self.assertEqual(sha384(data["fault-policy.json"]).hexdigest(), audit["fault_policy_sha384"])
        fault = json.loads(data["fault-policy.json"])
        self.assertEqual(fault["hardware"]["uki_pe_sha256"], "6" * 64)
        self.assertNotEqual(fault["hardware"], json.loads(data["archive-policy.json"])["hardware"])

    def test_collector_first_then_shared_service_pool(self):
        for roles in (("collector",), ("collector", "verifier")):
            layout, digest, pin = prepare(self.root, self.policy, roles)
            resources = build(self.root, layout, pin)["items"]
            groups = {
                k: {r["metadata"]["name"]: r for r in resources if r["kind"] == k}
                for k in ("Deployment", "ServiceAccount", "Service", "NetworkPolicy", "PersistentVolumeClaim")
            }
            self.assertEqual(len(groups["Deployment"]), len(roles))
            self.assertFalse(any(r["kind"] == "Secret" for r in resources))
            self.assertNotIn("PRIVATE KEY", json.dumps(resources))
            for role in roles:
                name = "proof-" + role
                item = groups["Deployment"][name]["spec"]
                self.assertEqual(item["strategy"], {"type": "Recreate"})
                self.assertEqual(item["template"]["metadata"]["labels"][PROJECTED], "true")
                pod = item["template"]["spec"]
                self.assertEqual(pod["nodeSelector"][WORKER_LABEL], "services")
                self.assertNotEqual(pod["nodeSelector"]["agentpool"], self.policy["spec"]["nodeSelector"]["agentpool"])
                self.assertFalse(pod["automountServiceAccountToken"])
                self.assertEqual(pod["serviceAccountName"], name)
                self.assertTrue(pod["securityContext"]["runAsNonRoot"])
                self.assertEqual(pod["securityContext"]["seccompProfile"]["type"], "RuntimeDefault")
                self.assertEqual(len([v for v in pod["volumes"] if "projected" in v]), int(role == "verifier"))
                self.assertEqual(
                    groups["PersistentVolumeClaim"][name]["spec"]["accessModes"], ["ReadWriteOncePod"]
                )
                self.assertEqual(
                    groups["Service"][name]["metadata"]["annotations"][
                        "service.beta.kubernetes.io/azure-load-balancer-internal"
                    ],
                    "true",
                )
                self.assertEqual(groups["NetworkPolicy"][name]["spec"]["policyTypes"], ["Ingress", "Egress"])
                self.assertIn(
                    "azure.workload.identity/client-id",
                    groups["ServiceAccount"][name]["metadata"]["annotations"],
                )

    def test_reject_shared_or_changed_components(self):
        layout, owner, pin = prepare(self.root, self.policy)
        with self.assertRaises(ValueError):
            build(self.root, layout, "b" * 96)
        for key, value in (
            ("image", layout["roles"]["collector"]["image"]),
            ("image", "wrong:latest"),
            ("pool", self.policy["spec"]["nodeSelector"]["agentpool"]),
            ("api_backend", "169.254.169.254"),
        ):
            copy = deepcopy(layout)
            copy["roles"]["verifier"][key] = value
            with self.assertRaises(ValueError):
                build(self.root, copy, checksum(dict(stand_sha384=owner, layout=copy)))
        for item in ("169.254.169.254/32", "0.0.0.0/0"):
            bad = dict(layout, azure_https=[item])
            with self.assertRaises(ValueError):
                build(self.root, bad, checksum(dict(stand_sha384=owner, layout=bad)))
        (self.root / "Milan.crl").write_bytes(b"drift")
        with self.assertRaises(ValueError):
            build(self.root, layout, pin)
