"""Exercise the deployment compiler with synthetic public Azure records and real TLS files."""

from copy import deepcopy
import shutil
import time
import unittest

from aks_config import public_pins, ROLE_CERTS, PUBLIC
from aks_queue import checksum, encode
from qualification.aks_credentials import create, put as write
from qualification.aks_deployment import bootstrap, enroll, node_inputs
from qualification.aks_principals import qualify
from qualification.stand import read
import test_aks_config
from test_aks_principals import principals
from test_aks_scheduler import caa_pod, uid


def put(root, name, raw):
    path = root / name
    write(path.parent, path.name, raw)


def prepare(test):
    f = test_aks_config.LocalConfiguration()
    f.setUp()
    test.addCleanup(f.doCleanups)
    root = f.root / "approved"
    root.mkdir(mode=0o700)
    for name in (*PUBLIC, "relay/server-key.der", "relay/management-server.key"):
        put(root, name, (f.root / name).read_bytes())
    initial = read(f.root / "stand.json")
    dep, approved = initial["deployment"], initial["policy"]
    policy = f.policy
    plan, actual = principals(policy)
    name = "proof-a"
    plan.update(
        names=[name, "proof-b"],
        gallery=dep["gallery"],
        outside=dep["outside"],
        images=approved["images"],
        config_sha256=approved["config_sha256"],
        profile_sha384=policy["profile_sha384"],
        loginServer=dep["loginServer"],
        registry_id=dep["registry_id"],
        packages=dep["packages"],
        containers=dep["containers"],
        blob_scope=dep["blob_scope"],
        revisions=approved["revisions"],
        registry_objects=approved["registry_objects"],
        cosign=approved["cosign"],
        worker_sha384=approved["worker"],
        control_ca_sha384="e" * 96,
        staging="teststage",
        storage_class="managed-csi",
        evidence_ip="10.2.0.19",
        azure_https=["192.0.2.0/24"],
        runtime_manifest_sha384="5" * 96,
        not_before=f.now - 30,
        expires=f.now + 1800,
        pools=dict(peer="peer", services="services"),
        role_images={
            k: "roles/" + k + "@sha256:" + str(n) * 64
            for n, k in enumerate(("scheduler", "worker", "auditor", "collector", "verifier", "archive"), 4)
        },
        subnet=plan["scope"] + "/providers/Microsoft.Network/virtualNetworks/vnet/subnets/guests",
    )
    credentials = f.root / "credentials"
    tls = create(
        credentials,
        control=plan["control"],
        system=plan["system"],
        zone="roles.test",
        addresses={r: plan["addresses"][r] for r in ROLE_CERTS},
        expires=plan["expires"],
        signer_address=plan["addresses"]["signer"],
    )
    (root / "pki-pins.json").write_bytes(encode(tls["roles"]))
    plan["inputs"] = public_pins(root)
    roles = qualify(plan, actual)
    gallery = policy["gallery"]
    actual.update(
        api_dns="aks.example.test",
        staging_ip="10.4.0.1",
        api_backend="10.4.0.2",
        apiserver="10.3.0.1",
        node=policy["node"],
        node_ip="10.2.0.20",
        journals={
            k: dict(id=plan["blob_scope"] + "/" + v, name=v, state="Locked", days=1, protected_append=False)
            for k, v in plan["containers"].items()
        },
        gallery_assignment=dict(
            gallery["assignments"]["stock"],
            scope=gallery["stock"].rsplit("/", 2)[0],
            principal=roles["caa"]["object"],
        ),
    )
    parts = bootstrap(plan, actual, tls)
    runtime, adaptor, reader = parts["objects"]["items"][-3:]
    runtime["metadata"]["uid"] = uid()
    daemonset_uid = uid()
    pins = node_inputs(plan, actual, tls, roles)["gallery"]
    pins.update(daemonset_uid=daemonset_uid, caa_pod="adaptor-private")
    pod = caa_pod(pins, policy["node"]["name"])
    pod["metadata"]["uid"] = uid()
    pod["spec"] = dict(adaptor["spec"]["template"]["spec"], nodeName=policy["node"]["name"])
    admission = parts["requests"]
    for row in admission.values():
        row["spec"].update(runtime["scheduling"], schedulerName="default-scheduler")
    slots = {}
    for row in parts["slots"]:
        row["metadata"]["uid"] = uid()
        slots[row["metadata"]["name"].removeprefix("alloc-")] = row
    actual["kubernetes"] = dict(
        caa=pod,
        slots=slots,
        runtime=runtime,
        admission=admission,
        daemonset_uid=daemonset_uid,
        namespace=dict(metadata=dict(uid=uid(), name=plan["namespace"])),
    )
    return root, credentials, plan, actual, tls


class Compiler(unittest.TestCase):
    def setUp(self):
        self.root, self.folder, self.plan, self.actual, self.tls = prepare(self)

    def test_enrollment_and_five_independent_clients(self):
        result = enroll(self.root, self.plan, self.actual, self.tls)
        loaded = read(self.root / "stand.json")
        self.assertEqual(result["stand_sha384"], checksum(loaded))
        self.assertEqual(set(result["hosts"]), {"controller", "pod-issuer", "authority"})
        self.assertEqual(set(result["identity"]["clients"]), {"controller", "pod-issuer", "authority", "signer"})
        self.assertEqual({row["mode"] for row in result["signer"]["callers"].values()}, {"shared", "federated"})
        self.assertEqual(result["signer"]["callers"]["collector"]["mode"], "federated")
        for obj in result["objects"]["items"]:
            self.assertNotEqual(obj["kind"], "Secret")
        self.assertNotIn(b"PRIVATE KEY", encode(result))
        self.assertEqual(len([n for n in result["objects"]["items"] if n["kind"] == "Deployment"]), 5)
        f = test_aks_config.LocalConfiguration()
        f.root = self.root
        f.pin = result["stand_sha384"]
        f.policy = read(self.root / "scheduler-policy.json")
        f.request = test_aks_config.observe(f.policy, int(time.time()))
        job = f.request["ticket"]["job"]
        for role in ROLE_CERTS:
            dest = f.root / role
            dest.mkdir(mode=0o700)
            shutil.copytree(self.folder / role / "credentials", dest / "tls")
            for name in (*PUBLIC, "stand.json", "scheduler-policy.json"):
                put(dest, name, (f.root / name).read_bytes())
            if role == "controller":
                for name in ("relay/server-key.der", "relay/management-server.key"):
                    put(dest, name, (f.root / name).read_bytes())
            path = f.render(role)
            self.assertTrue((path / role / (job + ".json")).is_file())
        self.assertTrue(f.request["arm"]["resource_id"].startswith(self.plan["guest_scope"] + "/"))

    def test_workload_admission_fences_replay_container(self):
        from qualification.aks_provision import workload_admission

        result = enroll(self.root, self.plan, self.actual, self.tls)
        deployments = [d for d in result["objects"]["items"] if d["kind"] == "Deployment"]
        protected = set()
        for deployment in deployments:
            name = deployment["metadata"]["name"]
            template = deepcopy(deployment["spec"]["template"])
            template["metadata"]["namespace"] = deployment["metadata"]["namespace"]
            workload_admission(deployment, template)
            if len(template["spec"]["containers"]) == 1:
                continue
            protected.add(name)
            for case in (
                "env",
                "extra",
                "account",
                "mount",
                "credential",
                "host",
                "command",
                "user",
                "privilege",
                "network",
                "label",
            ):
                with self.subTest(name=name, case=case):
                    pod = deepcopy(template)
                    spec = pod["spec"]
                    main, archive = spec["containers"]
                    if case == "env":
                        archive["env"] = main["env"]
                    elif case == "extra":
                        spec["containers"].append(deepcopy(main))
                    elif case == "account":
                        spec["serviceAccountName"] = "default"
                    elif case == "mount":
                        archive["volumeMounts"].append(main["volumeMounts"][0])
                    elif case == "credential":
                        spec["automountServiceAccountToken"] = True
                    elif case == "host":
                        spec["volumes"].append(dict(name="host", hostPath=dict(path="/")))
                    elif case == "command":
                        archive["command"] = ["exit"]
                    elif case == "user":
                        archive["securityContext"]["runAsUser"] = 0
                    elif case == "privilege":
                        archive["securityContext"]["privileged"] = True
                    elif case == "network":
                        spec["hostNetwork"] = True
                    else:
                        pod["metadata"]["labels"]["azure.workload.identity/use"] = "true"
                    with self.assertRaises(ValueError):
                        workload_admission(deployment, pod)
        self.assertEqual(protected, {"proof-auditor", "proof-verifier", "proof-collector"})

    def test_cilium_routes_to_evidence_without_node_ipblock(self):
        import os
        from unittest.mock import patch
        import subprocess

        from aks_node import READER, evidence_route
        from node_evidence import listener

        parts = bootstrap(self.plan, self.actual, self.tls)
        network = {o["kind"]: o["spec"] for o in parts["objects"]["items"] if o["metadata"]["name"] == READER}
        self.assertEqual(set(network), {"NetworkPolicy", "Service", "DaemonSet"})
        template = network["DaemonSet"]["template"]
        self.assertFalse(template["spec"]["hostNetwork"])
        self.assertEqual(template["metadata"]["labels"], network["Service"]["selector"])
        self.assertEqual(network["Service"]["externalTrafficPolicy"], "Local")
        self.assertEqual(len(network["Service"]["loadBalancerSourceRanges"]), 2)
        self.assertEqual(network["NetworkPolicy"]["egress"], [])
        (rule,) = network["NetworkPolicy"]["ingress"]
        self.assertEqual(rule["ports"], [dict(protocol="TCP", port=17445)])
        selector = rule["from"][-1]
        self.assertEqual(selector["podSelector"]["matchLabels"], {"proof.onb17.io/role": "verifier"})
        self.assertEqual(
            selector["namespaceSelector"]["matchLabels"], {"kubernetes.io/metadata.name": self.plan["control"]}
        )
        for value in (
            self.actual["node_ip"],
            "127.0.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "192.0.2.50",
            "10.250.1.41",
        ):
            with patch.dict(os.environ, ONB17_EVIDENCE_IP=value):
                if value == "10.250.1.41":
                    self.assertEqual(listener(parts["node_config"]), value)
                else:
                    with self.assertRaises(ValueError):
                        listener(parts["node_config"])
        folder = self.folder / "node-evidence"
        subprocess.run(
            [
                "openssl",
                "verify",
                "-CAfile",
                folder / "ca.crt",
                "-verify_hostname",
                evidence_route(self.plan["system"]),
                folder / "server.crt",
            ],
            stdout=subprocess.DEVNULL,
            check=True,
        )
        result = enroll(self.root, self.plan, self.actual, self.tls)
        items = result["objects"]["items"]
        (egress,) = [
            i["spec"]["egress"]
            for i in items
            if i["kind"] == "NetworkPolicy" and i["metadata"]["name"] == "proof-verifier"
        ]
        (node,) = [r for r in egress if any(p["port"] == 17445 for p in r["ports"])]
        self.assertEqual(
            node["to"],
            [
                dict(
                    podSelector=dict(matchLabels=template["metadata"]["labels"]),
                    namespaceSelector=dict(matchLabels={"kubernetes.io/metadata.name": self.plan["system"]}),
                )
            ],
        )
        lbs = [i["spec"] for i in items if i["kind"] == "Service" and i["spec"].get("type") == "LoadBalancer"]
        self.assertEqual(sorted([r["ports"][0]["port"] for r in lbs]), [17443, 17444])
        for lb in lbs:
            self.assertEqual(len(lb["ports"]), 1)
            self.assertEqual(lb["loadBalancerSourceRanges"], [self.plan["addresses"]["controller"] + "/32"])

    def test_denied_before_creating_policies(self):
        for case in (
            "placement",
            "grant",
            "user",
            "locked",
            "append",
            "different_root",
            "slot",
            "profile",
            "expires",
            "command",
            "runtime",
            "control",
            "substitution",
            "sidecar",
        ):
            actual = deepcopy(self.actual)
            plan = deepcopy(self.plan)
            kube = actual["kubernetes"]
            row = kube["admission"][plan["names"][0]]["spec"]
            if case == "placement":
                row["tolerations"] = [dict(operator="Exists")]
            elif case == "grant":
                actual["gallery_assignment"]["scope"] = self.plan["scope"]
            elif case == "user":
                row["containers"][0]["securityContext"]["runAsUser"] = 0
            elif case == "locked":
                actual["journals"]["collector"]["state"] = "Unlocked"
            elif case == "append":
                actual["journals"]["collector"]["protected_append"] = True
            elif case == "different_root":
                plan["inputs"]["signer-ca.pem"] = "1" * 96
            elif case == "slot":
                kube["slots"]["proof-b"]["data"]["scope"] = plan["scope"]
            elif case == "profile":
                plan["profile_sha384"] = "9" * 96
            elif case == "expires":
                plan["expires"] += 10
            elif case == "command":
                row["containers"][0]["args"] = ["other"]
            elif case == "runtime":
                kube["runtime"]["handler"] = "runc"
            elif case == "control":
                plan["control"] = "extra"
            elif case == "substitution":
                row["containers"][0]["image"] += "1"
            else:
                kube["caa"]["spec"]["containers"].append(dict(name="extra"))
            with self.subTest(case=case), self.assertRaises(ValueError):
                enroll(self.root, plan, actual, self.tls)
            self.assertFalse((self.root / "stand.json").exists())
