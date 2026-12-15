from copy import deepcopy
import unittest

from aks_node import resources
from aks_readiness import caa_incarnation
from aks_scheduler import guest_scope
from test_aks_scheduler import caa_pod, fixture, uid


def inputs(policy):
    return dict(
        pool=policy["spec"]["nodeSelector"]["agentpool"],
        caa_account="adaptor",
        namespace=policy["namespace"],
        names=policy["names"],
        scope=policy["scope"],
        node=policy["node"],
        gallery=policy["gallery"],
        tls_secret="caa-tls",
        subnet=policy["scope"] + "/providers/Microsoft.Network/virtualNetworks/cluster/subnets/peer",
        evidence=dict(
            secret="node-evidence",
            host="10.2.1.33",
            controller="a" * 64,
            issuer="b" * 64,
            readiness="c" * 64,
            image=policy["gallery"]["image"].split("/")[0] + "/team/node@sha256:" + "7" * 64,
        ),
    )


class WorkerDeployment(unittest.TestCase):
    def test_federated_caa_never_uses_the_services_group_or_node_identity(self):
        policy, _ = fixture(1000)
        pins = policy["gallery"]
        pins.update(guest_scope=policy["scope"] + "-guests", federated_account="adaptor")
        spec = inputs(policy)
        self.assertEqual(guest_scope(policy), pins["guest_scope"])
        daemon = resources(spec)["objects"]["items"][-2]
        worker = policy["node"]["name"]
        pod = caa_pod(pins, worker)
        pod["metadata"]["uid"] = uid()
        pod["spec"] = dict(daemon["spec"]["template"]["spec"], nodeName=worker)
        caa_incarnation(pod, pins, worker)
        for change in ("mixed", "wrong_account", "missing", "foreign", "init", "sidecar", "authority"):
            changed = deepcopy(pod)
            current = changed["spec"]
            target = current["containers"][0]
            env = {r["name"]: r for r in target["env"]}
            if change == "mixed":
                env["AZURE_SNP_MANAGED_IDENTITY"]["value"] = "true"
            elif change == "wrong_account":
                current["serviceAccountName"] = "default"
            elif change == "missing":
                current["volumes"].pop()
            elif change == "foreign":
                current["volumes"][-1]["projected"]["sources"][0]["serviceAccountToken"]["audience"] = "other"
            elif change == "init":
                current["initContainers"][0]["volumeMounts"].append(target["volumeMounts"][-1])
            elif change == "sidecar":
                current["containers"].append(dict(name="other", volumeMounts=target["volumeMounts"]))
            else:
                env["AZURE_AUTHORITY_HOST"]["value"] = "https://invalid.test"
            with self.subTest(change=change), self.assertRaises(ValueError):
                caa_incarnation(changed, pins, worker)
        for value in (
            policy["scope"],
            policy["scope"].lower(),
            policy["scope"] + "/providers",
            "/subscriptions/" + uid() + "/resourceGroups/another",
        ):
            pins["guest_scope"] = value
            with self.assertRaises(ValueError):
                resources(spec)

    def test_roles_and_independent_readiness(self):
        spec = inputs(fixture(1000)[0])
        result = resources(spec)
        objects = result["objects"]["items"]
        self.assertEqual(len(objects), 8)
        caa, node = (obj["spec"]["template"]["spec"] for obj in objects[-2:])
        self.assertEqual(caa["nodeSelector"], node["nodeSelector"])
        self.assertFalse(node["automountServiceAccountToken"])
        self.assertTrue(all(v["readOnly"] for v in node["containers"][0]["volumeMounts"]))
        self.assertEqual(
            caa["containers"][0]["readinessProbe"]["exec"]["command"], ["/opt/onb17/bin/azure-aks-ready"]
        )
        self.assertEqual(result["node_config"]["readiness_reader_sha256"], spec["evidence"]["readiness"])
        for rule in (r for obj in objects for r in obj.get("rules", [])):
            self.assertTrue({"secrets", "configmaps"}.isdisjoint(rule["resources"]))
            self.assertFalse({"exec", "impersonate", "*"} & set(rule["verbs"]))
            if "nodes" in rule["resources"]:
                self.assertEqual(rule["resourceNames"], [spec["node"]["name"]])

    def test_reject_unapproved_node_inputs(self):
        spec = inputs(fixture(1000)[0])
        for row, key, value in (
            ("gallery", "outside", spec["gallery"]["stock"]),
            ("gallery", "image", "registry/caa:latest"),
            ("gallery", "active_profile", "fault"),
            ("evidence", "readiness", spec["evidence"]["controller"]),
            ("evidence", "secret", spec["tls_secret"]),
            ("evidence", "host", "8.8.8.8"),
            (None, "subnet", spec["subnet"].replace("/cloud/", "/other/")),
        ):
            candidate = deepcopy(spec)
            (candidate[row] if row else candidate)[key] = value
            with self.assertRaises(ValueError):
                resources(candidate)
