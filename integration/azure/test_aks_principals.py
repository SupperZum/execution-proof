"""Verify one AKS federation per service and reject unrelated sources of authority."""

from copy import deepcopy
import unittest

from qualification.aks_principals import EXCHANGE, PROJECTED, HOSTED, qualify
from test_aks_scheduler import fixture, uid


def principals(policy=None):
    if policy is None:
        policy, _ = fixture(12345)
    scope, tenant = policy["scope"], policy["gallery"]["tenant"]
    issuer = f"https://eastus.oic.prod-aks.azure.com/{tenant}/{uid()}/"
    app = uid()
    cluster = dict(
        id=policy["cluster_id"],
        region="eastus",
        state="Succeeded",
        oidc=True,
        private=True,
        aad=True,
        azure_rbac=False,
        tenant=tenant,
        network_policy="cilium",
        workload_identity=True,
        local_disabled=True,
        issuer=issuer,
        managed=uid(),
        kubelet=uid(),
    )
    plan = dict(
        scope=scope,
        guest_scope=scope + "-guests",
        region="eastus",
        audience=app,
        tenant=tenant,
        cluster=cluster["id"],
        system="system",
        namespace="jobs",
        control="control",
        caa_account="adaptor",
        service_vm="services",
        service_size="Standard_B2ms",
        identities={r: "id-" + r for r in (*HOSTED, *PROJECTED)},
        addresses={n: f"10.2.0.{i}" for i, n in enumerate((*HOSTED, "collector", "verifier"), 4)},
    )
    actual = dict(
        cluster=cluster,
        audience=dict(
            appId=app,
            id=uid(),
            version=2,
            keys=0,
            secrets=0,
            uris=["api://" + app],
            claims=["idtyp"],
            audience="AzureADMyOrg",
        ),
        hosted={},
        projected={},
    )
    uami = scope + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/"
    rows = {r: dict(id=uami + plan["identities"][r], clientId=uid(), principalId=uid(), tenantId=tenant,
                    location="eastus") for r in HOSTED}
    vm = dict(
        id=scope + "/providers/Microsoft.Compute/virtualMachines/services",
        identity=dict(type="UserAssigned", userAssignedIdentities={
            r["id"]: dict(clientId=r["clientId"], principalId=r["principalId"]) for r in rows.values()}),
        location="eastus",
        vmId=uid(),
        provisioningState="Succeeded",
        hardwareProfile=dict(vmSize="Standard_B2ms"),
    )
    for role in HOSTED:
        row = rows[role]
        client = dict(appId=row["clientId"], id=row["principalId"], servicePrincipalType="ManagedIdentity",
                      accountEnabled=True)
        actual["hosted"][role] = dict(
            vm=deepcopy(vm), identity=row, federation=[], principal=client, username=client["id"],
            address=plan["addresses"][role], resources=[dict(id=vm["id"])]
        )
    for role in PROJECTED:
        name = plan["identities"][role]
        row = dict(
            id=scope + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/" + name,
            clientId=uid(),
            principalId=uid(),
            tenantId=tenant,
            location="eastus",
        )
        account = "adaptor" if role == "caa" else "proof-" + role
        ns = "system" if role == "caa" else "control"
        fic = dict(
            id=row["id"] + "/federatedIdentityCredentials/" + account,
            subject="system:serviceaccount:" + ns + ":" + account,
            issuer=issuer,
            audiences=[EXCHANGE],
        )
        actual["projected"][role] = dict(identity=row, federation=[fic], resources=[], bindings=[])
    return plan, actual


class ServiceIsolation(unittest.TestCase):
    def test_expected_msi_and_workload_pairs(self):
        plan, actual = principals()
        roles = qualify(plan, actual)
        self.assertEqual({r for r in roles if roles[r]["mode"] == "shared"}, set(HOSTED))
        self.assertEqual(len({roles[r]["vm_id"] for r in HOSTED}), 1)
        self.assertEqual(len({roles[r]["client"] for r in HOSTED}), len(HOSTED))
        self.assertEqual(roles["collector"]["subject"], "system:serviceaccount:control:proof-collector")
        self.assertEqual(roles["caa"]["subject"], "system:serviceaccount:system:adaptor")

    def test_reject_other_principals_or_other_token_sources(self):
        plan, actual = principals()
        for case in (
            "kubelet",
            "attached",
            "listed",
            "shared",
            "extra",
            "other_iss",
            "other_sub",
            "extra_aud",
            "wildcard",
            "public",
            "legacy",
            "local",
            "changed_vm",
            "changed_principal",
            "another_username",
            "separate_vm",
            "federated_host",
            "foreign_attach",
            "missing_attach",
            "second_host",
            "unlisted_host",
            "optional",
            "other_app",
            "issuer_host",
            "wrong_tenant",
            "replayed_name",
            "other_binding",
            "weak_policy",
        ):
            readback = deepcopy(actual)
            cluster = readback["cluster"]
            row = readback["projected"]["collector"]
            fic = row["federation"][0]
            vm = readback["hosted"]["pod-issuer"]
            if case == "kubelet":
                cluster["kubelet"] = row["identity"]["principalId"]
            elif case == "attached":
                row["bindings"] = [vm["vm"]["id"]]
            elif case == "listed":
                row["resources"] = [vm["vm"]["id"]]
            elif case == "shared":
                row["identity"]["clientId"] = vm["principal"]["appId"]
            elif case == "extra":
                row["federation"].append(fic)
            elif case == "other_iss":
                fic["issuer"] += "x/"
            elif case == "other_sub":
                fic["subject"] = fic["subject"].replace("control:", "jobs:")
            elif case == "extra_aud":
                fic["audiences"].append("https://example.test")
            elif case == "wildcard":
                fic["claimsMatchingExpression"] = {"value": "*"}
            elif case == "public":
                cluster["private"] = False
            elif case == "legacy":
                cluster["workload_identity"] = False
            elif case == "local":
                cluster["local_disabled"] = False
            elif case == "changed_vm":
                vm["vm"]["identity"]["type"] = "SystemAssigned, UserAssigned"
            elif case == "changed_principal":
                vm["principal"]["id"] = uid()
            elif case == "another_username":
                vm["username"] = uid()
            elif case == "separate_vm":
                vm["vm"]["vmId"] = uid()
            elif case == "federated_host":
                vm["federation"] = [fic]
            elif case == "foreign_attach":
                vm["vm"]["identity"]["userAssignedIdentities"][row["identity"]["id"]] = dict(
                    clientId=row["identity"]["clientId"], principalId=row["identity"]["principalId"])
            elif case == "missing_attach":
                vm["vm"]["identity"]["userAssignedIdentities"].pop(vm["identity"]["id"])
            elif case == "second_host":
                vm["resources"].append(dict(id=vm["vm"]["id"] + "-copy"))
            elif case == "unlisted_host":
                vm["resources"] = []
            elif case == "optional":
                readback["audience"]["claims"] = []
            elif case == "other_app":
                readback["audience"]["appId"] = uid()
            elif case == "issuer_host":
                cluster["issuer"] = cluster["issuer"].replace("eastus", "example")
            elif case == "wrong_tenant":
                row["identity"]["tenantId"] = uid()
            elif case == "replayed_name":
                row["identity"]["id"] += "1"
            elif case == "other_binding":
                fic["id"] += "1"
            else:
                cluster["network_policy"] = "none"
            with self.subTest(case=case), self.assertRaises(ValueError):
                qualify(plan, readback)
