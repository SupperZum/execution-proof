"""Validate independent ARM, Kubernetes and Entra readbacks before configuring an AKS launch."""

from urllib.parse import urlsplit

from aks_scheduler import GROUP, LABEL, check
from aks_workloads import private
from arm_identity import VM_RESOURCE_ID, uuid_text


HOSTED = ("controller", "pod-issuer", "authority", "signer")
PROJECTED = ("collector", "verifier", "auditor", "caa")
EXCHANGE = "api://AzureADTokenExchange"


def audience(readback):
    app = uuid_text(readback["appId"])
    check(
        readback["id"] != app
        and uuid_text(readback["id"])
        and readback["uris"] == ["api://" + app]
        and readback["version"] == 2
        and readback["audience"] == "AzureADMyOrg"
        and readback["claims"] == ["idtyp"]
        and readback["secrets"] == readback["keys"] == 0,
        "unqualified signing audience",
    )
    return app


def cluster(plan, observed):
    group = GROUP.fullmatch(plan["scope"].lower())
    guest = GROUP.fullmatch(plan["guest_scope"].lower())
    check(
        group
        and guest
        and group[1] == guest[1]
        and group[0] != guest[0]
        and uuid_text(group[1])
        and observed["id"].lower() == plan["cluster"].lower()
        and observed["id"]
        .lower()
        .startswith(group[0] + "/providers/microsoft.containerservice/managedclusters/")
        and observed["region"] == plan["region"] == "eastus"
        and observed["state"] == "Succeeded"
        and observed["private"] is True
        and observed["local_disabled"] is True
        and observed["aad"] is True
        and observed["azure_rbac"] is False
        and observed["network_policy"] == "cilium"
        and observed["oidc"] is True
        and observed["workload_identity"] is True
        and uuid_text(observed["tenant"]) == uuid_text(plan["tenant"]),
        "unqualified control plane",
    )
    issuer = observed["issuer"]
    uri = urlsplit(issuer)
    check(
        issuer.startswith("https://")
        and uri.scheme == "https"
        and uri.netloc == plan["region"] + ".oic.prod-aks.azure.com"
        and not (uri.query or uri.fragment)
        and issuer == "https://" + uri.netloc + uri.path,
        "unexpected OIDC issuer",
    )
    path = uri.path.split("/")
    check(
        len(path) == 4
        and not path[0]
        and not path[-1]
        and uuid_text(path[1]) == plan["tenant"]
        and uuid_text(path[2]),
        "different OIDC tenant",
    )
    return issuer


def projected(plan, role, issuer, record):
    row = record["identity"]
    name = plan["identities"][role]
    prefix = plan["scope"] + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/"
    check(
        LABEL.fullmatch(name)
        and row["id"].lower() == (prefix + name).lower()
        and row["location"] == plan["region"]
        and uuid_text(row["tenantId"]) == plan["tenant"]
        and record["resources"] == []
        and record["bindings"] == [],
        "unexpected managed resource or identity scope",
    )
    namespace = plan["system"] if role == "caa" else plan["control"]
    account = plan["caa_account"] if role == "caa" else "proof-" + role
    subject = f"system:serviceaccount:{namespace}:{account}"
    check(LABEL.fullmatch(namespace) and LABEL.fullmatch(account), "invalid service subject")
    (fic,) = record["federation"]
    check(
        fic["issuer"] == issuer
        and fic["subject"] == subject
        and fic["audiences"] == [EXCHANGE]
        and not fic.get("claimsMatchingExpression")
        and fic["id"].lower() == row["id"].lower() + "/federatedidentitycredentials/" + account,
        "federation not limited to the approved service account",
    )
    return dict(
        client=uuid_text(row["clientId"]),
        object=uuid_text(row["principalId"]),
        account=account,
        namespace=namespace,
        subject=subject,
        mode="federated",
    )


def hosted(plan, role, record):
    """One shared service VM. Each role has its own user-assigned identity; the
    VM has no system-assigned identity, so IMDS never returns a VM-wide token."""
    vm, app, row = record["vm"], record["principal"], record["identity"]
    ident = vm["identity"]
    expected = plan["scope"] + "/providers/Microsoft.Compute/virtualMachines/" + plan["service_vm"]
    prefix = plan["scope"] + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/"
    name = plan["identities"][role]
    attached = {k.lower(): v for k, v in ident.get("userAssignedIdentities", {}).items()}
    expected_ids = {(prefix + plan["identities"][r]).lower() for r in HOSTED}
    mine = attached.get(row["id"].lower(), {})
    # Token claims cannot name the VM. The identity must be usable only there.
    used_by = [
        (item.get("id") if isinstance(item, dict) else item) or ""
        for item in record["resources"]
    ]
    check(
        VM_RESOURCE_ID.fullmatch(expected.lower())
        and vm["id"].lower() == expected.lower()
        and vm["location"] == plan["region"]
        and vm["provisioningState"] == "Succeeded"
        and vm["hardwareProfile"]["vmSize"] == plan["service_size"]
        and ident["type"] == "UserAssigned"
        and "principalId" not in ident
        and set(attached) == expected_ids
        and LABEL.fullmatch(name)
        and row["id"].lower() == (prefix + name).lower()
        and row["location"] == plan["region"]
        and uuid_text(row["tenantId"]) == plan["tenant"]
        and record["federation"] == []
        and [r.lower() for r in used_by] == [expected.lower()]
        and uuid_text(mine.get("clientId", "")) == uuid_text(row["clientId"])
        and uuid_text(mine.get("principalId", "")) == uuid_text(row["principalId"])
        and app["servicePrincipalType"] == "ManagedIdentity"
        and app["accountEnabled"] is True
        and uuid_text(app["id"]) == uuid_text(row["principalId"])
        and uuid_text(app["appId"]) == uuid_text(row["clientId"])
        and private(record["address"]) == plan["addresses"][role],
        "wrong service host or managed identity",
    )
    result = dict(
        client=uuid_text(app["appId"]),
        object=uuid_text(app["id"]),
        mode="shared",
        resource_id=expected,
        vm_id=uuid_text(vm["vmId"]),
        identity_id=prefix + name,
    )
    if role in ("controller", "pod-issuer"):
        username = uuid_text(record["username"])
        check(username in (result["client"], result["object"]), "different Kubernetes username")
        result["username"] = username
    return result


def qualify(plan, actual):
    issuer = cluster(plan, actual["cluster"])
    signer = audience(actual["audience"])
    check(signer == plan["audience"], "replaced application")
    check(
        set(actual["hosted"]) == set(HOSTED) and set(actual["projected"]) == set(PROJECTED),
        "incomplete identity readback",
    )
    roles = {k: hosted(plan, k, actual["hosted"][k]) for k in HOSTED}
    roles.update({k: projected(plan, k, issuer, actual["projected"][k]) for k in PROJECTED})
    hosts = [roles[r] for r in HOSTED]
    identities = [signer, *(uuid_text(actual["cluster"][k]) for k in ("kubelet", "managed"))]
    for row in roles.values():
        identities.extend((row["object"], row["client"]))
    check(
        len(set(identities)) == len(identities)
        and len({r["vm_id"] for r in hosts}) == len({r["resource_id"].lower() for r in hosts}) == 1
        and len({plan["identities"][k].lower() for k in (*HOSTED, *PROJECTED)}) == len(HOSTED) + len(PROJECTED)
        and len({roles[k]["subject"] for k in PROJECTED}) == len(PROJECTED)
        and len({plan[key] for key in ("control", "system", "namespace")}) == 3
        and len({private(v) for v in plan["addresses"].values()}) == 6,
        "overlapping service identities or routes",
    )
    return roles
