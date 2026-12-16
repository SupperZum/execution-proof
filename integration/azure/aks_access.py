"""Namespace-scoped Kubernetes grants and admission constraints for AKS jobs."""

import json

from aks_scheduler import LABEL, check


def service(name, namespace):
    return dict(kind="ServiceAccount", name=name, namespace=namespace)


def subjects(policy, control_namespace):
    from arm_identity import uuid_text

    clients = policy.get("kubernetes_clients", {})
    roles = ("scheduler", "worker", "verifier", "auditor", "retirement", "controller", "pod-issuer")
    check(set(clients) <= set(roles), "unknown Kubernetes principal")
    used = {}
    selected = {}
    for role in roles:
        if role not in clients:
            selected[role] = service("proof-" + role, control_namespace)
            continue
        row = clients[role]
        client, principal, subject = (uuid_text(row[k]) for k in ("client", "object", "username"))
        check(
            subject in (client, principal)
            and principal != client
            and not {client, principal}.intersection(
                {policy["gallery"]["client"], policy["gallery"]["object"]}
            ),
            "unapproved AKS subject",
        )
        for ident in (client, principal):
            if ident in used:
                check(
                    {used[ident], role} == {"controller", "retirement"} and clients[used[ident]] == row,
                    "shared Kubernetes identity",
                )
            used[ident] = role
        selected[role] = dict(kind="User", name=subject, apiGroup="rbac.authorization.k8s.io")
    return selected


def controls(policy, control_namespace, caa_service_account, *, workloads=None):
    workload = policy["namespace"]
    gallery = policy["gallery"]
    system = gallery["namespace"]
    check(
        all(LABEL.fullmatch(n) for n in (control_namespace, caa_service_account, system, workload))
        and len({workload, control_namespace, system}) == 3,
        "isolated service namespaces required",
    )
    accounts = subjects(policy, control_namespace)
    scheduler, worker = accounts["scheduler"], accounts["worker"]
    readers = [accounts[name] for name in ("verifier", "auditor")]
    closer = accounts["retirement"]
    caa = service(caa_service_account, system)
    names = policy["names"]
    slots = ["alloc-" + n for n in names]
    prefix = "proof-" + workload
    check(LABEL.fullmatch(prefix + "-environment"), "workload namespace too long")
    resources = [
        dict(
            apiVersion="v1",
            kind=identity["kind"],
            metadata=dict(name=identity["name"], namespace=control_namespace),
            automountServiceAccountToken=False,
        )
        for identity in accounts.values()
        if identity["kind"] == "ServiceAccount"
    ]
    if workloads is not None:
        from arm_identity import uuid_text

        check(
            set(workloads) in ({"collector"}, {"collector", "verifier"}, {"collector", "verifier", "auditor"})
            and not set(workloads).intersection(policy.get("kubernetes_clients", {}))
            and len({uuid_text(w["client_id"]) for w in workloads.values()}) == len(workloads),
            "unexpected or shared service identity",
        )
        resources.append(
            dict(
                apiVersion="v1",
                kind="ServiceAccount",
                metadata=dict(name="proof-collector", namespace=control_namespace),
                automountServiceAccountToken=False,
            )
        )
        for role, workload_id in workloads.items():
            check(
                workload_id["namespace"] == control_namespace
                and workload_id["account"] == "proof-" + role
                and uuid_text(workload_id["tenant"]) == uuid_text(gallery["tenant"])
                and workload_id["client_id"]
                not in (gallery["client"], policy["controller"]["identity"]["client"]),
                "wrong federated account",
            )
            (account,) = [obj for obj in resources if obj["metadata"]["name"] == workload_id["account"]]
            account["metadata"]["annotations"] = {
                "azure.workload.identity/client-id": workload_id["client_id"],
                "azure.workload.identity/tenant-id": workload_id["tenant"],
            }

    def rule(resource, verbs, restrict=None, group=""):
        value = dict(apiGroups=[group], resources=[resource], verbs=verbs)
        if restrict:
            value["resourceNames"] = restrict
        return value

    def grant(namespace, suffix, subjects, rules):
        name = prefix + "-" + suffix
        meta = {"name": name}
        if namespace:
            meta["namespace"] = namespace
        kind = "Role" if namespace else "ClusterRole"
        header = dict(apiVersion="rbac.authorization.k8s.io/v1", metadata=meta)
        resources.extend(
            (
                dict(**header, kind=kind, rules=rules),
                dict(
                    **header,
                    kind=kind + "Binding",
                    subjects=subjects,
                    roleRef=dict(apiGroup="rbac.authorization.k8s.io", kind=kind, name=name),
                ),
            )
        )

    grant(
        None,
        "environment",
        [scheduler, worker, *readers],
        [
            rule("nodes", ["get"], [policy["node"]["name"]]),
            rule("namespaces", ["get"], [workload]),
            rule("runtimeclasses", ["get"], [policy["runtime"]], "node.k8s.io"),
        ],
    )
    grant(workload, "watch", [scheduler], [rule("pods", ["get", "list", "watch"])])
    grant(workload, "enroll", [accounts["pod-issuer"], accounts["controller"]], [rule("pods", ["get"], names)])
    grant(workload, "echo", [accounts["controller"]], [rule("pods/attach", ["get", "create"], names)])
    grant(
        workload,
        "observe",
        readers,
        [
            rule("pods", ["get"], names),
            rule("configmaps", ["get"], slots),
            rule("peerpods", ["list"], group="confidentialcontainers.org"),
        ],
    )
    grant(
        workload,
        "retire",
        [closer],
        [rule("pods", ["get", "delete"], names), rule("configmaps", ["get"], slots)],
    )
    grant(
        workload,
        "release",
        [worker],
        [rule("pods", ["get", "patch"], names), rule("configmaps", ["get", "patch"], slots)],
    )
    grant(workload, "consume", [caa], [rule("configmaps", ["patch"], slots), rule("pods", ["get"], names)])
    # A profile switch replaces the CAA Pod, so its name cannot be pinned in advance.
    grant(system, "adaptor", [worker, readers[0]], [rule("pods", ["list"])])

    def principal(identity):
        if identity["kind"] == "User":
            return json.dumps(identity["name"])
        return json.dumps("system:serviceaccount:" + identity["namespace"] + ":" + identity["name"])

    def admission(suffix, resource, operations, validations, extra=None):
        name = prefix + "-" + suffix
        header = dict(apiVersion="admissionregistration.k8s.io/v1", metadata=dict(name=name))
        constraints = dict(
            resourceRules=[
                dict(
                    apiGroups=[""],
                    apiVersions=["v1"],
                    operations=operations,
                    resources=[resource],
                    scope="Namespaced",
                )
            ]
        )
        conditions = [dict(name="namespace", expression="request.namespace == " + json.dumps(workload))]
        if extra:
            conditions.append(dict(name="selection", expression=extra))
        spec = dict(
            failurePolicy="Fail",
            matchConstraints=constraints,
            matchConditions=conditions,
            validations=[dict(expression=expr, message=msg) for expr, msg in validations],
        )
        resources.extend(
            (
                dict(**header, kind="ValidatingAdmissionPolicy", spec=spec),
                dict(
                    **header,
                    kind="ValidatingAdmissionPolicyBinding",
                    spec=dict(policyName=name, validationActions=["Deny"]),
                ),
            )
        )

    gate = json.dumps(policy["gate"])
    image = json.dumps(policy["spec"]["containers"][0]["image"])
    runtime = json.dumps(policy["runtime"])
    hostname = json.dumps(policy["node"]["name"])
    assigned = "request.userInfo.username == " + principal(worker)
    admission(
        "pod",
        "pods",
        ["CREATE", "UPDATE"],
        [
            (
                f"object.metadata.name in {json.dumps(names)} && object.spec.runtimeClassName == {runtime} "
                f"&& size(object.spec.containers) == 1 && object.spec.containers[0].image == {image} "
                "&& object.spec.restartPolicy == 'Never' && object.spec.automountServiceAccountToken == false "
                "&& !has(object.spec.nodeName) && !has(object.metadata.ownerReferences)",
                "Unapproved Pod selection",
            ),
            (
                "request.operation != 'CREATE' || (has(object.spec.schedulingGates) "
                f"&& size(object.spec.schedulingGates) == 1 && object.spec.schedulingGates[0].name == {gate})",
                "A new Pod requires the allocation gate",
            ),
            (
                f"request.operation != 'UPDATE' || ({assigned} && has(oldObject.spec.schedulingGates) "
                f"&& size(oldObject.spec.schedulingGates) == 1 && oldObject.spec.schedulingGates[0].name == {gate} "
                "&& !has(object.spec.schedulingGates) && object.spec.containers == oldObject.spec.containers "
                f"&& object.spec.nodeSelector['kubernetes.io/hostname'] == {hostname})",
                "Unapproved gate release",
            ),
        ],
    )
    admission(
        "slot",
        "configmaps",
        ["UPDATE"],
        [
            (
                "object.data.scope == oldObject.data.scope && object.metadata.uid == oldObject.metadata.uid",
                "Changed allocation scope",
            ),
            (
                f"({assigned} && oldObject.data.sandbox != 'armed' && object.data.sandbox in ['armed','cancelled'] "
                "&& size(object.data) == 6 && 'podUID' in object.data && 'reservation' in object.data && 'expires' in object.data && 'start' in object.data "
                "&& (!('podUID' in oldObject.data) || oldObject.data.podUID != object.data.podUID)) || "
                f"({assigned} && oldObject.data.sandbox == 'armed' && object.data.sandbox == 'cancelled' "
                "&& size(object.data) == size(oldObject.data) "
                "&& oldObject.data.all(k, k == 'sandbox' || object.data[k] == oldObject.data[k])) || "
                f"(request.userInfo.username == {principal(caa)} && oldObject.data.sandbox == 'armed' "
                "&& object.data.sandbox.matches('^[0-9a-f]{64}$') && size(object.data) == size(oldObject.data) "
                "&& oldObject.data.all(k, k == 'sandbox' || object.data[k] == oldObject.data[k]))",
                "Only one sandbox may consume the reserved Pod UID",
            ),
        ],
        "object.metadata.name in " + json.dumps(slots),
    )
    return resources
