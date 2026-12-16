"""Render the Azure CAA and node evidence services for a dedicated AKS worker."""

import argparse
from ipaddress import IPv4Address
import json
from pathlib import Path
import re

from aks_queue import checksum
from aks_scheduler import GROUP, IMAGE, LABEL, check, guest_scope, profiles
from aks_identity import AUTHORITY, TOKEN_PATH
from arm_identity import GALLERY_VERSION_ID, uuid_text
from caa_binding import PRIVATE_V4

PROBE = "/opt/onb17/bin/azure-aks-ready"
RBAC = "rbac.authorization.k8s.io"
HOSTNAME = "kubernetes.io/hostname"
READER = "proof-node-evidence"


def evidence_route(system):
    check(LABEL.fullmatch(system), "invalid evidence namespace")
    return READER + "." + system + ".svc"


def private_reader(reader, config, route):
    """Use a workload selector for Cilium and a private frontend for the two VM clients."""
    from aks_workloads import ROLE_LABEL, allow, private

    template = reader["spec"]["template"]
    spec = template["spec"]
    ns = reader["metadata"]["namespace"]
    control = route["control"]
    clients = [private(route[k]) for k in ("controller", "pod-issuer")]
    ip = private(route["address"])
    check(
        LABEL.fullmatch(control) and ns != control and len(set([*clients, ip, config["host"]])) == 4,
        "unapproved evidence address or reader",
    )
    spec.update(hostNetwork=False, dnsPolicy="ClusterFirst")
    (container,) = spec["containers"]
    container["env"].append(field("ONB17_EVIDENCE_IP", "status.podIP"))
    port = config["port"]
    container["ports"] = [dict(name="evidence", containerPort=port)]
    container["readinessProbe"] = dict(tcpSocket=dict(port="evidence"), periodSeconds=5)
    config["bind_pod_ip"] = True
    metadata = reader["metadata"]
    selector = template["metadata"]["labels"]
    annotation = "service.beta.kubernetes.io/azure-load-balancer-"
    service = dict(
        apiVersion="v1",
        kind="Service",
        metadata=dict(metadata, annotations={annotation + "internal": "true", annotation + "ipv4": ip}),
        spec=dict(
            type="LoadBalancer",
            externalTrafficPolicy="Local",
            selector=selector,
            loadBalancerSourceRanges=[x + "/32" for x in clients],
            ports=[dict(name="evidence", port=port, targetPort="evidence")],
        ),
    )
    peers = allow(clients, port)["to"]
    peers.append(
        dict(
            namespaceSelector=dict(matchLabels={"kubernetes.io/metadata.name": control}),
            podSelector=dict(matchLabels={ROLE_LABEL: "verifier"}),
        )
    )
    policy = dict(
        apiVersion="networking.k8s.io/v1",
        kind="NetworkPolicy",
        metadata=metadata,
        spec=dict(
            podSelector=dict(matchLabels=selector),
            policyTypes=["Ingress", "Egress"],
            ingress=[{"from": peers, "ports": [dict(protocol="TCP", port=port)]}],
            egress=[],
        ),
    )
    return [policy, service]


def field(name, path):
    return dict(name=name, valueFrom=dict(fieldRef=dict(fieldPath=path)))


def resources(deployment):
    """These objects precede the owner UID and final scheduler policy readbacks."""
    node = deployment["node"]
    pins = deployment["gallery"]
    pool = deployment["pool"]
    ns, jobs = pins["namespace"], deployment["namespace"]
    name, account = pins["daemonset"], deployment["caa_account"]
    worker = node["name"]
    evidence = deployment["evidence"]
    owner = "proof-" + jobs + "-caa"
    check(
        all(
            LABEL.fullmatch(k)
            for k in (
                ns,
                jobs,
                name,
                account,
                worker,
                pool,
                pins["region"],
                owner,
                evidence["secret"],
                deployment["tls_secret"],
                *deployment["names"],
            )
        ),
        "invalid worker selection",
    )
    check(
        ns != jobs
        and deployment["names"]
        and len(set(deployment["names"])) == len(deployment["names"])
        and deployment["tls_secret"] != evidence["secret"]
        and name != "proof-node-evidence",
        "worker namespace or TLS collision",
    )
    scope = deployment["scope"]
    match = GROUP.fullmatch(scope.lower())
    check(match and pins["scope"].lower() == scope.lower(), "unexpected VM group")
    subscription = uuid_text(match[1])
    group = scope.split("/")[-1]
    vm_group = guest_scope(deployment).split("/")[-1]
    for key in ("uid", "bootID"):
        uuid_text(node[key])
    approved = [pins[k].lower() for k in sorted(profiles(pins))]
    outside = pins["outside"].lower()
    check(
        all(GALLERY_VERSION_ID.fullmatch(v) and v.startswith(scope.lower() + "/") for v in approved)
        and GALLERY_VERSION_ID.fullmatch(outside)
        and not outside.startswith(scope.lower() + "/")
        and outside.split("/")[2] == subscription
        and pins["sku"] == "Standard_DC2as_v5",
        "unapproved stock or control image",
    )
    subnet = deployment["subnet"]
    check(
        re.fullmatch(
            re.escape(scope.lower())
            + r"/providers/microsoft.network/virtualnetworks/[a-z0-9_.-]+/subnets/[a-z0-9_.-]+",
            subnet.lower(),
        ),
        "guest subnet outside deployment",
    )
    check(
        all(IMAGE.fullmatch(s) for s in (pins["image"], evidence["image"]))
        and pins["image"].split("/")[0] == evidence["image"].split("/")[0]
        and pins["image"].split("@")[1] != evidence["image"].split("@")[1],
        "worker package mismatch",
    )
    check(
        any(IPv4Address(evidence["host"]) in block for block in PRIVATE_V4),
        "node evidence requires a private address",
    )
    readers = [evidence[k] for k in ("controller", "issuer", "readiness")]
    check(
        len(set(readers)) == 3 and all(re.fullmatch("[a-f0-9]{64}", s) for s in readers),
        "node evidence requires three distinct reader certificates",
    )
    selector = {"agentpool": pool, HOSTNAME: worker}

    def daemon(label, spec):
        labels = {"app.kubernetes.io/name": label}
        return dict(
            apiVersion="apps/v1",
            kind="DaemonSet",
            metadata=dict(name=label, namespace=ns),
            spec=dict(
                selector=dict(matchLabels=labels),
                template=dict(
                    metadata=dict(labels=labels),
                    spec=dict(
                        spec,
                        nodeSelector=selector,
                        hostNetwork=True,
                        dnsPolicy="ClusterFirstWithHostNet",
                        enableServiceLinks=False,
                    ),
                ),
            ),
        )

    def volumes(paths, secret, base):
        entries, mounts = [], []
        for label, path, kind, mount in paths:
            entries.append(dict(name=label, hostPath=dict(path=path, type=kind)))
            mounts.append(dict(name=label, mountPath=mount or path, readOnly=bool(mount)))
        entries.append(dict(name="settings", secret=dict(secretName=secret, defaultMode=0o400)))
        mounts.append(dict(name="settings", mountPath=base, readOnly=True))
        return entries, mounts

    tls = "/etc/onb17/tls"
    env = dict(
        CLOUD_PROVIDER="azure",
        AZURE_CLIENT_ID=uuid_text(pins["client"]),
        AZURE_TENANT_ID=uuid_text(pins["tenant"]),
        AZURE_SUBSCRIPTION_ID=subscription,
        AZURE_RESOURCE_GROUP=vm_group,
        AZURE_IMAGE_ID=pins[pins["active_profile"]],
        AZURE_SNP_OUTSIDE_IMAGE_ID=pins["outside"],
        AZURE_SUBNET_ID=subnet,
        AZURE_REGION=pins["region"],
        AZURE_INSTANCE_SIZE=pins["sku"],
        AZURE_SNP_EXECUTION_PROOF="true",
        AZURE_SNP_MANAGED_IDENTITY="true",
        ENABLE_SECURE_BOOT="true",
        DISABLECVM="false",
        USE_PUBLIC_IP="false",
        AZURE_SNP_READBACK_DIR="/run/peerpod/readbacks",
        PODS_DIR="/run/peerpod/pods",
        REMOTE_HYPERVISOR_ENDPOINT="/run/peerpod/hypervisor.sock",
        CACERT_FILE=tls + "/ca.crt",
        CERT_FILE=tls + "/client.crt",
        CERT_KEY=tls + "/client.key",
        TLS_MIN_VERSION="VersionTLS13",
        PROXY_TIMEOUT="5m",
        PEERPODS_LIMIT_PER_NODE="1",
        TUNNEL_TYPE="vxlan",
    )
    entries, mounts = volumes(
        [
            ("peerpod", "/run/peerpod", "DirectoryOrCreate", None),
            ("netns", "/run/netns", "DirectoryOrCreate", None),
            ("xtables", "/run/xtables.lock", "FileOrCreate", None),
        ],
        deployment["tls_secret"],
        tls,
    )
    mounts[1]["mountPropagation"] = "HostToContainer"
    mounts.append(dict(mounts[1], mountPath="/var/run/netns"))
    if "federated_account" in pins:
        check(pins["federated_account"] == account, "wrong CAA identity")
        # Explicit projection keeps the exchange token out of the init container.
        env.update(
            AZURE_SNP_MANAGED_IDENTITY="false",
            AZURE_AUTHORITY_HOST=AUTHORITY + "/",
            AZURE_SNP_GALLERY_RESOURCE_GROUP=group,
            AZURE_FEDERATED_TOKEN_FILE=TOKEN_PATH,
        )
        directory, filename = TOKEN_PATH.rsplit("/", 1)
        token = dict(path=filename, audience="api://AzureADTokenExchange", expirationSeconds=3600)
        entries.append(
            dict(
                name="caa-exchange",
                projected=dict(defaultMode=0o400, sources=[dict(serviceAccountToken=token)]),
            )
        )
        mounts.append(dict(name="caa-exchange", mountPath=directory, readOnly=True))
    image = dict(image=pins["image"], imagePullPolicy="IfNotPresent")
    caa = daemon(
        name,
        dict(
            serviceAccountName=account,
            automountServiceAccountToken=True,
            volumes=entries,
            initContainers=[
                dict(
                    **image,
                    name="readback-scope",
                    command=[
                        "/usr/bin/install",
                        "-d",
                        "-m",
                        "0700",
                        env["AZURE_SNP_READBACK_DIR"],
                        env["PODS_DIR"],
                    ],
                    volumeMounts=[mounts[0]],
                )
            ],
            containers=[
                dict(
                    **image,
                    name="caa",
                    args=["azure"],
                    volumeMounts=mounts,
                    env=[dict(name=k, value=v) for k, v in env.items()]
                    + [field("NODE_NAME", "spec.nodeName"), field("POD_UID", "metadata.uid")],
                    securityContext=dict(
                        runAsUser=0,
                        allowPrivilegeEscalation=False,
                        capabilities=dict(add=["NET_ADMIN", "SYS_ADMIN"]),
                    ),
                    startupProbe=dict(
                        httpGet=dict(path="/startup", port=8000, host="127.0.0.1"),
                        failureThreshold=30,
                        periodSeconds=10,
                    ),
                    readinessProbe={
                        "exec": dict(command=[PROBE]),
                        "periodSeconds": 30,
                        "timeoutSeconds": 25,
                        "failureThreshold": 1,
                    },
                )
            ],
        ),
    )
    base = "/etc/onb17/node"
    entries, mounts = volumes(
        [
            ("cri", "/run/containerd/containerd.sock", "Socket", "/run/cri.sock"),
            ("records", env["AZURE_SNP_READBACK_DIR"], "Directory", "/evidence/caa"),
            ("pods", env["PODS_DIR"], "Directory", "/evidence/pods"),
        ],
        evidence["secret"],
        base,
    )
    config = dict(
        node=node,
        host=evidence["host"],
        port=17445,
        namespace=jobs,
        caa_dir="/evidence/caa",
        pods_dir="/evidence/pods",
        cri_endpoint="unix:///run/cri.sock",
        crictl="/usr/bin/crictl",
        cert=base + "/server.crt",
        tls_key=base + "/server.key",
        client_ca=base + "/ca.crt",
        client_sha256=readers[0],
        enrollment_reader_sha256=readers[1],
        readiness_reader_sha256=readers[2],
    )
    reader = daemon(
        READER,
        dict(
            automountServiceAccountToken=False,
            volumes=entries,
            containers=[
                dict(
                    name="evidence",
                    image=evidence["image"],
                    imagePullPolicy="IfNotPresent",
                    command=[
                        "/usr/bin/python3",
                        "-B",
                        "/opt/onb17/integration/azure/node_evidence.py",
                        base + "/config.json",
                    ],
                    env=[field("ONB17_PROBE_UID", "metadata.uid")],
                    volumeMounts=mounts,
                    securityContext=dict(
                        runAsUser=0,
                        runAsGroup=0,
                        allowPrivilegeEscalation=False,
                        readOnlyRootFilesystem=True,
                        capabilities=dict(drop=["ALL"]),
                        seccompProfile=dict(type="RuntimeDefault"),
                    ),
                )
            ],
        ),
    )
    account_object = dict(apiVersion="v1", kind="ServiceAccount", metadata=dict(name=account, namespace=ns))
    objects = [account_object]
    if "service" in evidence:
        objects.extend(private_reader(reader, config, evidence["service"]))

    def grant(namespace, rules):
        kind = "Role" if namespace else "ClusterRole"
        metadata = dict(name=owner)
        if namespace:
            metadata["namespace"] = namespace
        common = dict(apiVersion=RBAC + "/v1", metadata=metadata)
        objects.extend(
            [
                dict(**common, kind=kind, rules=rules),
                dict(
                    **common,
                    kind=kind + "Binding",
                    roleRef=dict(apiGroup=RBAC, kind=kind, name=owner),
                    subjects=[dict(kind="ServiceAccount", name=account, namespace=ns)],
                ),
            ]
        )

    # The startup checker lists pods across namespaces with a node field selector.
    grant(
        None,
        [
            dict(apiGroups=[""], resources=["pods"], verbs=["list"]),
            dict(apiGroups=[""], resources=["nodes"], resourceNames=[worker], verbs=["get", "patch"]),
            dict(apiGroups=[""], resources=["nodes/status"], resourceNames=[worker], verbs=["patch"]),
        ],
    )
    grant(
        jobs,
        [
            dict(
                apiGroups=[""],
                resources=["pods/finalizers"],
                resourceNames=deployment["names"],
                verbs=["update"],
            ),
            dict(apiGroups=[""], resources=["serviceaccounts"], resourceNames=["default"], verbs=["get"]),
            dict(apiGroups=["confidentialcontainers.org"], resources=["peerpods"], verbs=["create", "patch"]),
        ],
    )
    runtime = dict(
        apiVersion="node.k8s.io/v1",
        kind="RuntimeClass",
        metadata=dict(name="kata-remote"),
        handler="kata-remote",
        scheduling=dict(nodeSelector={"agentpool": pool, "onb17.azure-snp/ready": "true"}),
    )
    return dict(
        objects=dict(apiVersion="v1", kind="List", items=[*objects, runtime, caa, reader]), node_config=config
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument("--sha384", required=True)
    args = parser.parse_args()
    options = json.loads(args.file.read_bytes())
    check(checksum(options) == args.sha384, "unapproved AKS node inputs")
    print(json.dumps(resources(options), indent=2))


if __name__ == "__main__":
    main()
