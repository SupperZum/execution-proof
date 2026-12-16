"""Generate private, digest-pinned Collector and verifier resources from public AKS inputs."""

import argparse
import base64
from hashlib import sha384
from ipaddress import IPv4Address, IPv4Network
import json
from pathlib import Path
import re
import time

from aks_access import controls
from aks_config import ROLE_CERTS, public_names, public_pins
from aks_node import field
from aks_queue import checksum, encode
from aks_scheduler import IMAGE, LABEL, check, policy_check
from caa_binding import PRIVATE_V4, digest_syntax
from qualification.stand import check as checked

PORTS = {"collector": 17444, "verifier": 17443}
MANAGEMENT = 17446
WORKER_LABEL = "proof.node-restriction.kubernetes.io/service"
ROLE_LABEL = "proof.onb17.io/role"
MOUNT = "/run/approved"
MANAGER = "/run/management-tls"
API = "/run/observer"
PROJECTED = "azure.workload.identity/use"


# A remounted CSI volume may acquire group bits recursively via fsGroup.
# Tighten only owned objects on the private state mount before opening the DB.
RESTORE_PRIVATE_STATE = """import os, stat, sys
path = sys.argv[1]
try:
    root = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
except FileNotFoundError:
    root = None
def restrict(fd):
    info = os.fstat(fd)
    if info.st_uid != os.geteuid() or info.st_mode & 0o007:
        raise PermissionError("foreign state or public mode")
    if info.st_mode & 0o070:
        os.fchmod(fd, stat.S_IMODE(info.st_mode) & 0o700)
if root is not None:
    restrict(root)
    for _, dirs, files, parent in os.fwalk(".", dir_fd=root):
        restrict(parent)
        for name in dirs + files:
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise PermissionError("unexpected state object")
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            try:
                restrict(fd)
            finally:
                os.close(fd)
    os.close(root)
os.execv(sys.argv[2], sys.argv[2:])
"""


def private_state_command(role):
    check(role in ("collector", "verifier", "auditor", "worker"), "no state mount")
    entry = "aks_worker" if role == "worker" else "aks_service"
    return [
        "/usr/bin/python3", "-IB", "-c", RESTORE_PRIVATE_STATE, "/var/lib/onb17-" + role + "/control",
        "/usr/bin/python3", "-B", "/opt/onb17/integration/azure/" + entry + ".py",
    ]


def private(value):
    ip = IPv4Address(value)
    check(any(ip in block for block in PRIVATE_V4), "expected a private service endpoint")
    return str(ip)


def allow(addresses, *ports):
    blocks = []
    for item in sorted(set(addresses)):
        block = IPv4Network(item, strict=True)
        check(
            block.prefixlen >= 16
            and not block.overlaps(IPv4Network("169.254.0.0/16"))
            and not block.is_multicast
            and not block.is_loopback
            and not block.is_unspecified,
            "unapproved network range",
        )
        blocks.append({"ipBlock": {"cidr": str(block)}})
    check(blocks and ports, "empty access rule")
    return dict(to=blocks, ports=[dict(port=port, protocol="TCP") for port in ports])


def network(role, policy, stand, layout, data):
    dep = stand["deployment"]
    endpoint = dep["addresses"]
    labels = {ROLE_LABEL: role}
    controller = private(endpoint["controller"])

    def source(name, port):
        if "coordination" in layout:
            return dict(
                to=[dict(podSelector={"matchLabels": {ROLE_LABEL: name}})],
                ports=[dict(port=port, protocol="TCP")],
            )
        address = layout["reader" if name == "auditor" else name]
        return allow([private(address)], port)

    inbound = [source("worker", MANAGEMENT), allow([controller], PORTS[role])]
    outbound = [allow(layout["azure_https"], 443)]
    outbound.append(
        {
            "to": [
                dict(
                    namespaceSelector={"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                    podSelector={"matchLabels": {"k8s-app": "kube-dns"}},
                )
            ],
            "ports": [dict(port=53, protocol=p) for p in ("UDP", "TCP")],
        }
    )
    if role == "collector":
        inbound.append(source("auditor", PORTS[role]))
        if "verifier" in layout["roles"]:
            inbound.append(
                dict(
                    to=[dict(podSelector={"matchLabels": {ROLE_LABEL: "verifier"}})],
                    ports=[dict(port=PORTS[role], protocol="TCP")],
                )
            )
        else:
            inbound.append(allow([private(endpoint["verifier"])], PORTS[role]))
        outbound.append(allow([private(stand["autonomous"]["signer_address"])], 4443))
    else:
        inbound.append(source("auditor", MANAGEMENT))
        for target, port in (("authority", 17441), ("pod-issuer", 17442), ("collector", PORTS["collector"])):
            outbound.append(allow([private(endpoint[target])], port))
        if "evidence_namespace" in layout:
            from aks_node import READER

            outbound.append(
                dict(
                    to=[
                        dict(
                            namespaceSelector=dict(
                                matchLabels={"kubernetes.io/metadata.name": layout["evidence_namespace"]}
                            ),
                            podSelector=dict(matchLabels={"app.kubernetes.io/name": READER}),
                        )
                    ],
                    ports=[dict(protocol="TCP", port=17445)],
                )
            )
        else:
            outbound.append(allow([private(layout["node_ip"])], 17445))
        outbound.extend(
            [
                allow([private(data["apiserver"])], 443),
                allow([private(data["api_backend"])], 443),
            ]
        )
        outbound.append(
            dict(
                to=[dict(podSelector={"matchLabels": {ROLE_LABEL: "collector"}})],
                ports=[dict(port=PORTS["collector"], protocol="TCP")],
            )
        )
    return dict(
        podSelector=dict(matchLabels=labels),
        policyTypes=["Ingress", "Egress"],
        ingress=[{"from": r["to"], "ports": r["ports"]} for r in inbound],
        egress=outbound,
    )


def archive_container(template, layout, stand, identity, uid):
    """The archive image receives only a local socket, never an API or Azure token."""
    from aks_identity import AUTHORITY, TOKEN_PATH

    image = layout["replay_image"]
    pin = digest_syntax(layout["coordination"]["runtime_manifest_sha384"], 96)
    check(
        pin == stand["policy"]["runtime_manifest_sha384"]
        and IMAGE.fullmatch(image)
        and image.startswith(stand["deployment"]["loginServer"] + "/")
        and uid in (18301, 18302, 18305),
        "wrong replay container",
    )
    spec = template["spec"]
    (main,) = spec["containers"]
    # Project explicitly for the application container. Avoid admission-time
    # mutation of the isolated image or any dependency on the node's identity.
    del template["metadata"]["labels"][PROJECTED]
    directory, filename = TOKEN_PATH.rsplit("/", 1)
    main["env"].extend(
        dict(name=k, value=v)
        for k, v in (
            ("AZURE_CLIENT_ID", identity["client_id"]),
            ("AZURE_TENANT_ID", identity["tenant"]),
            ("AZURE_FEDERATED_TOKEN_FILE", TOKEN_PATH),
            ("AZURE_AUTHORITY_HOST", AUTHORITY + "/"),
        )
    )
    token = dict(path=filename, audience="api://AzureADTokenExchange", expirationSeconds=3600)
    spec["volumes"].extend(
        [
            dict(
                name="azure-exchange",
                projected=dict(defaultMode=0o440, sources=[dict(serviceAccountToken=token)]),
            ),
            dict(name="archive-ipc", emptyDir=dict(medium="Memory", sizeLimit="1Mi")),
        ]
    )
    mount = dict(name="archive-ipc", mountPath="/run/azure-replay")
    main["volumeMounts"].extend(
        [dict(name="azure-exchange", mountPath=directory, readOnly=True), dict(mount, readOnly=True)]
    )
    spec["shareProcessNamespace"] = False
    spec["containers"].append(
        dict(
            name="archive",
            image=image,
            imagePullPolicy="IfNotPresent",
            args=[str(uid), pin],
            volumeMounts=[mount],
            securityContext=dict(
                runAsUser=18310,
                runAsGroup=uid,
                runAsNonRoot=True,
                allowPrivilegeEscalation=False,
                readOnlyRootFilesystem=True,
                capabilities=dict(drop=["ALL"]),
                seccompProfile=dict(type="RuntimeDefault"),
            ),
            resources=dict(requests=dict(cpu="250m", memory="128Mi"), limits=dict(cpu="2", memory="1024Mi")),
        )
    )


def role_inputs(role, directory, raw, policy, stand, layout):
    data = layout["roles"][role]
    workload = stand["autonomous"]["workloads"][role]
    approval = sha384(raw).hexdigest()
    pin = checksum(policy)
    opts = dict(
        role=role,
        control_namespace=layout["control"],
        mode="aks",
        policy=MOUNT + "/scheduler-policy.json",
        deployment=pin,
        inputs=MOUNT,
        pki="/etc/onb17/private",
        stand=approval,
        package="/opt/onb17/role.tar.gz",
        state="/var/lib/onb17-" + role + "/control",
        workload_identity=workload,
        tls=dict(
            role=role,
            deployment=pin,
            port=MANAGEMENT,
            cert=MANAGER + "/server.crt",
            key=MANAGER + "/server.key",
            client_ca=MANAGER + "/worker-ca.crt",
            worker_der_sha256=digest_syntax(layout["worker_der_sha256"], 64),
        ),
    )
    if "replay_image" in layout:
        opts["replay_sha384"] = stand["policy"]["runtime_manifest_sha384"]
    public = {p: (directory / p).read_bytes() for p in public_names(directory)}
    public.update({"stand.json": raw, "scheduler-policy.json": encode(policy)})
    if role == "verifier":
        opts["tls"]["auditor_der_sha256"] = digest_syntax(layout["auditor_der_sha256"], 64)
        check(layout["auditor_der_sha256"] != layout["worker_der_sha256"], "auditor shares worker identity")
        node_host = stand["policy"]["tls"]["roles"]["node-evidence"]["dns"]
        if "evidence_namespace" in layout:
            from aks_node import evidence_route

            node_host = evidence_route(layout["evidence_namespace"])
        check(re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]", node_host), "invalid node route")
        public["node.json"] = encode(
            dict(
                url="https://" + node_host + ":17445",
                cert=MANAGER + "/readiness.crt",
                key=MANAGER + "/readiness.key",
                ca=MANAGER + "/node-ca.crt",
            )
        )
        opts.update(
            arm_reader=workload["client_id"],
            subnet=layout["subnet"],
            checks=dict(node_tls=MOUNT + "/node.json"),
            api=dict(server="https://" + private(data["apiserver"]), ca=API + "/ca.crt", token=API + "/token"),
        )
    public["options.json"] = encode(opts)
    entries = {k.replace("/", "_"): base64.b64encode(v).decode() for k, v in public.items()}
    check(
        len(entries) == len(public)
        and sum(map(len, entries.values())) < 900000
        and all(b"PRIVATE KEY" not in v for v in public.values()),
        "oversized or private deployment inputs",
    )
    refs = [dict(key=k.replace("/", "_"), path=k) for k in public]
    return checksum(opts), entries, refs


def role_objects(role, directory, raw, policy, stand, layout):
    options, public, refs = role_inputs(role, directory, raw, policy, stand, layout)
    data = layout["roles"][role]
    ns = layout["control"]
    name = "proof-" + role
    identity = stand["autonomous"]["workloads"][role]
    labels = {ROLE_LABEL: role}
    uid = 18301 if role == "collector" else 18302
    service_ip = private(stand["deployment"]["addresses"][role])
    check(
        identity["client_id"] == stand["deployment"]["clients"][role]
        and IMAGE.fullmatch(data["image"])
        and data["image"].startswith(stand["deployment"]["loginServer"] + "/")
        and LABEL.fullmatch(data["pool"])
        and data["pool"] != policy["spec"]["nodeSelector"]["agentpool"]
        and LABEL.fullmatch(data["storage_class"]),
        "unapproved role deployment",
    )
    metadata = dict(name=name, namespace=ns)
    objects = []
    config_name = name + "-" + options[:16]
    objects.append(
        dict(
            apiVersion="v1",
            kind="ConfigMap",
            immutable=True,
            metadata=dict(metadata, name=config_name),
            binaryData=public,
        )
    )
    objects.append(
        dict(
            apiVersion="v1",
            kind="PersistentVolumeClaim",
            metadata=metadata,
            spec=dict(
                accessModes=["ReadWriteOncePod"],
                storageClassName=data["storage_class"],
                resources=dict(requests=dict(storage="4Gi")),
            ),
        )
    )
    volumes, mounts = [], []

    def volume(label, mount, read_only, **source):
        volumes.append(dict(name=label, **source))
        access = {"readOnly": True} if read_only else {}
        mounts.append(dict(name=label, mountPath=mount, **access))

    volume("approved", MOUNT, True, configMap=dict(name=config_name, items=refs, defaultMode=0o440))
    volume("state", "/var/lib/onb17-" + role, False, persistentVolumeClaim=dict(claimName=name))
    volume("work", "/etc/onb17", False, emptyDir=dict(medium="Memory", sizeLimit="16Mi"))
    volume("tmp", "/tmp", False, emptyDir=dict(medium="Memory", sizeLimit="128Mi"))
    for label, path, names in (
        (
            "credentials",
            "/run/role-credentials",
            ["ca.crt"] + [k + ext for k in sorted(ROLE_CERTS[role]) for ext in (".crt", ".key")],
        ),
        (
            "management",
            MANAGER,
            ["server.crt", "server.key", "worker-ca.crt"]
            + (
                ["readiness.crt", "readiness.key", "node-ca.crt"]
                if role == "verifier"
                else ["signing.crt", "signing.key"]
            ),
        ),
    ):
        volume(
            label,
            path,
            True,
            secret=dict(
                secretName=name + "-" + label, defaultMode=0o440, items=[dict(key=k, path=k) for k in names]
            ),
        )
    if role == "verifier":
        volume(
            "observer",
            API,
            True,
            projected=dict(
                defaultMode=0o440,
                sources=[
                    dict(serviceAccountToken=dict(path="token", expirationSeconds=3600)),
                    dict(configMap=dict(name="kube-root-ca.crt", items=[dict(key="ca.crt", path="ca.crt")])),
                ],
            ),
        )
    ports = [dict(name="management", containerPort=MANAGEMENT), dict(name="data", containerPort=PORTS[role])]
    probe = dict(tcpSocket=dict(port="management"), periodSeconds=10, timeoutSeconds=4, failureThreshold=2)
    container = dict(
        name=role,
        image=data["image"],
        imagePullPolicy="IfNotPresent",
        command=private_state_command(role),
        args=[MOUNT + "/options.json", "--sha384", options],
        ports=ports,
        volumeMounts=mounts,
        env=[
            field("POD_NAMESPACE", "metadata.namespace"),
            field("SERVICE_ACCOUNT", "spec.serviceAccountName"),
            field("POD_IP", "status.podIP"),
        ],
        securityContext=dict(
            allowPrivilegeEscalation=False, readOnlyRootFilesystem=True, capabilities=dict(drop=["ALL"])
        ),
        resources=dict(requests=dict(cpu="250m", memory="384Mi"), limits=dict(cpu="2", memory="1536Mi")),
        readinessProbe=probe,
        startupProbe=dict(probe, failureThreshold=18),
    )
    pod = dict(
        automountServiceAccountToken=False,
        serviceAccountName=identity["account"],
        enableServiceLinks=False,
        nodeSelector={
            "agentpool": data["pool"],
            WORKER_LABEL: data["pool"],
            "kubernetes.io/arch": "amd64",
            "kubernetes.io/os": "linux",
        },
        tolerations=[dict(key=WORKER_LABEL, value=data["pool"], operator="Equal", effect="NoSchedule")],
        securityContext=dict(
            runAsUser=uid,
            runAsGroup=uid,
            fsGroup=uid,
            fsGroupChangePolicy="OnRootMismatch",
            runAsNonRoot=True,
            seccompProfile=dict(type="RuntimeDefault"),
        ),
        volumes=volumes,
        containers=[container],
    )
    spec = dict(
        replicas=1,
        strategy=dict(type="Recreate"),
        selector=dict(matchLabels=labels),
        template=dict(metadata=dict(labels={**labels, PROJECTED: "true"}), spec=pod),
    )
    if "replay_image" in layout:
        archive_container(spec["template"], layout, stand, identity, uid)
    objects.append(
        dict(
            apiVersion="networking.k8s.io/v1",
            kind="NetworkPolicy",
            metadata=metadata,
            spec=network(role, policy, stand, layout, data),
        )
    )
    annotation = "service.beta.kubernetes.io/azure-load-balancer-"
    meta = dict(metadata, annotations={annotation + "internal": "true", annotation + "ipv4": service_ip})
    endpoints = [dict(name=p["name"], port=p["containerPort"], targetPort=p["name"]) for p in ports]
    frontend = dict(ports=endpoints)
    if "coordination" in layout:
        objects.append(
            dict(
                apiVersion="v1",
                kind="Service",
                metadata=metadata,
                spec=dict(type="ClusterIP", selector=labels, ports=endpoints),
            )
        )
        meta["name"] = name + "-private"
        frontend = dict(
            ports=[p for p in endpoints if p["name"] == "data"],
            loadBalancerSourceRanges=[private(stand["deployment"]["addresses"]["controller"]) + "/32"],
        )
    objects.append(
        dict(
            apiVersion="v1",
            kind="Service",
            metadata=meta,
            spec=dict(
                type="LoadBalancer",
                externalTrafficPolicy="Local",
                selector=labels,
                **frontend,
            ),
        )
    )
    objects.append(dict(apiVersion="apps/v1", kind="Deployment", metadata=metadata, spec=spec))
    return objects


def build(directory, layout, pin):
    raw = (directory / "stand.json").read_bytes()
    check(checksum(dict(stand_sha384=sha384(raw).hexdigest(), layout=layout)) == pin, "wrong rollout")
    stand = json.loads(raw)
    checked(stand, time.time())
    settings = stand["autonomous"]
    workloads = settings["workloads"]
    policy = json.loads((directory / "scheduler-policy.json").read_bytes())
    policy_check(policy, settings["scheduler_sha384"])
    roles = layout["roles"]
    check(
        settings["inputs"] == public_pins(directory)
        and stand["jobs"] == ["accept-autonomy"]
        and set(roles) == set(workloads)
        and policy["spec"]["nodeSelector"]["agentpool"] not in {row["pool"] for row in roles.values()}
        and len({row["image"].split("@")[-1] for row in roles.values()}) == len(roles)
        and ("coordination" in layout or layout["worker"] != layout["reader"]),
        "insufficient service isolation",
    )
    shared = []
    if "coordination" in layout:
        from aks_coordination import components

        shared = components(directory, policy, stand, layout)
        workloads = dict(workloads, auditor=layout["coordination"]["identity"])
    objects = controls(policy, layout["control"], layout["caa_account"], workloads=workloads)
    for role in sorted(roles):
        objects.extend(role_objects(role, directory, raw, policy, stand, layout))
    return dict(apiVersion="v1", kind="List", items=objects + shared)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory", type=Path)
    cli.add_argument("layout", type=Path)
    cli.add_argument("--sha384", required=True)
    args = cli.parse_args()
    print(json.dumps(build(args.directory, json.loads(args.layout.read_bytes()), args.sha384), indent=2))
