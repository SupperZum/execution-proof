"""Place the stateless Scheduler, durable Worker and independent auditor in AKS."""

import base64
from hashlib import sha384
import json
import re

from aks_node import field
from aks_queue import checksum, encode
from aks_scheduler import IMAGE, LABEL, check
from aks_services import READBACK_ROLES, ROLES
from aks_trust import public_policy
from aks_workloads import (
    API,
    MANAGEMENT,
    MANAGER,
    MOUNT,
    PORTS,
    PROJECTED,
    ROLE_LABEL,
    WORKER_LABEL,
    allow,
    private,
)
from caa_binding import digest_syntax

IDS = {"scheduler": 18303, "worker": 18304, "auditor": 18305}
INBOX = 17447


def directed(roles, port):
    return dict(
        to=[dict(podSelector={"matchLabels": {ROLE_LABEL: r}}) for r in roles],
        ports=[dict(port=port, protocol="TCP")],
    )


def network(role, layout, deployment):
    cfg = layout["coordination"]
    ingress = []
    outbound = [
        allow([private(cfg[key]) for key in ("apiserver", "api_backend")], 443),
        dict(
            to=[
                dict(
                    namespaceSelector={"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                    podSelector={"matchLabels": {"k8s-app": "kube-dns"}},
                )
            ],
            ports=[dict(port=53, protocol=p) for p in ("UDP", "TCP")],
        ),
    ]
    if role == "scheduler":
        outbound.append(directed(["worker"], INBOX))
    else:
        worker = role == "worker"
        ingress.append(directed(["scheduler" if worker else "worker"], INBOX if worker else MANAGEMENT))
        hosts = ["controller", "pod-issuer"] + (["authority"] if worker else [])
        outbound.append(allow([private(deployment["addresses"][n]) for n in hosts], MANAGEMENT))
        outbound.append(directed(["collector", "verifier", "auditor"] if worker else ["verifier"], MANAGEMENT))
        if not worker:
            outbound.append(allow(layout["azure_https"], 443))
            outbound.append(directed(["collector"], PORTS["collector"]))
    return dict(
        podSelector=dict(matchLabels={ROLE_LABEL: role}),
        policyTypes=["Ingress", "Egress"],
        ingress=[{"from": r["to"], "ports": r["ports"]} for r in ingress],
        egress=outbound,
    )


def service_address(role, stand, namespace):
    if role in ("auditor", "verifier", "collector", "worker"):
        return "proof-" + role + "." + namespace + ".svc"
    return private(stand["deployment"]["addresses"][role])


def settings(role, directory, policy, stand, layout):
    cfg = layout["coordination"]
    namespace = layout["control"]
    pins = cfg["peers"]
    deployment = checksum(policy)
    api = dict(server="https://" + private(cfg["apiserver"]), ca=API + "/ca.crt", token=API + "/token")
    public = {"policy.json": encode(policy), "api.json": encode(api)}
    state = "/var/lib/onb17-" + role + "/control"
    secrets = []

    def pair(label):
        paths = [label + ".crt", label + ".key"]
        secrets.extend(paths)
        return [MANAGER + "/" + f for f in paths]

    def ca(label):
        secrets.append(label + ".crt")
        return MANAGER + "/" + label + ".crt"

    def route(name, port, authority, client):
        host = service_address(name, stand, namespace)
        cert, key = client
        message = dict(url="https://" + host + ":" + str(port), ca=authority, cert=cert, key=key)
        path = name + "-" + str(port) + ".json"
        public[path] = encode(message)
        return MOUNT + "/" + path

    if role != "scheduler":
        client = pair("client")
        authority = ca("service-ca")
        routes = {
            name: dict(tls=route(name, MANAGEMENT, authority, client), server_der_sha256=pins[name])
            for name in ((*ROLES, "auditor") if role == "worker" else READBACK_ROLES)
        }
        public["routes.json"] = encode(routes)
    if role == "auditor":
        registration = stand["policy"]["tls"]["roles"]
        public["collector.pem"] = (directory / "collector.pem").read_bytes()
        approval = public_policy(directory)
        check(
            approval["profile_sha384"] == policy["profile_sha384"]
            and json.loads((directory / "preparation.json").read_bytes())["collector_public_key"]
            == stand["policy"]["keys"]["collector"],
            "different archive policy",
        )
        public["archive-policy.json"] = encode(approval)
        if (directory / "fault").is_dir():
            public["fault-policy.json"] = encode(public_policy(directory, "fault"))
        endpoint = route("collector", PORTS["collector"], ca("archive-ca"), pair("archive-reader"))
        audit = dict(
            runtime="/opt/onb17/runtime",
            manifest="/opt/onb17/runtime.sha384",
            runtime_manifest_sha384=digest_syntax(cfg["runtime_manifest_sha384"], 96),
            registry_repository=json.loads((directory / "preparation.json").read_bytes())[
                "registry_repository"
            ],
            server_der_sha256=registration["collector"]["der_sha256"],
        )
        approved = stand["policy"]
        audit["registry"] = dict(signature=approved["cosign"], objects=sorted(approved["registry_objects"]))
        for key, path in (
            ("policy", "archive-policy.json"),
            ("public_key", "collector.pem"),
            ("routes", "routes.json"),
            ("endpoint", endpoint.split("/")[-1]),
            ("fault_policy", "fault-policy.json"),
        ):
            if path not in public:
                continue
            audit[key] = MOUNT + "/" + path
            audit[key + "_sha384"] = sha384(public[path]).hexdigest()
        cert, key = pair("server")
        tls = dict(
            role=role,
            deployment=deployment,
            port=MANAGEMENT,
            cert=cert,
            key=key,
            client_ca=ca("worker-ca"),
            worker_der_sha256=layout["worker_der_sha256"],
        )
        if "replay_image" in layout:
            audit["sidecar"] = True
        options = dict(
            role=role,
            mode="aks",
            policy=MOUNT + "/policy.json",
            deployment=deployment,
            api=api,
            control_namespace=namespace,
            state=state,
            tls=tls,
            audit=audit,
            arm_reader=cfg["identity"]["client_id"],
            workload_identity=cfg["identity"],
            subnet=layout["subnet"],
        )
        public["options.json"] = encode(options)
        args = [MOUNT + "/options.json", "--sha384", checksum(options)]
    else:
        profile = dict(role=role, deployment=deployment)
        args = [
            MOUNT + "/policy.json",
            "--sha384",
            deployment,
            "--api",
            MOUNT + "/api.json",
            "--control-namespace",
            namespace,
        ]
        if role == "worker":
            cert, key = pair("inbox")
            profile.update(
                host="POD_IP",
                port=INBOX,
                ca=ca("scheduler-ca"),
                cert=cert,
                key=key,
                peer_der_sha256=pins["scheduler"],
            )
            args.extend(
                ["--state", state, "--services", MOUNT + "/routes.json", "--services-sha384", checksum(routes)]
            )
        else:
            endpoint = route("worker", INBOX, ca("queue-ca"), pair("scheduler"))
            profile.update(
                endpoint=endpoint,
                endpoint_sha384=sha384(public["worker-" + str(INBOX) + ".json"]).hexdigest(),
                peer_der_sha256=pins["worker"],
            )
        public["inbox.json"] = encode(profile)
        args.extend(["--inbox", MOUNT + "/inbox.json", "--inbox-sha384", checksum(profile)])
    check(
        len(secrets) == len(set(secrets)) and all(b"PRIVATE KEY" not in v for v in public.values()),
        "invalid role material",
    )
    return args, secrets, public


def components(directory, policy, stand, layout):
    cfg = layout["coordination"]
    namespace = layout["control"]
    pools = cfg["pools"]
    auth = cfg["identity"]
    addresses = stand["deployment"]["addresses"]
    peers = cfg["peers"]
    check(
        set(layout["roles"]) == {"collector", "verifier"}
        and set(cfg["images"]) == set(IDS)
        and set(pools) == {"coordination", "auditor"}
        and set(peers) == set(IDS) | set(ROLES)
        and not set(IDS).intersection(policy.get("kubernetes_clients", {}))
        and not {"worker", "reader"}.intersection(layout),
        "mixed control topology",
    )
    # Like the GKE profile, unprivileged services may share a node pool, but
    # never the pool that runs the privileged Peer Pods adaptor.
    service_pools = {*pools.values(), *(r["pool"] for r in layout["roles"].values())}
    check(
        policy["spec"]["nodeSelector"]["agentpool"] not in service_pools
        and all(LABEL.fullmatch(p) for p in service_pools),
        "unprivileged service pools must exclude the Peer Pods pool",
    )
    fingerprints = [
        *peers.values(),
        layout["worker_der_sha256"],
        layout["auditor_der_sha256"],
        *(v["der_sha256"] for v in stand["policy"]["tls"]["roles"].values()),
    ]
    check(len({digest_syntax(v, 64) for v in fingerprints}) == len(fingerprints), "reused TLS identity")
    images = [*cfg["images"].values(), *(r["image"] for r in layout["roles"].values())]
    if "replay_image" in layout:
        images.append(layout["replay_image"])
    check(
        all(IMAGE.fullmatch(img) and img.startswith(stand["deployment"]["loginServer"] + "/") for img in images)
        and len({img.split("@")[1] for img in images}) == len(images),
        "distinct pinned control images required",
    )
    check(
        set(auth) == {"namespace", "account", "client_id", "tenant"}
        and auth["account"] == "proof-auditor"
        and auth["namespace"] == namespace
        and auth["tenant"] == stand["deployment"]["tenant"]
        and auth["client_id"] not in stand["deployment"]["clients"].values()
        and auth["client_id"] != stand["deployment"]["caa_client"]
        and LABEL.fullmatch(cfg["storage_class"]),
        "wrong auditor identity or storage",
    )
    check(len({private(value) for value in addresses.values()}) == len(addresses), "overlapping services")
    result = []
    for role, uid in IDS.items():
        args, secret_names, data = settings(role, directory, policy, stand, layout)
        name = "proof-" + role
        labels = {ROLE_LABEL: role}
        metadata = dict(name=name, namespace=namespace)
        objects = base64_data(data)
        config_name = name + "-" + checksum(objects)[:16]
        result.append(
            dict(
                apiVersion="v1",
                kind="ConfigMap",
                metadata=dict(metadata, name=config_name),
                immutable=True,
                binaryData=objects,
            )
        )
        volumes = [
            dict(
                name="api",
                projected=dict(
                    defaultMode=0o440,
                    sources=[
                        dict(serviceAccountToken=dict(path="token", expirationSeconds=3600)),
                        dict(
                            configMap=dict(name="kube-root-ca.crt", items=[dict(key="ca.crt", path="ca.crt")])
                        ),
                    ],
                ),
            ),
            dict(name="approved", configMap=dict(name=config_name, defaultMode=0o440)),
            dict(
                name="tls",
                secret=dict(
                    secretName=name + "-tls",
                    defaultMode=0o440,
                    items=[dict(key=k, path=k) for k in secret_names],
                ),
            ),
            dict(name="tmp", emptyDir=dict(medium="Memory", sizeLimit="128Mi")),
        ]
        mounts = [
            dict(name=key, mountPath=path, readOnly=True)
            for key, path in (("api", API), ("approved", MOUNT), ("tls", MANAGER))
        ]
        mounts.append(dict(name="tmp", mountPath="/tmp"))
        if role != "scheduler":
            volumes.append(dict(name="state", persistentVolumeClaim=dict(claimName=name)))
            mounts.append(dict(name="state", mountPath="/var/lib/onb17-" + role))
            result.append(
                dict(
                    apiVersion="v1",
                    kind="PersistentVolumeClaim",
                    metadata=metadata,
                    spec=dict(
                        accessModes=["ReadWriteOncePod"],
                        storageClassName=cfg["storage_class"],
                        resources=dict(requests=dict(storage="4Gi")),
                    ),
                )
            )
        pool = "auditor" if role == "auditor" else "coordination"
        pod_labels = dict(labels)
        if role == "auditor":
            pod_labels[PROJECTED] = "true"
        container = dict(
            name=role,
            image=cfg["images"][role],
            imagePullPolicy="IfNotPresent",
            args=args,
            volumeMounts=mounts,
            env=[
                field("POD_IP", "status.podIP"),
                field("POD_NAMESPACE", "metadata.namespace"),
                field("SERVICE_ACCOUNT", "spec.serviceAccountName"),
            ],
            securityContext=dict(
                allowPrivilegeEscalation=False, readOnlyRootFilesystem=True, capabilities=dict(drop=["ALL"])
            ),
            resources=dict(requests=dict(cpu="200m", memory="256Mi"), limits=dict(cpu="2", memory="1536Mi")),
        )
        if role != "scheduler":
            port = INBOX if role == "worker" else MANAGEMENT
            container.update(
                ports=[dict(name="private", containerPort=port)],
                readinessProbe=dict(tcpSocket=dict(port="private"), periodSeconds=5),
            )
            result.append(
                dict(
                    apiVersion="v1",
                    kind="Service",
                    metadata=metadata,
                    spec=dict(type="ClusterIP", selector=labels, ports=[dict(port=port, targetPort="private")]),
                )
            )
        template = dict(
            metadata=dict(labels=pod_labels),
            spec=dict(
                serviceAccountName=name,
                automountServiceAccountToken=False,
                enableServiceLinks=False,
                nodeSelector={
                    "agentpool": pools[pool],
                    WORKER_LABEL: pools[pool],
                    "kubernetes.io/arch": "amd64",
                    "kubernetes.io/os": "linux",
                },
                tolerations=[dict(key=WORKER_LABEL, operator="Equal", value=pools[pool], effect="NoSchedule")],
                securityContext=dict(
                    runAsNonRoot=True,
                    runAsUser=uid,
                    runAsGroup=uid,
                    fsGroup=uid,
                    seccompProfile=dict(type="RuntimeDefault"),
                ),
                volumes=volumes,
                containers=[container],
            ),
        )
        if role != "scheduler":
            from aks_workloads import private_state_command

            container["command"] = private_state_command(role)
            template["spec"]["securityContext"]["fsGroupChangePolicy"] = "OnRootMismatch"
        if role == "auditor" and "replay_image" in layout:
            from aks_workloads import archive_container

            archive_container(template, layout, stand, auth, uid)
        result.extend(
            [
                dict(
                    apiVersion="networking.k8s.io/v1",
                    kind="NetworkPolicy",
                    metadata=metadata,
                    spec=network(role, layout, stand["deployment"]),
                ),
                dict(
                    apiVersion="apps/v1",
                    kind="Deployment",
                    metadata=metadata,
                    spec=dict(
                        replicas=1,
                        selector=dict(matchLabels=labels),
                        strategy=dict(type="Recreate"),
                        template=template,
                    ),
                ),
            ]
        )
    return result


def base64_data(data):
    check(all(re.fullmatch("[a-z0-9.-]+", k) for k in data), "invalid mount key")
    objects = {key: base64.b64encode(raw).decode("ascii") for key, raw in data.items()}
    check(sum(map(len, objects.values())) < 900000, "oversized control input")
    return objects
