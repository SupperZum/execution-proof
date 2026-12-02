"""Render the per-node AKS evidence service with explicit CAA and CRI mounts."""
import argparse
import json
from pathlib import PurePosixPath
import re


def render(node, namespace, image, cri, readbacks, pods, uid, gid):
    if not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?", s) for s in (node, namespace)):
        raise ValueError("invalid Kubernetes selector")
    if not re.fullmatch(r"[a-z0-9./:_-]+@sha256:[0-9a-f]{64}", image):
        raise ValueError("pin the node evidence service image digest")
    if not 0 <= uid < 2**32-1 or not 0 <= gid < 2**32-1:
        raise ValueError("invalid node credential UID/GID")
    name = "snp-evidence-" + node
    if len(name) > 63:
        raise ValueError("node-scoped service name exceeds the DNS label limit")
    mounts, volumes = [], []
    for vol, path, target, kind in (("cri", cri, "/run/cri.sock", "Socket"),
                                    ("records", readbacks, "/evidence/caa", "Directory"),
                                    ("pods", pods, "/evidence/pods", "Directory")):
        p = PurePosixPath(path)
        if not p.is_absolute() or len(p.parts) < 4 or ".." in p.parts:
            raise ValueError("mount only the provisioner directory or runtime socket")
        volumes.append({"name": vol, "hostPath": {"path": str(p), "type": kind}})
        mounts.append({"name": vol, "mountPath": target, "readOnly": True})
    volumes.append({"name": "settings", "secret": {"secretName": name, "defaultMode": 0o440}})
    mounts.append({"name": "settings", "mountPath": "/etc/onb17/node", "readOnly": True})
    labels = {"app.kubernetes.io/name": name}
    container = {"name": "evidence", "image": image, "command": ["/usr/bin/python3", "-B",
                 "/opt/onb17/integration/azure/node_evidence.py", "/etc/onb17/node/config.json"],
                 "volumeMounts": mounts, "securityContext": {"allowPrivilegeEscalation": False,
                 "readOnlyRootFilesystem": True, "runAsUser": uid, "runAsGroup": gid,
                 "capabilities": {"drop": ["ALL"]}, "seccompProfile": {"type": "RuntimeDefault"}}}
    return {"apiVersion": "apps/v1", "kind": "DaemonSet", "metadata": {"name": name, "namespace": namespace},
            "spec": {"selector": {"matchLabels": labels}, "template": {"metadata": {"labels": labels},
                "spec": {"nodeSelector": {"kubernetes.io/hostname": node}, "hostNetwork": True,
                         "automountServiceAccountToken": False, "securityContext": {"fsGroup": gid}, "volumes": volumes, "containers": [container]}}}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("node", "namespace", "image", "cri", "readbacks", "pods"):
        parser.add_argument("--" + arg, required=True)
    parser.add_argument("--uid", type=int, required=True)
    parser.add_argument("--gid", type=int, required=True)
    print(json.dumps(render(**vars(parser.parse_args())), indent=2))
