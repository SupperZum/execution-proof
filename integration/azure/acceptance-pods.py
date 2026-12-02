"""Render two digest-pinned Pods and the same-name recreation for a qualified AKS RuntimeClass."""
import argparse
import json
import re


def manifest(namespace, name, runtime, image):
    if not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", v)
               for v in (namespace, name, runtime)):
        raise ValueError("expected DNS labels")
    if not re.fullmatch(r"[a-z0-9./:_-]+@sha256:[0-9a-f]{64}", image):
        raise ValueError("expected a digest-pinned image")
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": namespace,
            "annotations": {"io.containerd.cri.runtime-handler": runtime}},
            "spec": {"runtimeClassName": runtime, "restartPolicy": "Never", "automountServiceAccountToken": False,
                     "enableServiceLinks": False, "containers": [{"name": "app", "image": image,
                     "imagePullPolicy": "Always", "command": ["/app"], "workingDir": "/",
                     "env": [{"name": "HOME", "value": "/"}], "stdin": True,
                     "securityContext": {"allowPrivilegeEscalation": False, "runAsUser": 1000,
                     "runAsGroup": 1000, "readOnlyRootFilesystem": True,
                     "runAsNonRoot": True, "capabilities": {"drop": ["ALL"]}}}]}}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("namespace", "runtime", "image"):
        p.add_argument("--" + arg, required=True)
    p.add_argument("--recreate", action="store_true")
    args = p.parse_args()
    names = ["proof-a"] if args.recreate else ["proof-a", "proof-b"]
    print(json.dumps({"apiVersion": "v1", "kind": "List", "items": [
        manifest(args.namespace, name, args.runtime, args.image) for name in names]}, indent=2))
