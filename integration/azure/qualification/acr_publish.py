"""Publish pinned OCI layouts to the private registry with the controller's managed identity.

Runs once as root on the shared service VM during bootstrap (VM Run Command), inside
the VNet where the registry's private endpoint resolves. Every manifest is read back
by digest after the copy.
"""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
from urllib.parse import urlencode
from urllib.request import ProxyHandler, Request, build_opener

DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
REPOSITORY = re.compile(r"(acceptance|roles)/[a-z0-9-]{2,40}")
opener = build_opener(ProxyHandler({}))


def request(url, fields=None, headers=None):
    data = None if fields is None else urlencode(fields).encode()
    with opener.open(Request(url, data=data, headers=headers or {}), timeout=15) as response:
        return json.load(response)


def publish(registry, tenant, client, plan, root):
    if not re.fullmatch(r"onb17acr[a-z0-9]{4,40}\.azurecr\.io", registry):
        raise ValueError("only the dedicated private registry")
    query = urlencode({"api-version": "2018-02-01", "resource": "https://management.azure.com/", "client_id": client})
    access = request("http://169.254.169.254/metadata/identity/oauth2/token?" + query,
                     headers={"Metadata": "true"})["access_token"]
    refresh = request("https://" + registry + "/oauth2/exchange", {
        "grant_type": "access_token", "service": registry, "tenant": tenant, "access_token": access,
    })["refresh_token"]
    results = {}
    with TemporaryDirectory() as scratch:
        auth = Path(scratch) / "auth.json"
        policy = Path(scratch) / "policy.json"
        policy.write_text(json.dumps({"default": [{"type": "reject"}],
                                      "transports": {"oci": {"": [{"type": "insecureAcceptAnything"}]}}}))
        subprocess.run(["skopeo", "login", "--authfile", str(auth), "--username",
                        "00000000-0000-0000-0000-000000000000", "--password-stdin", registry],
                       input=refresh.encode(), check=True, stdout=subprocess.DEVNULL)
        for name, row in sorted(plan.items()):
            layout = root / row["layout"]
            (descriptor,) = json.loads((layout / "index.json").read_text())["manifests"]
            digest = descriptor["digest"]
            if not (DIGEST.fullmatch(digest) and digest == row["digest"] and REPOSITORY.fullmatch(row["repository"])):
                raise ValueError("unexpected publication " + name)
            ref = descriptor.get("annotations", {}).get("org.opencontainers.image.ref.name")
            source = f"oci:{layout}:{ref}" if ref else f"oci:{layout}"
            image = f"docker://{registry}/{row['repository']}"
            subprocess.run(["skopeo", "--policy", str(policy), "copy", "--quiet", "--preserve-digests",
                            "--dest-authfile", str(auth), source, image + ":onb17"], check=True)
            raw = subprocess.check_output(["skopeo", "inspect", "--authfile", str(auth), "--raw", image + "@" + digest])
            if "sha256:" + sha256(raw).hexdigest() != digest:
                raise ValueError("registry manifest changed during publication")
            results[name] = f"{registry}/{row['repository']}@{digest}"
    return results


if __name__ == "__main__":
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ("registry", "tenant", "client"):
        cli.add_argument(key)
    cli.add_argument("plan", type=Path, help="JSON name -> {layout, repository, digest}")
    args = cli.parse_args()
    plan = json.loads(args.plan.read_text())
    print(json.dumps({"status": "PASS", "images": publish(args.registry, args.tenant, args.client, plan,
                                                           args.plan.parent)}, indent=2))
