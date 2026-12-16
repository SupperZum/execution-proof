"""Render the VM Run Command that installs the shared service VM from private staging.

The command carries only public facts: storage account, container, blob names,
SHA-384 pins and the client ID used to read staging. Payloads with keys never
pass through ARM; root on the VM downloads them with the controller identity
and the installer rejects anything whose digest differs.
"""

import argparse
import json
from pathlib import Path
import re
import shlex

from arm_identity import uuid_text

# kbs and registry need the integration tree of a role; the controller joins the
# registry group, so both come before it.
ORDER = ("identity", "signer-keys", "authority", "pod-issuer", "kbs", "registry", "controller", "signer")
PIN = re.compile(r"[0-9a-f]{96}")
NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,62}\.(tar\.gz|py)")
BLOB_API = "2021-08-06"


def check(condition, message):
    if not condition:
        raise ValueError(message)


def prelude(account, container, client):
    """Script head: a private work directory, a staging token for `client` and `fetch NAME SHA384`."""
    check(re.fullmatch("[a-z0-9]{3,24}", account) and re.fullmatch("[a-z0-9-]{3,63}", container), "staging")
    base = f"https://{account}.blob.core.windows.net/{container}/"
    return [
        "#!/bin/bash",
        "set -euo pipefail",
        "umask 077",
        "work=$(mktemp -d /var/tmp/onb17-install.XXXXXX)",
        "trap 'rm -rf \"$work\"' EXIT",
        # Root may use IMDS; the guard installed in the identity step keeps
        # every other account away from it afterwards.
        "token=$(curl -sSf --noproxy '*' -H Metadata:true "
        + shlex.quote(
            "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01"
            "&resource=https%3A%2F%2Fstorage.azure.com%2F&client_id=" + uuid_text(client)
        )
        + " | python3 -IB -c 'import json,sys; print(json.load(sys.stdin)[\"access_token\"])')",
        "fetch() {",
        '  curl -sSf --proto =https -H "Authorization: Bearer $token" -H "x-ms-version: ' + BLOB_API + '" '
        + shlex.quote(base) + '"$1" -o "$work/$1"',
        '  echo "$2  $work/$1" | sha384sum --check --quiet --strict',
        "}",
    ]


def render(account, container, client, installer, steps):
    """`installer` and each step are (blob name, sha384). Steps follow ORDER."""
    check([kind for kind, _, _ in steps] == [k for k in ORDER if k in {s[0] for s in steps}], "install order")
    for name, pin in (installer, *[(b, p) for _, b, p in steps]):
        check(NAME.fullmatch(name) and PIN.fullmatch(pin), "unexpected blob or pin")
    lines = prelude(account, container, client) + [f"fetch {shlex.quote(installer[0])} {installer[1]}"]
    for kind, blob, pin in steps:
        lines += [
            f"fetch {shlex.quote(blob)} {pin}",
            f'python3 -IB "$work/{installer[0]}" {kind} --sha384 {pin} < "$work/{blob}"',
        ]
    lines.append("echo onb17-install-complete")
    return "\n".join(lines) + "\n"


def run_command_resource(vm, name, script, timeout=1800):
    """ARM body for Microsoft.Compute/virtualMachines/runCommands (managed Run Command)."""
    check(len(script) <= 64 << 10 and "PRIVATE KEY" not in script and "Bearer ey" not in script, "unsafe script")
    return {
        "name": name,
        "id": vm + "/runCommands/" + name,
        "body": {
            "location": "eastus",
            "properties": {
                "source": {"script": script},
                "asyncExecution": False,
                "timeoutInSeconds": timeout,
                "treatFailureAsDeploymentFailure": True,
            },
        },
    }


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("manifest", type=Path, help="JSON: account, container, client, installer, steps")
    args = cli.parse_args()
    spec = json.loads(args.manifest.read_bytes())
    print(render(spec["account"], spec["container"], spec["client"], tuple(spec["installer"]),
                 [tuple(s) for s in spec["steps"]]), end="")
