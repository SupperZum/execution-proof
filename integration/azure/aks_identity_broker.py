"""Hand each service account on the shared Azure VM only its own managed-identity token.

On a dedicated VM the managed identity boundary is the VM. The compact profile
places several roles on one VM, so IMDS is reachable only by this broker's Unix
account (see `guard_rules`). The broker identifies the caller by SO_PEERCRED and
selects the client ID and allowed audiences from root-owned configuration.
"""

from datetime import datetime, timezone
import json
import os
import pwd
import re
import socket
import sys

from urllib.request import ProxyHandler, build_opener

from aks_api import AKS_SERVER
from aks_units import HARDENED, peer_uid, read_bounded
from arm_identity import ARM, _NoRedirect, _imds_token, uuid_text

BROKER_USER = "onb17-identity"
CONFIG = "/etc/onb17-identity/roles.json"
SOCKET = "/run/onb17-identity.sock"
IMDS = "169.254.169.254"
WIRESERVER = "168.63.129.16"
STORAGE = "https://storage.azure.com/"
ROLE = re.compile(r"[a-z][a-z-]{1,30}[a-z]")
RESOURCE = re.compile(r"(https://[a-z0-9.-]+(/[a-z0-9.-]*)?|api://[0-9a-f-]{36}|[0-9a-f-]{36})")
LIMIT = 1024


def check(condition, message):
    if not condition:
        raise ValueError(message)


def load(raw):
    """Validate the role table. Every role owns a distinct account and client."""
    config = json.loads(raw)
    check(set(config) == {"version", "roles"} and config["version"] == 1, "unknown broker policy")
    roles = config["roles"]
    check(0 < len(roles) <= 8, "unexpected role count")
    clients = set()
    for role, row in roles.items():
        check(
            ROLE.fullmatch(role)
            and (
                set(row) == {"client", "resources"}
                or (
                    role == "controller"
                    and set(row) == {"client", "resources", "staging"}
                    and re.fullmatch("[a-z0-9]{3,24}", row["staging"])
                )
            )
            and uuid_text(row["client"]) == row["client"]
            and row["client"] not in clients
            and 0 < len(row["resources"]) <= 4
            and len(set(row["resources"])) == len(row["resources"])
            and all(type(r) is str and RESOURCE.fullmatch(r) for r in row["resources"]),
            "invalid broker role",
        )
        clients.add(row["client"])
    return roles


def caller(connection, roles, lookup=pwd.getpwnam):
    uid = peer_uid(connection)
    matches = [role for role in roles if lookup("onb17-" + role).pw_uid == uid]
    if uid == 0 or len(matches) != 1:
        raise PermissionError("unknown service account")
    return matches[0]


def respond(connection, roles, fetch=None, lookup=pwd.getpwnam):
    connection.settimeout(5)
    role = caller(connection, roles, lookup)
    request = json.loads(read_bounded(connection, LIMIT))
    row = roles[role]
    if set(request) == {"client", "probe"}:
        if role != "controller" or request["client"] != row["client"] or "staging" not in row:
            raise PermissionError("unapproved host probe")
        reply = controller_probe(row, request["probe"])
        connection.sendall(json.dumps(reply, separators=(",", ":")).encode())
        return
    if set(request) != {"client", "resource"} or request["client"] != row["client"]:
        raise PermissionError("foreign managed identity")
    if request["resource"] not in row["resources"]:
        raise PermissionError("unapproved token audience")
    if fetch is None:
        opener = build_opener(ProxyHandler({}), _NoRedirect())

        def fetch(client, resource):
            return _imds_token(opener, client, resource)

    identity = fetch(row["client"], request["resource"])
    token = identity["access_token"]
    check(
        identity["token_type"] == "Bearer" and re.fullmatch(r"[A-Za-z0-9_.~+/-]+=*", token),
        "invalid managed-identity token response",
    )
    reply = {"token_type": "Bearer", "access_token": token}
    if "expires_on" in identity:
        reply["expires_on"] = str(int(identity["expires_on"]))
    connection.sendall(json.dumps(reply, separators=(",", ":")).encode())


def controller_probe(row, probe):
    """Expose the local VM identity and a transport check, never a Storage token or arbitrary IMDS paths."""
    if probe == "instance":
        from arm_identity import _bounded_json

        instance = _bounded_json(
            build_opener(ProxyHandler({}), _NoRedirect()),
            "http://169.254.169.254/metadata/instance/compute?api-version=2021-02-01",
            {"Metadata": "true"},
            65536,
        )
        return dict(resourceId=instance["resourceId"], vmId=uuid_text(instance["vmId"]))
    if probe == "staging":
        from aks_preflight import storage_marker
        from arm_identity import _managed_session

        check("ONB17_IDENTITY_SOCKET" not in os.environ, "recursive broker")
        opener, auth = _managed_session(row["client"], STORAGE)
        storage_marker(opener, auth, row["staging"] + ".blob.core.windows.net")
        return dict(staging=row["staging"])
    raise PermissionError("unapproved host probe")


def request_token(path, client, resource):
    return exchange(path, uuid_text(client), resource=resource)


def exchange(path, client, **fields):
    body = json.dumps(dict(client=uuid_text(client), **fields)).encode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(15)
        channel.connect(path)
        channel.sendall(body)
        channel.shutdown(socket.SHUT_WR)
        data = read_bounded(channel, 32 << 10)
    check(data, "identity broker refused the request")
    return json.loads(data)


def roles_for(clients, signer_audience, *, staging=None):
    """Default audiences per role. Kubernetes access only for the API observers."""
    audiences = {
        "controller": [ARM, AKS_SERVER, signer_audience],
        "pod-issuer": [ARM, AKS_SERVER, STORAGE, signer_audience],
        # BlobJournal reads ARM retention and versioning settings before any decision.
        "authority": [ARM, STORAGE, signer_audience],
        "signer": [ARM],
    }
    check(set(clients) <= set(audiences), "unknown shared VM role")
    table = dict(
        version=1, roles={r: dict(client=uuid_text(c), resources=audiences[r]) for r, c in clients.items()}
    )
    if staging is not None:
        check(
            "controller" in clients and re.fullmatch("[a-z0-9]{3,24}", staging), "unapproved staging account"
        )
        table["roles"]["controller"]["staging"] = staging
    return table


def guard_rules():
    """nftables: IMDS for root (guest agent) and the broker only. WireServer is also the
    Azure DNS resolver, so every account keeps port 53; its other services are root only."""
    return f"""table inet onb17_identity
delete table inet onb17_identity
table inet onb17_identity {{
    chain output {{
        type filter hook output priority 0; policy accept;
        ip daddr {IMDS} meta skuid 0 accept
        ip daddr {IMDS} meta skuid "{BROKER_USER}" accept
        ip daddr {IMDS} counter reject
        ip daddr {WIRESERVER} udp dport 53 accept
        ip daddr {WIRESERVER} tcp dport 53 accept
        ip daddr {WIRESERVER} meta skuid 0 accept
        ip daddr {WIRESERVER} counter reject
    }}
}}
"""


def units(python, azure):
    """Socket-activated broker: one short process per request, no root at runtime."""
    return {
        "onb17-identity-guard.service": """[Unit]
Description=Restrict Azure IMDS to the identity broker
DefaultDependencies=no
Before=network-pre.target onb17-identity.socket
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/onb17-identity/guard.nft

[Install]
WantedBy=multi-user.target
""",
        "onb17-identity.socket": f"""[Unit]
Description=Per-role Azure managed identity tokens
Requires=onb17-identity-guard.service
After=onb17-identity-guard.service

[Socket]
ListenStream={SOCKET}
SocketMode=0666
Accept=yes
MaxConnections=16

[Install]
WantedBy=sockets.target
""",
        "onb17-identity@.service": f"""[Unit]
Description=One Azure managed identity token
Requires=onb17-identity-guard.service

[Service]
Type=exec
User={BROKER_USER}
Group={BROKER_USER}
StandardInput=socket
StandardOutput=null
StandardError=journal
RuntimeMaxSec=20s
{HARDENED}PrivateDevices=yes
RestrictAddressFamilies=AF_UNIX AF_INET
ExecStart={python} -EB {azure}/aks_identity_broker.py {CONFIG}
""",
    }


def exec_credential(client, resource):
    """kubectl exec-credential plugin for a role on the shared VM."""
    identity = request_token(os.environ["ONB17_IDENTITY_SOCKET"], client, resource)
    status = {"token": identity["access_token"]}
    if "expires_on" in identity:
        when = datetime.fromtimestamp(int(identity["expires_on"]), timezone.utc)
        status["expirationTimestamp"] = when.strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"apiVersion": "client.authentication.k8s.io/v1beta1", "kind": "ExecCredential", "status": status}


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "exec-credential":
        print(json.dumps(exec_credential(uuid_text(sys.argv[2]), sys.argv[3])))
        raise SystemExit(0)
    if os.geteuid() == 0 or len(sys.argv) != 2:
        raise SystemExit(1)
    with open(sys.argv[1], "rb") as stream:
        table = load(stream.read(64 << 10))
    with socket.socket(fileno=0) as incoming:
        try:
            respond(incoming, table)
        except (KeyError, OSError, ValueError, json.JSONDecodeError) as error:
            # The reason only. Requests and tokens never reach the journal.
            print(f"identity request refused: {type(error).__name__}: {error}", file=sys.stderr)
            raise SystemExit(1) from None
