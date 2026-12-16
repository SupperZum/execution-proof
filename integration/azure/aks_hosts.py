"""Render the private VM side of an AKS deployment without exporting private inputs."""

from hashlib import sha384
import json
import re
import time

from aks_access import subjects
from aks_config import ROLE_CERTS, public_pins
from aks_queue import checksum, encode
from aks_scheduler import LABEL, check, policy_check
from aks_signer import KEYS
from aks_units import HARDENED, TARGETS, UNIT_SOCKET
from aks_workloads import MANAGEMENT, private
from arm_identity import uuid_text
from caa_binding import digest_syntax
from qualification.stand import check as checked

AZURE = "/opt/onb17/integration/azure"
PYTHON = "/opt/onb17/python/bin/python3"
ROOT = "/etc/onb17-managed"
BASE = ROOT + "/approved"
MANAGEMENT_TLS = ROOT + "/management"
SERVICE_ROOT = "/srv/onb17"
IDENTITY_SOCKET = "/run/onb17-identity.sock"


def supervisor(role):
    return "onb17-" + role + "-launch.service"


def units_socket(role):
    return "onb17-" + role + "-units.socket"


def role_view(role):
    """Every role on the shared service VM sees only its own inputs at the
    paths the role code already uses. Shared code under /opt/onb17 is public."""
    base = SERVICE_ROOT + "/" + role
    return f"""BindReadOnlyPaths={base}/managed:{ROOT} {base}/role.tar.gz:/opt/onb17/role.tar.gz
BindPaths={base}/etc:/etc/onb17
Environment=ONB17_IDENTITY_SOCKET={IDENTITY_SOCKET}
"""


def job_dropins(role):
    check(role in TARGETS, "incorrect host role")
    body = "[Unit]\nRequires=onb17-identity.socket\nAfter=onb17-identity.socket\n\n[Service]\n" + role_view(role)
    return {f"onb17-{name}@.service.d/10-shared-host.conf": body for name in TARGETS[role]}


def host_units(role, service_pin, relay_pin=None):
    check(role in TARGETS and (role in KEYS) == (relay_pin is not None), "incorrect host role")
    digest_syntax(service_pin, 96)
    user = "onb17-" + role
    relay = f"onb17-signer-relay@{role}.service" if relay_pin else ""
    sock = units_socket(role)
    needs = " ".join(filter(None, (sock, "onb17-identity.socket", relay)))
    security = HARDENED + "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n"
    commands = {
        sock: f"""[Unit]
Description=Local Azure {role} unit requests

[Socket]
ListenStream={UNIT_SOCKET.format(role=role)}
SocketUser={user}
SocketGroup={user}
SocketMode=0600
Accept=yes
RemoveOnStop=yes
MaxConnections=8

[Install]
WantedBy=sockets.target
""",
        f"onb17-{role}-units@.service": f"""[Unit]
Description=One Azure {role} unit transition

[Service]
Type=exec
StandardInput=socket
StandardOutput=null
StandardError=null
{security}PrivateDevices=yes
RuntimeMaxSec=54s
ExecStart=/usr/bin/python3 -IB {AZURE}/aks_units.py {role}
""",
    }
    common = f"""Type=exec
User={user}
Group={user}
{security}Restart=on-failure
RestartSec=5s
"""
    activation = ""
    if role == "controller":
        # The controller reads the registry relay log (public digests only) to
        # export a qualification fault. It cannot write it.
        activation = (
            "RuntimeDirectory=onb17-activation\nRuntimeDirectoryMode=0700\nRuntimeDirectoryPreserve=restart\n"
            "SupplementaryGroups=onb17-registry\n"
        )
    commands[supervisor(role)] = f"""[Unit]
Description=Azure AKS {role} launch service
Wants=network-online.target
Requires={needs}
After=network-online.target {needs}

[Service]
{common}StateDirectory={user}
StateDirectoryMode=0700
{activation}ReadWritePaths=/etc/onb17
{role_view(role)}ExecStart={PYTHON} -EB {AZURE}/aks_service.py {ROOT}/options.json --sha384 {service_pin}

[Install]
WantedBy=multi-user.target
"""
    if relay:
        digest_syntax(relay_pin, 96)
        commands[relay] = f"""[Unit]
Description=Private Azure {role} signing relay
Wants=network-online.target
After=network-online.target

[Service]
{common}RuntimeDirectory=onb17-signer-relay-{role}
RuntimeDirectoryMode=0700
{role_view(role)}ExecStart={PYTHON} -EB {AZURE}/aks_relay.py {ROOT}/relay.json --sha384 {relay_pin}
"""
    return commands


def plan(role, directory, layout, host, expected):
    """Produce only the service settings, units and mount inventory for this VM."""
    raw = (directory / "stand.json").read_bytes()
    pin = sha384(raw).hexdigest()
    check(
        checksum(dict(stand_sha384=pin, layout=layout, host=host, role=role)) == expected, "changed VM inputs"
    )
    stand = json.loads(raw)
    approved, dep = checked(stand, time.time())
    policy = json.loads((directory / "scheduler-policy.json").read_bytes())
    settings = stand["autonomous"]
    policy_check(policy, settings["scheduler_sha384"])
    namespace = layout["control"]
    check(
        role in TARGETS
        and role not in settings["workloads"]
        and LABEL.fullmatch(namespace)
        and namespace != policy["namespace"]
        and settings["inputs"] == public_pins(directory)
        and policy["packages"] == dep["packages"]
        and policy["scope"] == dep["scope"]
        and policy["node"] == dep["node"]
        and host["client"] == dep["clients"][role]
        and host["address"] == dep["addresses"][role],
        "different role, scope or input set",
    )
    client = uuid_text(host["client"])
    deployed = checksum(policy)
    tls = dict(
        role=role,
        deployment=deployed,
        port=MANAGEMENT,
        host=private(host["address"]),
        cert=MANAGEMENT_TLS + "/server.crt",
        key=MANAGEMENT_TLS + "/server.key",
        client_ca=MANAGEMENT_TLS + "/worker-ca.crt",
        worker_der_sha256=digest_syntax(layout["worker_der_sha256"], 64),
    )
    if role in ("controller", "pod-issuer", "verifier"):
        tls["auditor_der_sha256"] = digest_syntax(layout["auditor_der_sha256"], 64)
        check(tls["auditor_der_sha256"] != tls["worker_der_sha256"], "auditor shares worker identity")
    options = dict(
        role=role,
        mode="systemd",
        control_namespace=namespace,
        policy=BASE + "/scheduler-policy.json",
        deployment=deployed,
        inputs=BASE,
        pki=ROOT + "/private",
        stand=pin,
        package="/opt/onb17/role.tar.gz",
        state="/var/lib/onb17-" + role + "/control",
        tls=tls,
    )
    management = ["server.crt", "server.key", "worker-ca.crt"]
    if role in ("controller", "pod-issuer", "verifier"):
        dns = host["api_dns"]
        check(re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]", dns), "invalid API DNS")
        api = dict(server="https://" + dns, ca=ROOT + "/api-ca.crt", managed_client=client)
        grants = subjects(policy, namespace)
        check(
            grants[role]["kind"] == "User" and policy["kubernetes_clients"][role]["client"] == client,
            "unbound Kubernetes observer",
        )
        if role in ("controller", "pod-issuer"):
            options.update(pod_api=api)
        if role in ("controller", "verifier"):
            options["api"] = api
    assets = {}
    if role == "controller":
        check(
            grants["controller"] == grants["retirement"]
            and policy["controller"]["identity"]["client"] == client,
            "different controller identity",
        )
        check(re.fullmatch("[a-z0-9]{3,24}", host["staging"]), "wrong staging storage")
        options["checks"] = dict(
            preflight_sender_tls="/etc/onb17/acceptance/tls/archive-sender-to-collector.json",
            collector_ip=private(dep["addresses"]["collector"]),
            staging=dict(
                storage_account=host["staging"],
                storage_ip=private(host["staging_ip"]),
                api_name=dns,
                api_ip=private(host["api_ip"]),
                ca=api["ca"],
            ),
        )
    if role == "verifier":
        management.extend(["node-ca.crt", "readiness.crt", "readiness.key"])
        node = approved["tls"]["roles"]["node-evidence"]["dns"]
        assets["node.json"] = dict(
            url="https://" + node + ":17445",
            ca=MANAGEMENT_TLS + "/node-ca.crt",
            cert=MANAGEMENT_TLS + "/readiness.crt",
            key=MANAGEMENT_TLS + "/readiness.key",
        )
        options.update(arm_reader=client, subnet=layout["subnet"], checks=dict(node_tls=ROOT + "/node.json"))
    relay = None
    if role in KEYS:
        management.extend(["signing.crt", "signing.key"])
        assets["relay.json"] = dict(
            role=role,
            client=client,
            resource=dep["signer_resource"],
            address=private(settings["signer_address"]),
            ca=BASE + "/signer-ca.pem",
            cert=MANAGEMENT_TLS + "/signing.crt",
            key=MANAGEMENT_TLS + "/signing.key",
            public_keys={key: approved["keys"][key] for key in sorted(KEYS[role])},
        )
        relay = checksum(assets["relay.json"])
    assets["options.json"] = options
    result = dict(
        files=assets,
        units=host_units(role, checksum(options), relay) | job_dropins(role),
        management=sorted(management),
        private=sorted({"ca.crt"} | {label + ext for label in ROLE_CERTS[role] for ext in (".key", ".crt")}),
        role=role,
        package=dep["packages"][role],
        approval=pin,
    )
    check(b"PRIVATE KEY" not in encode(result), "private output")
    return result


def identity_base(clients, signer_audience, *, staging=None):
    """Files for the shared VM's identity broker: units, IMDS guard and role table."""
    from aks_identity_broker import CONFIG, guard_rules, roles_for, units

    check(set(clients) == {"controller", "pod-issuer", "authority", "signer"}, "incomplete shared VM roles")
    check(len(set(clients.values())) == len(clients), "shared managed identity")
    table = roles_for(clients, signer_audience, staging=staging)
    files = {
        "usr/lib/sysusers.d/onb17-identity.conf": (
            b'u onb17-identity - "ONB-17 managed identity broker" /nonexistent /usr/sbin/nologin\n',
            0o644,
        ),
        "etc/onb17-identity/guard.nft": (guard_rules().encode(), 0o644),
        CONFIG.lstrip("/"): (encode(table), 0o644),
    }
    for name, unit in units(PYTHON, AZURE).items():
        files["etc/systemd/system/" + name] = (unit.encode(), 0o644)
    return files


# The KBS delivery key never enters the signer: it has no signing route.
SIGNER_KEYS = ("tenant", "authority", "policy", "collector")
SIGNER_STATE = "/var/lib/onb17-signer"
SIGNER_CONFIG = "/etc/onb17-signer"
KBS_STATE = "/var/lib/onb17-kbs"
KBS_CONFIG = "/etc/onb17-kbs"
KBS_HOME = "/opt/onb17/kbs"
KBS_LIBS = ("libsgx_dcap_quoteverify.so.1", "libtss2-mu.so.0")
REGISTRY_CONFIG = "/etc/onb17-registry"


def signer_keys():
    """Phase 1 on the shared VM: generate the signing keys in place. Only the
    public halves leave the VM; the deployment pins them before any role runs."""
    generate = " && ".join(
        f"( test -f {SIGNER_STATE}/{name} || ssh-keygen -q -t ed25519 -N '' -C onb17-{name} -f {SIGNER_STATE}/{name} )"
        for name in SIGNER_KEYS
    )
    unit = f"""[Unit]
Description=Generate the Azure signer keys on this VM

[Service]
Type=oneshot
RemainAfterExit=yes
User=onb17-signer
Group=onb17-signer
StateDirectory=onb17-signer
StateDirectoryMode=0700
{HARDENED}PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
ExecStart=/bin/sh -ec "{generate}"

[Install]
WantedBy=multi-user.target
"""
    kbs = f"""[Unit]
Description=Generate the KBS delivery key on this VM

[Service]
Type=oneshot
RemainAfterExit=yes
User=onb17-kbs
Group=onb17-kbs
StateDirectory=onb17-kbs
StateDirectoryMode=0700
{HARDENED}PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
ExecStart=/bin/sh -ec "test -f {KBS_STATE}/kbs || ssh-keygen -q -t ed25519 -N '' -C onb17-kbs -f {KBS_STATE}/kbs"

[Install]
WantedBy=multi-user.target
"""
    return {
        "usr/lib/sysusers.d/onb17-signer.conf": (
            f'u onb17-signer - "ONB-17 private signer" {SIGNER_STATE} /usr/sbin/nologin\n'.encode(),
            0o644,
        ),
        "usr/lib/sysusers.d/onb17-kbs.conf": (
            f'u onb17-kbs - "ONB-17 key release" {KBS_STATE} /usr/sbin/nologin\n'.encode(),
            0o644,
        ),
        "etc/systemd/system/onb17-signer-keys.service": (unit.encode(), 0o644),
        "etc/systemd/system/onb17-kbs-key.service": (kbs.encode(), 0o644),
    }


def signer_units(config_pin):
    """Phase 2: one systemd-managed agent per key, readable only by
    onb17-signer, then the signer endpoint pinned to the policy digest."""
    digest_syntax(config_pin, 96)
    runtime = "RuntimeDirectory=onb17-signer\nRuntimeDirectoryMode=0700\nRuntimeDirectoryPreserve=yes\n"
    agent = f"""[Unit]
Description=Azure signer key agent %i
Requires=onb17-signer-keys.service
After=onb17-signer-keys.service
PartOf=onb17-signer.service

[Service]
Type=forking
User=onb17-signer
Group=onb17-signer
{runtime}{HARDENED}PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
Environment=SSH_AUTH_SOCK=/run/onb17-signer/%i.sock
ExecStartPre=-/usr/bin/rm -f /run/onb17-signer/%i.sock
ExecStart=/usr/bin/ssh-agent -a /run/onb17-signer/%i.sock
ExecStartPost=/usr/bin/ssh-add -q {SIGNER_STATE}/%i
"""
    agents = " ".join(f"onb17-signer-agent@{name}.service" for name in SIGNER_KEYS)
    unit = f"""[Unit]
Description=Azure AKS private signer
Wants=network-online.target
Requires=onb17-identity.socket {agents}
After=network-online.target onb17-identity.socket {agents}
ConditionPathExists={SIGNER_CONFIG}/config.json

[Service]
Type=exec
User=onb17-signer
Group=onb17-signer
StateDirectory=onb17-signer
StateDirectoryMode=0700
{runtime}{HARDENED}RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
Environment=ONB17_IDENTITY_SOCKET={IDENTITY_SOCKET}
Restart=on-failure
RestartSec=5s
ExecStart={PYTHON} -EB {AZURE}/aks_signer.py {SIGNER_CONFIG}/config.json --sha384 {config_pin}

[Install]
WantedBy=multi-user.target
"""
    return {
        "etc/systemd/system/onb17-signer-agent@.service": (agent.encode(), 0o644),
        "etc/systemd/system/onb17-signer.service": (unit.encode(), 0o644),
    }


def kbs_units(config_pin, control_pin=None):
    """Pinned KBS on loopback. The registry relay is its only network peer.

    With control_pin, the deployment also pins the denial control configuration.
    The selection file only chooses between the two pinned configurations."""
    digest_syntax(config_pin, 96)
    control = ""
    if control_pin is not None:
        digest_syntax(control_pin, 96)
        check(control_pin != config_pin, "KBS control equals stock")
        control = (
            f" --control {KBS_CONFIG}/kbs-control.json --control-sha384 {control_pin}"
            f" --selection {KBS_CONFIG}/selected"
        )
    unit = f"""[Unit]
Description=Azure SNP key release service
Requires=onb17-kbs-key.service
After=onb17-kbs-key.service network-online.target
ConditionPathExists={KBS_CONFIG}/kbs.json

[Service]
Type=exec
User=onb17-kbs
Group=onb17-kbs
StateDirectory=onb17-kbs
StateDirectoryMode=0700
{HARDENED}RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
Environment=LD_LIBRARY_PATH={KBS_HOME}/lib
ExecStartPre={PYTHON} -EB {AZURE}/aks_kbs.py prepare {KBS_STATE} {KBS_CONFIG}/kbs.json
ExecStart={PYTHON} -EB {AZURE}/aks_kbs.py serve {KBS_HOME}/server {KBS_CONFIG}/kbs.json {KBS_CONFIG}/private-options.json --sha384 {config_pin}{control}
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
"""
    return {"etc/systemd/system/onb17-kbs.service": (unit.encode(), 0o644)}


def registry_units(listen):
    """Encrypted image origin and KBS origin on the controller address, as measured.

    The log holds digests only and is readable by the registry group."""
    private(listen)
    unit = f"""[Unit]
Description=Azure SNP encrypted image registry and key release relay
Wants=onb17-kbs.service network-online.target
After=onb17-kbs.service network-online.target

[Service]
Type=exec
User=onb17-registry
Group=onb17-registry
StateDirectory=onb17-registry
StateDirectoryMode=0750
{HARDENED}UMask=0027
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
ExecStart={PYTHON} -EB {AZURE}/aks_registry.py {REGISTRY_CONFIG} /var/lib/onb17-registry/service.jsonl --listen {listen}
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
"""
    return {
        "usr/lib/sysusers.d/onb17-registry.conf": (
            b'u onb17-registry - "ONB-17 encrypted image registry" /nonexistent /usr/sbin/nologin\n',
            0o644,
        ),
        "etc/systemd/system/onb17-registry.service": (unit.encode(), 0o644),
    }
