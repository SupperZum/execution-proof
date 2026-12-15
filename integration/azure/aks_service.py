"""Run one private AKS job service with its own immutable deployment inputs."""

import argparse
import json
import os
from pathlib import Path
import pwd
import time

from aks_agent import RoleAgent
from aks_api import Kubernetes
from aks_observer import ArmReader, Observer, iso
from aks_preflight import collector_probe, controller_probe, node_probe
from aks_programs import Programs
from aks_queue import checksum
from aks_scheduler import check, guest_scope, policy_check, report
from aks_services import READBACK, READBACK_ROLES, ROLES, ROUTES, server
from aks_witness import Witness
from arm_identity import uuid_text

STATE_ROOT = Path("/var/lib")


def create(options, policy):
    role, state = options["role"], Path(options["state"])
    pin = options["deployment"]
    policy_check(policy, pin)
    check(
        role in (*ROLES, "auditor") and options["tls"]["role"] == role and options["tls"]["deployment"] == pin,
        "wrong private listener",
    )
    has_api = role in ("controller", "verifier", "auditor")
    check(
        ("audit" in options) == (role == "auditor")
        and ("auditor_der_sha256" in options["tls"]) == (role in READBACK_ROLES),
        "missing or misplaced auditor input",
    )
    compact = options.get("mode", "systemd") == "aks"
    check(
        options.get("mode", "systemd") in ("aks", "systemd")
        and compact == ("workload_identity" in options)
        and (not compact or role in ("collector", "verifier", "auditor")),
        "incompatible service mode",
    )
    check(("api" in options) == has_api, "wrong Kubernetes identity")
    api = Kubernetes(**options["api"]) if has_api else None
    from aks_role_access import check_identity, install

    if has_api:
        check_identity(
            api, policy, options["control_namespace"], "retirement" if role == "controller" else role
        )
    check(("pod_api" in options) == (role in ("pod-issuer", "controller")), "wrong Pod observer identity")
    if role in ("verifier", "auditor"):
        client = uuid_text(options["arm_reader"])
        check(
            client not in (policy["gallery"]["client"], policy["controller"]["identity"]["client"]),
            "observer shares an allocation or controller identity",
        )
        reader = ArmReader(
            guest_scope(policy),
            client,
            options.get("workload_identity"),
            canary=policy["controller"]["canary"]["id"],
        )
        observer = Observer(policy, api, reader, options["subnet"])
        if role == "auditor":
            if compact:
                from aks_compact import check_replay

                audit = options["audit"]
                check_replay(audit["runtime_manifest_sha384"] if audit.get("sidecar") else None)
                check(
                    state == Path("/var/lib/onb17-auditor/control")
                    and options["workload_identity"]["account"] == "proof-auditor"
                    and options["workload_identity"]["namespace"] == options["control_namespace"],
                    "wrong auditor deployment",
                )
                state.mkdir(mode=0o700, exist_ok=True)
            check(
                not any(k in options for k in ("inputs", "pki", "stand", "package", "checks")),
                "auditor cannot operate a job",
            )
            from aks_capture import Capture

            return Witness(observer, state, capture=Capture(options["audit"], policy))
    else:
        check("arm_reader" not in options and "subnet" not in options, "unexpected observer privileges")
    implementation, extra = Programs, {}
    if compact:
        from aks_compact import PodPrograms, mount_role

        implementation, extra = PodPrograms, mount_role(role, options)
    programs = implementation(
        role,
        policy,
        Path(options["inputs"]),
        Path(options["pki"]),
        options["stand"],
        Path(options["package"]),
        retirement=api if role == "controller" else None,
        **extra,
    )
    deployment = json.loads((programs.inputs / "stand.json").read_bytes())["deployment"]
    if "pod_api" in options:
        pod_api = options["pod_api"]
        if "managed_client" in pod_api:
            check(pod_api["managed_client"] == deployment["clients"][role], "different managed Pod observer")
        install(
            programs.config,
            policy,
            options["control_namespace"],
            role,
            pod_api,
        )
    if role == "verifier":
        check(client == deployment["clients"][role], "wrong verifier managed identity")
    if not compact:
        check(state == STATE_ROOT / ("onb17-" + role) / "control", "wrong role state location")
        state.mkdir(mode=0o700, exist_ok=True)
    agent = RoleAgent(role, policy, pin, state, programs)
    try:
        agent.restore()
    except BaseException:
        if compact:
            programs.close()
        raise

    def handle(action, ticket, **fields):
        check(ROUTES[action] == role, "wrong route")
        if action in ("ready", "ready-collector") and "replay_sha384" in options:
            from aks_replay import check_live

            check_live(options["replay_sha384"])
        if action in READBACK:
            return agent.readback(ticket)
        if action == "ready":
            return node_probe(observer, ticket, options["checks"]["node_tls"])
        if action == "ready-controller":
            return controller_probe(policy, ticket, options["checks"])
        if action == "signer-" + role:
            from aks_signer import KEYS

            public = json.loads((programs.inputs / "signer-keys.json").read_bytes())
            allowed = {k: public[k] for k in sorted(KEYS[role])}
            if compact:
                check(role == "collector" and programs.ready(ticket), "missing Collector listener")
                programs.receipt_signer.ready(role, allowed)
            else:
                from aks_relay import verify_relay

                verify_relay(role, public)
            return dict(
                pod_uid=ticket["request"]["uid"], checked_utc=iso(time.time()), role=role, keys=sorted(allowed)
            )
        if action == "ready-collector":
            if compact:
                if not programs.ready(ticket):
                    return None
                return dict(
                    pod_uid=ticket["request"]["uid"], checked_utc=iso(time.time()), collector_environment="PASS"
                )
            return collector_probe(ticket)
        if action == "observe":
            return observer.observe(ticket, fields["sandbox"])
        if action == "withdraw":
            from aks_retirement import withdraw

            return withdraw(api, policy, ticket)
        return agent(action, ticket, **fields)

    if compact:
        handle.close = programs.close
    return handle


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("configuration", type=Path)
    cli.add_argument("--sha384", required=True, help="deployment-approved canonical service configuration pin")
    args = cli.parse_args()
    os.umask(0o077)
    options = json.loads(args.configuration.read_bytes())
    check(checksum(options) == args.sha384, "changed service configuration")
    role = options["role"]
    check(
        role in (*ROLES, "auditor")
        and os.geteuid() != 0
        and pwd.getpwuid(os.geteuid()).pw_name == "onb17-" + role,
        "incorrect service account",
    )
    policy = json.loads(Path(options["policy"]).read_bytes())
    if options.get("mode") == "aks":
        from aks_compact import pod_ip

        options["tls"] = dict(options["tls"], host=pod_ip())
    handle = create(options, policy)
    try:
        with server(options["tls"], policy, handle) as listener:
            report("service_ready", role=role, deployment=options["deployment"])
            listener.serve_forever()
    finally:
        if hasattr(handle, "close"):
            handle.close()


if __name__ == "__main__":
    main()
