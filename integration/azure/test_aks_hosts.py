"""Check each VM receives only its own job templates and role credentials."""

from hashlib import sha384
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from uuid import uuid4

from aks_hosts import plan, host_units, job_dropins, supervisor
from aks_queue import checksum, encode
from aks_units import TARGETS, authorized
import test_aks_config
import test_aks_workloads


def hosts(fixture):
    root = fixture.root
    policy = fixture.policy
    layout, _, _ = test_aks_workloads.complete(root, policy)
    stand = json.loads((root / "stand.json").read_bytes())
    dep = stand["deployment"]
    clients = {}
    for role in ("controller", "pod-issuer"):
        client = dep["clients"][role]
        principal = policy["controller"]["identity"]["object"] if role == "controller" else str(uuid4())
        clients[role] = dict(client=client, object=principal, username=principal)
    clients["retirement"] = clients["controller"]
    policy["kubernetes_clients"] = clients
    stand["autonomous"]["scheduler_sha384"] = checksum(policy)
    raw = encode(stand)
    pin = sha384(raw).hexdigest()
    (root / "stand.json").write_bytes(raw)
    (root / "scheduler-policy.json").write_bytes(encode(policy))
    for role in ("controller", "pod-issuer", "authority"):
        host = dict(address=dep["addresses"][role], client=dep["clients"][role])
        if role != "authority":
            host.update(api_dns="apiserver.example.test")
        if role == "controller":
            host.update(api_ip="10.0.2.8", staging="privatestorage", staging_ip="10.1.2.3")
        approved = checksum(dict(stand_sha384=pin, layout=layout, host=host, role=role))
        yield role, root, layout, host, approved


class Hosts(unittest.TestCase):
    def test_pinned_vm_inventory_and_relay_keys(self):
        fixture = test_aks_config.LocalConfiguration()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        for args in hosts(fixture):
            role, root, layout, host, pin = args
            profile = plan(*args)
            unit = profile["units"][supervisor(role)]
            self.assertIn("BindPaths=/srv/onb17/" + role + "/etc:/etc/onb17", unit)
            self.assertIn("ONB17_IDENTITY_SOCKET=/run/onb17-identity.sock", unit)
            for name in TARGETS[role]:
                self.assertIn("/srv/onb17/" + role + "/managed:/etc/onb17-managed",
                              profile["units"][f"onb17-{name}@.service.d/10-shared-host.conf"])
            self.assertIn("User=onb17-" + role + "\n", unit)
            self.assertIn(checksum(profile["files"]["options.json"]), unit)
            self.assertIn("NoNewPrivileges=yes", unit)
            self.assertEqual("api" in profile["files"]["options.json"], role == "controller")
            self.assertEqual("pod_api" in profile["files"]["options.json"], role != "authority")
            if role == "controller":
                self.assertNotIn("relay.json", profile["files"])
                self.assertNotIn("signing.key", profile["management"])
            else:
                keys = set(profile["files"]["relay.json"]["public_keys"])
                self.assertEqual(keys, {"authority", "policy"} if role == "authority" else {"tenant"})
            with self.assertRaises(ValueError):
                plan(role, root, layout, dict(host, client=str(uuid4())), pin)

    def test_exact_scope(self):
        suffix = "@aks-" + "a" * 28 + ".service"
        for role, names in TARGETS.items():
            for verb in ("start", "stop", "is-active"):
                for target in (
                    "controller",
                    "pod-controller",
                    "outbox",
                    "pod-issuer",
                    "pod-session",
                    "collector",
                    "authority",
                    "verifier",
                    "ssh",
                ):
                    self.assertEqual(authorized(role, verb, "onb17-" + target + suffix), target in names)
            for verb, name in (
                ("restart", "onb17-" + names[0] + suffix),
                ("start", "onb17-" + names[0] + suffix + "\n"),
                ("start", "onb17-" + names[0] + suffix.upper()),
                ("start", "onb17-launch.service"),
                ("start", supervisor(role)),
                ("start", "onb17-" + names[0] + "@other.service"),
            ):
                self.assertFalse(authorized(role, verb, name))

    @unittest.skipUnless(shutil.which("systemd-analyze"), "host needs systemd unit verifier")
    def test_systemd_parses_units(self):
        for role in TARGETS:
            units = host_units(
                role, "1" * 96, "2" * 96 if role in ("pod-issuer", "authority", "collector") else None
            )
            with tempfile.TemporaryDirectory() as root:
                directory = Path(root) / "etc/systemd/system"
                directory.mkdir(parents=True)
                from aks_identity_broker import units as broker_units
                units = dict(units)
                extra = broker_units("/opt/onb17/python/bin/python3", "/opt/onb17/integration/azure")
                for name, unit in {**units, **extra}.items():
                    (directory / name).parent.mkdir(parents=True, exist_ok=True)
                    (directory / name).write_text(unit)
                for program in ("usr/sbin/nft",):
                    (Path(root) / program).parent.mkdir(parents=True, exist_ok=True)
                    (Path(root) / program).touch(mode=0o755)
                for path in ("usr/bin/python3", "opt/onb17/python/bin/python3"):
                    program = Path(root) / path
                    program.parent.mkdir(parents=True)
                    program.touch(mode=0o755)
                for target in ("basic", "sysinit", "sockets", "shutdown", "network-online", "network-pre"):
                    (directory / (target + ".target")).write_text(
                        "[Unit]\nDescription=Unit test\nDefaultDependencies=no\n"
                    )
                result = subprocess.run(
                    ["systemd-analyze", "verify", "--man=no", "--root=" + root, *units],
                    capture_output=True,
                    cwd=directory,
                    timeout=8,
                )
                self.assertEqual(result.returncode, 0, result.stderr.decode()[-600:])
                self.assertFalse(
                    any(b"onb17-" in row for row in result.stderr.splitlines()), result.stderr.decode()[-600:]
                )


class SharedVM(unittest.TestCase):
    @unittest.skipUnless(shutil.which("systemd-analyze"), "host needs systemd unit verifier")
    def test_identity_and_signer_units_parse(self):
        from aks_hosts import identity_base, kbs_units, registry_units, signer_keys, signer_units

        client = lambda n: f"{n}{n}{n}{n}{n}{n}{n}{n}-{n}{n}{n}{n}-4{n}{n}{n}-8{n}{n}{n}-{n * 12}"
        files = {
            **identity_base({r: client(str(i)) for i, r in enumerate(("controller", "pod-issuer", "authority", "signer"), 1)},
                            "api://" + client("9")),
            **signer_keys(),
            **signer_units("3" * 96),
            **kbs_units("4" * 96),
            **registry_units("10.67.17.4"),
        }
        units = [Path(name).name for name in files if name.startswith("etc/systemd/system/")]
        with tempfile.TemporaryDirectory() as root:
            for name, (data, mode) in files.items():
                path = Path(root) / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            for program in ("usr/sbin/nft", "usr/bin/ssh-agent", "usr/bin/ssh-add", "usr/bin/ssh-keygen", "usr/bin/rm", "bin/sh",
                            "opt/onb17/python/bin/python3"):
                path = Path(root) / program
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch(mode=0o755)
            directory = Path(root) / "etc/systemd/system"
            for target in ("basic", "sysinit", "sockets", "shutdown", "network-online", "network-pre"):
                (directory / (target + ".target")).write_text("[Unit]\nDescription=Unit test\nDefaultDependencies=no\n")
            names = [u.replace("@.service", "@tenant.service") for u in units]
            result = subprocess.run(
                ["systemd-analyze", "verify", "--man=no", "--root=" + root, *names],
                capture_output=True, cwd=directory, timeout=8,
            )
            self.assertEqual(result.returncode, 0, result.stderr.decode()[-600:])
        self.assertNotIn(b"PRIVATE KEY", b"".join(data for data, _ in files.values()))
        self.assertIn("Type=forking", files["etc/systemd/system/onb17-signer-agent@.service"][0].decode())
        signer = files["etc/systemd/system/onb17-signer.service"][0].decode()
        self.assertNotIn("agent@kbs", signer)
        self.assertIn("User=onb17-kbs", files["etc/systemd/system/onb17-kbs-key.service"][0].decode())
        with self.assertRaises(ValueError):
            registry_units("0.0.0.0")
