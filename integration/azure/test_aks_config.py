"""Check five independently rendered role roots using synthetic single-use TLS material."""

from datetime import datetime, timedelta, timezone
from hashlib import sha384
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import unittest

from cryptography.hazmat.primitives import hashes

from aks_config import PUBLIC, ROLE_CERTS, public_pins
from aks_queue import checksum, encode
from aks_scheduler import reservation
import test_aks_delivery
from test_aks_scheduler import fixture, observed_vm, uid
from test_tls_api import issue

HERE = Path(__file__).resolve().parent


def read(path):
    return json.loads(path.read_bytes())


def populate(root, cfg, now, policy=None):
    if policy is None:
        policy, _ = fixture(now)
    for role in ROLE_CERTS:
        source = root / (role + ".package")
        source.write_bytes(encode({"synthetic": role}))
        policy["packages"][role] = sha384(source.read_bytes()).hexdigest()
    scope, pins = policy["scope"], policy["gallery"]
    roles = tuple(ROLE_CERTS)
    pki = root / "separate"
    pki.mkdir(mode=0o700)
    ca = issue(pki, "ca")
    tls = dict(ca_der_sha256=ca[0].fingerprint(hashes.SHA256()).hex(), roles={})
    for name in sorted(
        set.union(*ROLE_CERTS.values())
        | {"archive-recovery", "independent-reader", "archive-relay", "node-evidence"}
    ):
        if name == "collector":
            from qualification.aks_credentials import issue as role_cert

            fp = role_cert(
                pki,
                name,
                name,
                ca,
                datetime.now(timezone.utc) + timedelta(minutes=50),
                (name, "proof-collector.control.svc"),
            )
        else:
            cert, _ = issue(pki, name, ca)
            fp = cert.fingerprint(hashes.SHA256()).hex()
        tls["roles"][name] = dict(
            dns=name,
            der_sha256=fp,
            eku="serverAuth" if name in (*roles, "node-evidence") else "clientAuth",
        )
    (root / "pki-pins.json").write_bytes(encode(tls))
    boot = dict(boot_pcrs_hex=["1" * 64] * 7, uki_pe_sha256="2" * 64, secure_boot_db_signer_sha256="3" * 64)
    (root / "aks/boot-reference.json").write_bytes(encode(boot))
    policy["spec"]["containers"][0]["image"] = cfg["selection"]["image"]
    profile = "e26a1ed027c24af4fd9e9da6dd5e136c5196ebd946d78ba2e865e7d827c2b1cf6ef9000517177a5fcab0aa8e7caf4cf2"
    policy["profile_sha384"] = profile
    images = {
        k: "acceptance/" + k + "@sha256:" + str(n) * 64
        for n, k in enumerate(("aks-installer", "aks-caa", "node-evidence"), 2)
    }
    images["encrypted-app"] = cfg["selection"]["image"].split("/", 1)[1]
    pins["image"] = "testacr.azurecr.io/" + images["aks-caa"]
    repos = (
        "execution-proof-prototype",
        "cloud-api-adaptor",
        "guest-components-prepared-dev",
        "kata-launch-dev",
        "trustee-launch-dev",
    )
    files = public_pins(root)
    approval = dict(
        profiles={"stock": boot},
        config_sha256=policy["config_sha256"],
        keys=read(root / "signer-keys.json"),
        tls=tls,
        maa=read(root / "maa-pins.json"),
        control_leaf=files["relay/server.der"],
        crl=files["Milan.crl"],
        signer_ca=files["signer-ca.pem"],
        worker=cfg["worker_sha384"],
        cosign=cfg["approved_cosign_artifact_sha256"],
        revisions={key: "f" * 40 for key in repos},
        images=images,
        registry_objects=[policy["config_sha256"]],
    )
    deployment = dict(
        scope=scope,
        packages=policy["packages"],
        node=policy["node"],
        region="eastus",
        cluster=policy["cluster_id"],
        gallery={"stock": pins["stock"]},
        tenant=pins["tenant"],
        caa_client=pins["client"],
        caa_object=pins["object"],
        outside=pins["outside"],
        clients={role: uid() for role in roles},
        containers=cfg["journal"]["containers"],
        loginServer="testacr.azurecr.io",
        registry_id=scope + "/providers/Microsoft.ContainerRegistry/registries/testacr",
        blob_scope=scope
        + "/providers/Microsoft.Storage/storageAccounts/teststorage/blobServices/default/containers",
        addresses={role: "10.1.0." + str(i) for i, role in enumerate(roles, 4)},
        signer_resource="api://" + uid(),
    )
    deployment["clients"]["controller"] = policy["controller"]["identity"]["client"]
    if "guest_scope" in pins:
        deployment["guest_scope"] = pins["guest_scope"]
    stand = dict(
        jobs=["accept-autonomy"],
        not_before=now - 31,
        expires=now + 950,
        policy=approval,
        deployment=deployment,
        autonomous=dict(inputs=files, scheduler_sha384=checksum(policy), signer_address="10.2.0.3"),
    )
    (root / "stand.json").write_bytes(encode(stand))
    (root / "scheduler-policy.json").write_bytes(encode(policy))
    for role in roles:
        target = root / role
        (target / "tls").mkdir(parents=True)
        for rel in (*PUBLIC, "stand.json", "scheduler-policy.json"):
            (target / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(root / rel, target / rel)
        if role == "controller":
            for key in ("server-key.der", "management-server.key"):
                shutil.copyfile(root / "relay" / key, target / "relay" / key)
        shutil.copyfile(pki / "ca.crt", target / "tls/ca.crt")
        for name in ROLE_CERTS[role]:
            for ext in (".crt", ".key"):
                shutil.copy(pki / (name + ext), target / "tls" / (name + ext))
    return policy, sha384(encode(stand)).hexdigest()


def observe(policy, now):
    request = reservation(policy, policy["names"][0], uid(), now)
    ticket = dict(
        request=request, job="aks-" + checksum(request)[:28], issued=now, expires=now + policy["lease_seconds"]
    )
    arm = observed_vm(policy, ticket, "a" * 64, now)["arm"]
    return dict(ticket=ticket, arm=arm)


class LocalConfiguration(unittest.TestCase):
    def setUp(self):
        test = test_aks_delivery.Delivery()
        test.setUp()
        self.addCleanup(test.doCleanups)
        self.root = test.root
        self.now = int(time.time())
        self.policy, self.pin = populate(test.root, test.cfg, self.now)
        self.request = observe(self.policy, self.now)

    def render(self, role, name="out", valid=True):
        root = self.root / role
        (root / "input").write_bytes(encode(self.request))
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                HERE / "build-service-configs.py",
                root,
                root / "input",
                root / "tls",
                root / name,
                "--role",
                role,
            ],
            env={"PATH": os.environ["PATH"], "ONB17_APPROVED_STAND_SHA384": self.pin},
            capture_output=True,
            timeout=10,
        )
        if not valid:
            self.assertNotEqual(proc.returncode, 0)
            return
        self.assertEqual(proc.returncode, 0, proc.stderr.decode()[-600:])
        self.assertEqual([p.name for p in (root / name).iterdir()], [role])
        return root / name / role / "etc/onb17"

    def test_preflight_has_no_reservation_or_foreign_keys(self):
        from aks_programs import Programs

        for role in ("controller", "collector", "verifier"):
            base = self.root / role
            config = base / "installed"
            config.mkdir(mode=0o700)
            prog = Programs(
                role, self.policy, base, base / "tls", self.pin, self.root / (role + ".package"), config=config
            )
            if role == "verifier":
                with self.assertRaises(ValueError):
                    prog.render()
                continue
            rendered = prog.render()
            self.assertEqual(rendered, prog.render())
            self.assertTrue(rendered.is_file())
            self.assertNotIn("pod", read(rendered))
            self.assertEqual(
                {p.name for p in config.rglob("*.key")},
                {"collector.key" if role == "collector" else "archive-sender.key"},
            )
            primary = prog.render(**self.request)
            self.assertTrue(primary.is_file())
            if role == "collector":
                self.assertEqual(
                    (config / "acceptance/accept-preflight/policy.json").read_bytes(),
                    (config / "acceptance" / self.request["ticket"]["job"] / "policy.json").read_bytes(),
                )

    def test_independent_render_and_recovery(self):
        outputs = {role: self.render(role) for role in ROLE_CERTS}
        job = self.request["ticket"]["job"]
        controller = read(outputs["controller"] / "controller" / (job + ".json"))
        issuer = read(outputs["pod-issuer"] / "pod-issuer" / (job + ".json"))
        selected = controller["pod"]["selection"]
        self.assertEqual(selected, issuer["job"]["selection"])
        self.assertEqual(selected["uid"], self.request["ticket"]["request"]["uid"])
        self.assertNotIn("attempt_id", selected)
        self.assertEqual(controller["pod"]["initial_observation"], self.request["arm"])
        statement = read(outputs["pod-issuer"] / "acceptance" / job / "statement.json")
        launch = read(outputs["authority"] / "acceptance" / job / "launch/template/capsule.json")["launch"]
        self.assertEqual(
            statement["effective_launch_sha384"], sha384(bytes(launch["effective_spec"])).hexdigest()
        )
        self.assertEqual(statement["validity"], dict(not_before=self.now, expires=self.now + 300))
        self.assertNotIn("attempt_id", statement)
        for role, root in outputs.items():
            self.assertEqual({p.stem for p in (root / "acceptance/tls").glob("*.key")}, ROLE_CERTS[role])
            self.assertEqual((root / "acceptance/relay/keys").is_dir(), role == "controller")
            self.assertTrue((root / role / (job + ".json")).is_file())
        retry = self.render("pod-issuer", "repeat")
        self.assertEqual(statement, read(retry / "acceptance" / job / "statement.json"))

    def test_verifier_uses_cluster_address_and_controller_uses_private_balancer(self):
        from test_aks_workloads import complete

        _, self.pin, _ = complete(self.root, self.policy)
        route = self.render("verifier") / "acceptance/tls/verifier-registrar-to-collector.json"
        self.assertEqual(read(route)["url"], "https://proof-collector.control.svc:17444")
        route = self.render("controller") / "acceptance/tls/archive-sender-to-collector.json"
        self.assertEqual(read(route)["url"], "https://collector:17444")

    def test_reject_changed_public_inputs_scope_and_unrelated_keys(self):
        (self.root / "collector/tls/unexpected.key").touch()
        self.render("collector", valid=False)
        (self.root / "verifier/tenant-intent.json").write_bytes(b"{}")
        self.render("verifier", valid=False)
        (self.root / "authority/relay/server-key.der").touch()
        self.render("authority", valid=False)
        self.request["arm"]["pod_uid"] = uid()
        self.render("pod-issuer", valid=False)
        self.request = observe(self.policy, self.now)
        self.request["ticket"]["request"]["namespace"] = "another"
        self.render("controller", valid=False)
