"""Exercise the auditor, issuer observations, journal and signatures without a live VM."""

from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from aks_audit import audit, crypto_ids, reject_foreign, unique
from aks_queue import checksum
from aks_scheduler import reservation
from test_aks_scheduler import fixture, observed_vm
from aks_reader import LIMITS
from archive_delivery import enrollment
from azure_verifier import AzureVerifier, PROFILE
from collector import Unavailable, digest, encode
from journal_collector import JournalStore
import pod_binding
from pod_issuer import Issuer
from test_aks_lifecycle import retirement
from test_authority_service import ImmutableObjects
import test_pod_binding


def simulated_snp(n, intent, cid):
    """Only the hardware boundary is synthesized. Never use this as a cloud verdict."""
    attempt = intent["statement"]["attempt_id"]
    event = str(n) * 64
    record = dict(event_id=event, task=dict(container_id=cid))
    prep = dict(boot_id=str(uuid4()), keywrap_sha384=str(n) * 96)
    proof = dict(
        authorization=dict(statement=dict(**prep, attempt_id=attempt, report_id=event)),
        delivery=dict(statement=dict(authorization_sha384=str(n) * 96, ciphertext_sha384=str(n) * 96)),
    )
    pack = encode(
        dict(
            profile=PROFILE,
            signed_intent=intent,
            execution=dict(record=record),
            challenge=dict(statement=dict(attempt_id=attempt, challenge_id=event, nonce_hex=event)),
            key_release=dict(preparation=prep, proof=proof),
            bootstrap=dict(recorder_public_key=[n] * 32),
        )
    )
    verdict = dict(
        profile=PROFILE,
        version=2,
        claim="exec_committed",
        attempt_id=attempt,
        status="verified_exec",
        identity_scope="authorized_workload_attempt",
        event_id=event,
        record_sha384=digest(encode(record)),
    )
    return pack, verdict


class Auditor(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.key = Ed25519PrivateKey.generate()
        self.manifest = self.root / "runtime.sha384"
        self.manifest.write_bytes(b"synthetic verifier manifest")
        self.verdicts = {}
        self.policy, _ = fixture(1000)
        self.policy.update(
            names=["a", "b"], slot_uids={k: str(uuid4()) for k in ("a", "b")}, config_sha256="ef" * 32
        )
        self.policy["spec"]["containers"][0].update(
            name="app", image="registry.azurecr.io/repo@sha256:" + "ab" * 32
        )
        self.jobs = {}
        self.cases, self.pins = zip(
            *(self.dossier(n, name) for n, name in enumerate(("a", "b", "a"), 1)), strict=True
        )
        self.enterContext(patch.object(AzureVerifier, "__init__", return_value=None))
        self.enterContext(
            patch.object(AzureVerifier, "replay", side_effect=lambda raw, *_: self.verdicts[digest(raw)])
        )

    def dossier(self, n, name):
        uid, sid, cid = str(uuid4()), str(n) * 64, str(n + 3) * 64
        when = 1000 + 20 * n
        request = reservation(self.policy, name, uid, when - 10)
        ticket = dict(
            request=request, job="aks-" + checksum(request)[:28], issued=when - 10, expires=when + 290
        )
        observation = observed_vm(self.policy, ticket, sid, when)
        self.jobs[ticket["job"]] = (ticket, observation)
        case = self.root / ticket["job"]
        inputs, archive = case / "independent", case / "collector"
        inputs.mkdir(parents=True)
        archive.mkdir()
        f = test_pod_binding.PodEnrollmentTest()
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.selection.update(name=name, uid=uid, sandbox_id=sid, config_sha256="ef" * 32, image=request["image"])
        f.pod["spec"]["containers"][0]["image"] = request["image"]
        f.pod["spec"]["nodeName"] = self.policy["node"]["name"]
        f.sandbox["status"]["id"] = sid
        for meta in (f.pod["metadata"], f.sandbox["status"]["metadata"]):
            meta.update(name=name, uid=uid)
        f.vm.update({k: observation["arm"][k].lower() for k in ("vm_id", "resource_id")})
        f.caa.update(
            **f.vm, sandbox_id=sid, readback_unix=when, image_version_id=self.policy["gallery"]["stock"].lower()
        )
        arm = dict(f.caa, vm=f.vm)
        binding = pod_binding.enroll(
            f.db, case.name, f.selection, f.pod, f.sandbox, f.caa, arm, cid, "10.0.0.5", when
        )
        attempt = binding["attempt_id"]
        f.pod["status"] = dict(
            phase="Running",
            containerStatuses=[
                dict(name="app", restartCount=0, containerID="containerd://" + cid, state=dict(running={}))
            ],
        )
        node = self.policy["node"]
        task = dict(
            id=cid,
            image=dict(image=f.selection["image"]),
            imageRef=f.selection["image"],
            imageId="sha256:" + f.selection["config_sha256"],
            state="CONTAINER_RUNNING",
            metadata=dict(name="app", attempt=0),
            labels={"io.kubernetes.pod.uid": uid},
        )
        obs = dict(
            caa=f.caa,
            sandbox=f.sandbox,
            container=dict(status=task),
            node=node,
            listed=dict(containers=[dict(task, podSandboxId=sid, imageRef=task["imageId"])]),
        )
        rb = Issuer.evidence(f.pod, obs, arm, when, binding)
        intent = dict(
            statement=dict(
                attempt_id=attempt,
                selected_manifest_sha256="ab" * 32,
                validity=dict(not_before=when - 2, expires=when + 10),
            )
        )
        confirmed = dict(binding=binding, intent=intent, readback=rb)
        pack, verdict = simulated_snp(n, intent, cid)
        self.verdicts[digest(pack)] = verdict
        boot = dict(uki_pe_sha256="a" * 64, boot_pcrs_hex=["b" * 64] * 7, secure_boot_db_signer_sha256="c" * 64)
        policy = dict(hardware=boot, key_release="synthetic", profile_sha384=self.policy["profile_sha384"])
        trust = dict(policy, hardware=dict(boot, vm=f.vm))
        challenge = enrollment(intent, dict(container_id=cid), verdict)
        store = JournalStore(ImmutableObjects(), case)
        store.bind_signer(self.key)
        self.assertEqual(store.register(encode(trust), encode(challenge)), attempt)
        receipt = store.submit(attempt, pack, lambda *_: verdict, self.key)
        for field in LIMITS:
            (archive / (field + ".json")).write_bytes(store.fetch(attempt, field))
        ack = dict(receipt=json.loads(receipt), guest=dict(attempt_id=attempt, pack_sha384=digest(pack)))
        retired = retirement(uid, f.vm["resource_id"], f.vm["vm_id"], when)
        pins = dict(
            job=case.name,
            selection=f.selection,
            vm=f.vm,
            node_identity=node,
            boot=boot,
            runtime_manifest_sha384=digest(self.manifest.read_bytes()),
        )
        for filename, obj, field in (
            ("trust", trust, None),
            ("policy", policy, None),
            ("challenge", challenge, None),
            ("issuer-confirmed", confirmed, "confirmed"),
            ("guest", ack, "guest"),
            ("retirement-proven", retired, "retirement"),
        ):
            (inputs / (filename + ".json")).write_bytes(encode(obj))
            pins[field or filename + ".json"] = digest(encode(obj))
        pub = self.key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        (inputs / "collector.pem").write_bytes(pub)
        pins["collector.pem"] = digest(pub)
        (inputs / "pins.json").write_bytes(encode(pins))
        return case, digest(encode(pins))

    def test_independent_a_b_and_same_name_recreation(self):
        for size, expected in ((1, 0), (3, 6)):
            result = audit(self.cases[:size], self.pins[:size], self.root, self.manifest)
            self.assertEqual(result["claims"], size)
            self.assertEqual(result["rejected_cross_attempt"], expected)
        for cases, pins in (
            (self.cases[::-1], self.pins[::-1]),
            (self.cases, self.pins[::-1]),
            (self.cases[:2], self.pins[:2]),
            (self.cases[:1] * 3, self.pins[:1] * 3),
        ):
            with self.assertRaises(ValueError):
                audit(cases, pins, self.root, self.manifest)
        (self.cases[0] / "collector/unexpected").touch()
        with self.assertRaises(ValueError):
            audit(self.cases, self.pins, self.root, self.manifest)

    def test_reused_public_bindings_and_unavailable_verifier(self):
        values = [crypto_ids(json.loads((p / "collector/pack.json").read_bytes())) for p in self.cases]
        for key in values[0]:
            rows = deepcopy(values)
            rows[2][key] = rows[0][key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                unique(rows)

        def unavailable(*args):
            raise Unavailable()

        with self.assertRaises(Unavailable):
            reject_foreign([(owner, unavailable, b"", b"", b"") for owner in ("A", "B")])
