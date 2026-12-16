from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import aks_fault
from aks_fault import PHASES, DELIVERED, audit, check_observations, digest, encode
from pod_binding import enroll
from qualification.fault_export import collect
from qualification.release_log import observation
from test_aks_lifecycle import retirement
import test_pod_binding


class Fault(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        f = test_pod_binding.PodEnrollmentTest()
        f.setUp()
        self.addCleanup(f.doCleanups)
        sid, cid, layer = "a" * 64, "b" * 64, "c" * 64
        group = f.vm["resource_id"].split("/providers/")[0]
        root = group + "/providers/"
        suffix = "podvm-api-aaaaaaaa"
        f.vm.update(resource_id=root + "microsoft.compute/virtualmachines/" + suffix)
        f.caa.update(f.vm, sandbox_id=sid)
        f.selection.update(sandbox_id=sid, config_sha256="d" * 64)
        f.sandbox["status"]["id"] = sid
        f.arm["vm"] = f.vm
        b = enroll(f.db, "job", f.selection, f.pod, f.sandbox, f.caa, f.arm, cid, "10.0.0.5", 1000)
        fields = {k: v for k, v in b.items() if k != "attempt_id"}
        uid, attempt = b["pod"]["uid"], b["attempt_id"]
        manifest = b["pod"]["manifest_sha256"]
        self.trust = dict(hardware=dict(vm=f.vm))
        self.pins = dict(
            scope=b["pod"],
            scenario="post-pull-eperm",
            container_id=cid,
            signature_artifact_sha256="2" * 64,
            manifest_sha256=manifest,
            registry_objects=[manifest, "2" * 64, "3" * 64, f.selection["config_sha256"], layer],
            job="job",
            node=dict(name=b["pod"]["node"], uid=uid, bootID=f.vm["vm_id"]),
            resource_group=group,
            attempt_id=attempt,
            image_version_id=f.caa["image_version_id"],
            allocation=dict(
                f.vm,
                sandbox=sid,
                state="Succeeded",
                private_ip="10.0.0.5",
                pod_uid=uid,
                disk=root + "microsoft.compute/disks/" + suffix + "-disk",
                nic=root + "microsoft.network/networkInterfaces/" + suffix + "-net",
            ),
            retirement=retirement(uid, f.vm["resource_id"], f.vm["vm_id"], 1010),
            not_before=999,
            expires=1050,
            trust=self.trust,
        )
        recipient = {"kty": "RSA", "alg": "RSA-OAEP-256", "n": "synthetic", "e": "AQAB"}
        authorization = dict(statement=dict(attempt_id=attempt, keywrap_sha384=digest(encode(recipient))))
        intent = dict(statement=dict(attempt_id=attempt, selected_manifest_sha256=manifest))
        self.request = encode(dict(authorization=authorization, recipient=recipient))
        self.response = dict(
            receipt=dict(statement=dict(ciphertext_sha384=digest(b"omitted"))), jwe=b"omitted".hex()
        )
        self.docs = {
            "result": dict(attempt_id=attempt, private_control_closed=True, status="unproven"),
            "pod-binding": b,
            "intent": intent,
            "key-release": dict(authorization=authorization),
            "challenge": {},
            "launch": dict(
                signed_intent=intent,
                challenge={},
                container_id=cid,
                pod_enrollment=encode(fields).decode(),
                grant_attempt_id=attempt,
            ),
            "preparation": {},
            "bootstrap": {},
            "receipt": {},
            "key-delivery": {"delivery": self.response["receipt"]},
            "timeline": [
                dict(stage=s, at_unix=1000 + i) for i, s in enumerate(PHASES + DELIVERED + ("unproven",))
            ],
            "guest-errno": dict(
                syscall="execveat", errno=1, frame_hex="4558455201000000", attempt_id=attempt, container_id=cid
            ),
        }
        self.rows = [
            observation(self.request, 200, encode(self.response)),
            dict(kind="registry", namespace="manifests", sha256=manifest),
            dict(kind="registry", namespace="manifests", sha256=self.pins["signature_artifact_sha256"]),
            dict(kind="registry", namespace="blobs", sha256="3" * 64),
        ] + [dict(kind="registry", namespace="blobs", sha256=key) for key in (f.selection["config_sha256"], layer)]

    def denial(self):
        self.pins["scenario"] = "kbs-denial"
        for name in ("guest-errno", "key-delivery", "bootstrap", "receipt"):
            del self.docs[name]
        self.docs["timeline"] = self.docs["timeline"][:3] + self.docs["timeline"][-1:]
        self.docs["guest-rejection"] = {"stage": "kbs_key_release"}
        self.rows = [observation(self.request, 403, b"")]

    def verify(self, docs=None, rows=None, pins=None):
        return check_observations(docs or self.docs, rows or self.rows, pins or self.pins, self.trust)

    def test_real_errno_and_complete_ordered_pull_required(self):
        self.assertEqual(self.verify(), "delivery")
        for field, value in (
            ("container_id", "c" * 64),
            ("errno", True),
            ("errno", 127),
            ("errno", 1.0),
            ("frame_hex", "4558455202000000"),
            ("attempt_id", "other"),
        ):
            changed = deepcopy(self.docs)
            changed["guest-errno"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.verify(docs=changed)
        for rows in (
            self.rows[:-1],
            self.rows[:2] + self.rows[3:],
            self.rows[:3] + self.rows[4:],
            self.rows + self.rows[:1],
            self.rows[::-1],
            self.rows + [dict(self.rows[-1], sha256="e" * 64)],
            [dict(self.rows[0], receipt_sha384="0" * 96), *self.rows[1:]],
        ):
            with self.assertRaises(ValueError):
                self.verify(rows=rows)
        for field in ("pack", "archive-ack", "verdict", "guest-rejection"):
            with self.assertRaises(ValueError):
                self.verify(docs={**self.docs, field: {}})

    def test_pull_must_match_the_signed_registry_closure(self):
        objects = self.pins["registry_objects"]
        for changed in (
            objects + ["e" * 64],
            [o for o in objects if o != "2" * 64],
            [o for o in objects if o != self.pins["scope"]["config_sha256"]],
            objects[:3] + [objects[3]],
            objects + objects[:1],
        ):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.verify(pins={**self.pins, "registry_objects": changed})

    def test_denial_requires_matching_kbs_attempt_and_no_release_or_pull(self):
        delivery = self.rows
        self.denial()
        self.assertEqual(self.verify(), "authorization")
        for rows in (self.rows + delivery[1:], delivery, [dict(kind="kbs", status=403, response_bytes=0)]):
            with self.assertRaises(ValueError):
                self.verify(rows=rows)
        for field, value in (
            ("response_bytes", 1),
            ("response_bytes", False),
            ("status", 401),
            ("authorization_sha384", "9" * 96),
            ("recipient_sha384", "e" * 96),
        ):
            with self.assertRaises(ValueError):
                self.verify(rows=[dict(self.rows[0], **{field: value})])
        for field in ("key-delivery", "receipt", "bootstrap", "guest-errno"):
            with self.assertRaises(ValueError):
                self.verify(docs={**self.docs, field: {}})

    def test_no_private_material_or_conflicting_kbs_body(self):
        for marker in (b"omitted", b"synthetic", b"AQAB", b"RSA"):
            self.assertNotIn(marker, encode(self.rows))
        with self.assertRaises(ValueError):
            observation(self.request[:-1] + b',"recipient":{}}', 403, b"")
        with self.assertRaises(ValueError):
            observation(self.request, 200, b"")
        with self.assertRaisesRegex(ValueError, "ciphertext"):
            observation(self.request, 200, encode(dict(self.response, jwe="ff")))

    def test_export_is_bounded_and_signed_appraisal_is_mandatory(self):
        attempt = self.root / "attempt"
        attempt.mkdir()
        launch = self.docs.pop("launch")
        launch["expected_grant"] = {"binding": {"attempt_id": launch.pop("grant_attempt_id")}}
        self.docs["capsule"] = dict(launch=launch, private_marker="never-copy")
        for name, value in self.docs.items():
            (attempt / (name + ".json")).write_bytes(encode(value))
        case, log, trusted = [self.root / name for name in ("public", "service", "trusted")]
        for unwanted in (dict(self.rows[0], body="never-copy"), dict(self.rows[1], detail="never-copy")):
            log.write_bytes(b"\n".join(map(encode, self.rows + [unwanted])))
            with self.assertRaises(ValueError):
                collect(attempt, log, self.pins["scenario"], case)
            self.assertFalse(case.exists())
        log.write_bytes(b"\n".join(map(encode, self.rows)))
        self.pins["objects"] = collect(attempt, log, self.pins["scenario"], case)
        self.assertNotIn(b"never-copy", (case / "launch.json").read_bytes())
        trusted.write_bytes(encode(self.pins))
        args = case, trusted, digest(trusted.read_bytes()), None, None, None
        with patch.object(aks_fault, "replay_release", side_effect=OSError("offline")):
            with self.assertRaises(OSError):
                audit(*args)
        with patch.object(aks_fault, "replay_release", return_value={"synthetic": True}) as replay:
            self.assertEqual(audit(*args)["execution"], "unproven")
            replay.assert_called_once()
            (case / "timeline.json").write_bytes(b"[]")
            with self.assertRaises(ValueError):
                audit(*args)
        (attempt / "archive-ack.json").write_bytes(b"{}")
        with self.assertRaises(ValueError):
            collect(attempt, log, self.pins["scenario"], self.root / "mixed")

    def test_no_foreign_enrollment_clock_or_retirement(self):
        for section, key in (
            ("launch", "pod_enrollment"),
            ("launch", "grant_attempt_id"),
            ("pod-binding", "job_id"),
            ("result", "attempt_id"),
        ):
            changed = deepcopy(self.docs)
            changed[section][key] = "other"
            with self.assertRaises(ValueError):
                self.verify(docs=changed)
        for field, value in (
            ("expires", 1001),
            ("container_id", "e" * 64),
            ("attempt_id", "az-other"),
            ("retirement", dict(self.pins["retirement"], vm_get=[403, "Forbidden"])),
        ):
            with self.assertRaises(ValueError):
                self.verify(pins={**self.pins, field: value})
