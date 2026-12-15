"""Synthetic pending and confirmed AKS identities."""
from copy import deepcopy
from importlib import import_module
import unittest
from unittest.mock import patch
import pod_binding as binding
import pod_issuer
import test_pod_issuer


class Enrollment(unittest.TestCase):
    def setUp(self):
        base = test_pod_issuer.LateEnrollmentTest()
        base.setUp()
        self.addCleanup(base.doCleanups)
        self.f = f = base.f
        f.selection["config_sha256"] = "ef"*32
        cid = "c"*64
        self.value = binding.enroll(base.root/"state", "job-1", f.selection, f.pod, f.sandbox, f.caa, f.arm,
                                    cid, f.caa["private_ip"], 1000)
        self.node = {"uid":"node-uid", "bootID":"boot-id", "name":"node-a"}
        base.cfg["job"].update(node_tls="issuer", node_identity=self.node)
        self.issuer = pod_issuer.Issuer(base.cfg, base.journal)
        self.task = dict(id=cid, podSandboxId="sandbox-a", metadata={"name":"app","attempt":0},
                         labels={"io.kubernetes.pod.uid":f.selection["uid"]},
                         image={"image":f.selection["image"]}, imageId="sha256:" + f.selection["config_sha256"],
                         imageRef="sha256:" + f.selection["config_sha256"])
        self.obs = dict(caa=f.caa, sandbox=f.sandbox, node=deepcopy(self.node), nonce=self.value["caa"]["nonce"],
                        listed={"containers":[]}, pending=self.task)
        pod_issuer.observe.return_value = f.pod, self.obs

    def test_early(self):
        with patch.object(self.issuer, "sign", return_value={}) as sign:
            for key in ("id", "metadata", "image", "imageRef", "labels", "podSandboxId"):
                with patch.dict(self.task, {key: {} if isinstance(self.task[key],dict) else "other"}):
                    with self.assertRaises(ValueError):
                        self.issuer.enroll(self.value)
            for obj,key,value in [(self.obs, "nonce", "e"*64), (self.obs["node"], "bootID", "new"),
                                  (self.obs["node"], "uid", "new"), (self.f.arm["vm"],"vm_id","new"),
                                  (self.obs["listed"],"containers",[self.task])]:
                with patch.dict(obj,{key:value}), self.assertRaises(ValueError):
                    self.issuer.enroll(self.value)
            self.obs.pop("pending")
            with self.assertRaisesRegex(ValueError,"empty"):
                self.issuer.enroll(self.value)
            self.assertFalse(self.issuer.log.slots)
            sign.assert_not_called()
            self.obs["pending"] = self.task
            result = self.issuer.enroll(self.value)
            self.assertEqual(result, self.issuer.enroll(self.value))
            sign.assert_called_once()

    def test_listed(self):
        self.obs["listed"]["containers"].append(self.obs.pop("pending"))
        with patch.object(self.issuer, "sign", return_value={}):
            self.issuer.enroll(self.value)

    def test_distinct_config_and_manifest(self):
        scope = self.value["pod"]
        task = self.task
        cid = task["id"]
        listed = {"containers": [task]}
        status = dict(task, imageRef=scope["image"], imageId=task["imageRef"])
        binding.check_container(scope, cid, listed, {"status": status})
        for obj, key, replacement in (
            (task, "imageRef", "sha256:" + "0"*64),
            (task, "imageRef", scope["image"]),
            (task["image"], "image", "other@" + scope["image"].split("@")[1]),
            (status, "imageId", "sha256:" + "0"*64),
            (status, "imageRef", task["imageRef"]),
        ):
            with self.subTest(key=key), patch.dict(obj, {key: replacement}), self.assertRaises(ValueError):
                binding.check_container(scope, cid, listed, {"status": status})

    def test_fields(self):
        f = self.f
        for source, meta in (("kubernetes", f.pod["metadata"]), ("cri", f.sandbox["status"]["metadata"])):
            for field in ("uid","name","namespace"):
                for state in ("missing","conflict"):
                    with patch.dict(meta), self.assertRaisesRegex(ValueError,source+".*"+field+"="+state):
                        if state=="missing":
                            del meta[field]
                        else:
                            meta[field] = "other"
                        binding.pod_scope(f.selection,f.pod,f.sandbox)
        with patch.dict(f.pod["metadata"], deletionTimestamp="2026-12-13T04:05:03Z"):
            with self.assertRaisesRegex(ValueError, "deletionTimestamp"):
                binding.pod_scope(f.selection,f.pod,f.sandbox)

    def test_windows(self):
        run = import_module("compute-attempt")
        job = dict(job_id="accept-a", initial_observation={"stop_epoch":1010})
        grant = {"validity":{"not_before":998,"expires":1005}}
        signed = {"statement":grant}
        for phase in ("capsule","permit","receipt"):
            for start in (990,1005,1010):
                with patch.object(run.time,"time",return_value=start),self.assertRaises(RuntimeError):
                    run.delivery_window(phase,job,signed,signed,grant)
            with patch.object(run.time,"time",side_effect=[997,1005]),patch.object(run.time,"sleep"),self.assertRaises(RuntimeError):
                run.delivery_window(phase,job,signed,signed,grant)

    def test_resolved_image_enrollment_and_confirmed_readback(self):
        scope = self.value["pod"]
        ref, config = scope["image"], self.task["imageRef"]
        self.task.update(image=dict(image=config, userSpecifiedImage=ref), imageId=config)
        self.obs["listed"]["containers"].append(self.obs.pop("pending"))
        with patch.object(self.issuer, "sign", return_value={}):
            self.issuer.enroll(self.value)
        self.f.pod.update(status=dict(phase="Running", containerStatuses=[
            dict(name="app", restartCount=0, containerID="containerd://"+self.task["id"], state=dict(running={}))]))
        status = dict(self.task, state="CONTAINER_RUNNING", imageRef=ref)
        self.obs["container"] = {"status": status}
        for name in (config, ref, "registry/repo:local"):
            status["image"] = dict(image=name, userSpecifiedImage="")
            binding.confirm(self.value, self.f.selection, self.f.pod, self.obs, self.f.arm, 1000)
        evidence = self.issuer.evidence(self.f.pod, self.obs, self.f.arm, 1000, self.value)
        binding.confirm(self.value, self.f.selection, evidence["pod"], evidence, evidence["arm"], 1000)
        for obj, key, value in (
            (self.task["image"], "userSpecifiedImage", "foreign@"+ref.split("@")[1]),
            (self.task["image"], "userSpecifiedImage", ""),
            (self.task["image"], "image", "sha256:" + "1"*64),
            (self.task, "imageId", "sha256:" + "2"*64),
            (status, "imageRef", "foreign@"+ref.split("@")[1]),
            (status, "imageId", "sha256:" + "3"*64),
            (status["image"], "image", "foreign:local"),
            (status["image"], "userSpecifiedImage", "foreign:local"),
        ):
            with self.subTest(key=key), patch.dict(obj, {key:value}), self.assertRaises(ValueError):
                binding.confirm(self.value, self.f.selection, evidence["pod"], evidence, evidence["arm"], 1000)
        for obj, key in ((self.task["image"], "userSpecifiedImage"), (self.task, "imageId"),
                         (status, "imageId"), (status, "imageRef")):
            with patch.dict(obj), self.assertRaises(ValueError):
                del obj[key]
                binding.confirm(self.value, self.f.selection, evidence["pod"], evidence, evidence["arm"], 1000)

    def test_original_reference_conflict_before_signing(self):
        self.task["image"]["userSpecifiedImage"] = "other@sha256:" + "ab"*32
        with patch.object(self.issuer,"sign",return_value={}) as sign:
            with self.assertRaisesRegex(ValueError, "userSpecifiedImage"):
                self.issuer.enroll(self.value)
            self.assertFalse(self.issuer.log.slots)
            sign.assert_not_called()

    def test_pending_config_and_sanitized_trace(self):
        self.task["image"] = dict(image=self.task["imageRef"], userSpecifiedImage=self.f.selection["image"])
        with patch.object(self.issuer,"sign",return_value={}) as sign:
            trace = {}
            with patch.dict(self.task["image"], image="sensitive.invalid/secret"), self.assertRaises(ValueError):
                self.issuer.enroll(self.value, trace)
            self.assertNotIn("sensitive", str(trace))
            self.assertEqual(trace["images"]["pending"]["image"], "other")
            self.assertFalse(self.issuer.log.slots)
            self.issuer.enroll(self.value)
            sign.assert_called_once()
