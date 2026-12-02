import json
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

from pod_binding import check, enroll


class PodEnrollmentTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "state.db"
        root = "/subscriptions/299ba607-1381-4482-af31-8c49af5e207f/resourcegroups/app/providers/microsoft.compute/"
        self.selection = {"name": "api", "namespace": "jobs", "uid": "53041ede-d031-11ee-a506-0242ac120004",
                          "container_name": "app", "manifest_sha256": "ab"*32}
        meta = {k: self.selection[k] for k in ("name","namespace","uid")}
        self.pod = {"metadata": meta.copy(), "spec": {"nodeName": "node-a", "containers": [
            {"name":"app","image":"registry/repo@sha256:"+"ab"*32}]}}
        self.sandbox = {"status":{"metadata":meta.copy(),"id":"sandbox-a"}}
        self.vm = {"resource_id":root+"virtualmachines/api","vm_id":"53041ede-d031-11ee-a506-0242ac120002"}
        self.caa = {**self.vm, "location":"eastus","size":"Standard_DC2as_v5","readback_unix":999,
                    "image_version_id":root+"galleries/gallery/images/image/versions/1.0.0",
                    "private_ip":"10.0.0.5","sandbox_id":"sandbox-a","forwarder_sha384":"ab"*48}
        self.arm = {**self.caa, "vm":self.vm.copy()}

    def enroll(self, job="job-1"):
        return enroll(self.db,job,self.selection,self.pod,self.sandbox,self.caa,self.arm,"cid","10.0.0.5",1000)

    def test_restart_concurrent_retry_and_recreation(self):
        with ThreadPoolExecutor(max_workers=4) as threads:
            bindings = list(threads.map(lambda _:self.enroll(),range(8)))
        self.assertEqual(len({b["attempt_id"] for b in bindings}),1)
        self.assertEqual(self.enroll(),bindings[0])
        self.selection["uid"] = self.pod["metadata"]["uid"] = self.sandbox["status"]["metadata"]["uid"] = "53041ede-d031-11ee-a506-0242ac120005"
        with self.assertRaises(ValueError):
            self.enroll()
        self.assertNotEqual(self.enroll("job-2")["attempt_id"],bindings[0]["attempt_id"])

    def test_forwarder_configuration_is_fixed_on_retry(self):
        self.enroll()
        self.caa["forwarder_sha384"] = "cd" * 48
        with self.assertRaises(ValueError):
            self.enroll()

    def test_control_transmits_enrolled_forwarder_bytes_privately(self):
        from hashlib import sha384
        from pod_binding import capsule_inputs

        raw = b'{"pod-name":"api","pod-namespace":"jobs","pod-network":{}}'
        apf = self.db.parent / "apf.json"
        apf.write_bytes(raw)
        self.caa["forwarder_sha384"] = sha384(raw).hexdigest()
        binding = self.enroll()
        wire, supplied = capsule_inputs(binding, apf)
        self.assertNotIn("attempt_id", json.loads(wire))
        self.assertEqual(supplied.encode(), raw)
        apf.write_bytes(raw + b" ")
        with self.assertRaises(ValueError):
            capsule_inputs(binding, apf)
        apf.write_bytes(raw)
        binding["pod"]["uid"] = "replacement"
        with self.assertRaises(ValueError):
            capsule_inputs(binding, apf)

    def test_execution_binds_manifest_task_and_vm(self):
        b = self.enroll()
        container = {"status":{"id":"cid","metadata":{"name":"app"},"labels":{
            "io.kubernetes.pod.uid":self.selection["uid"]},"imageRef":"repo@sha256:"+"ab"*32}}
        listed = {"containers":[{"id":"cid","podSandboxId":"sandbox-a"}]}
        pack = {"signed_intent":{"statement":{"attempt_id":b["attempt_id"],"selected_manifest_sha256":"ab"*32}},
                "execution":{"record":{"task":{"container_id":"cid"},"event_id":"1"*64}}}
        verdict = {"attempt_id":b["attempt_id"],"claim":"exec_committed","status":"verified_exec","event_id":"1"*64}
        args = [b,self.selection,self.pod,self.sandbox,container,listed,self.arm,pack,verdict,1000]
        check(*args)
        for i, path in [(0,["caa","nonce"]),(5,["containers",0,"podSandboxId"]),(6,["vm","vm_id"]),
                        (7,["signed_intent","statement","selected_manifest_sha256"]),(8,["attempt_id"])]:
            changed=deepcopy(args)
            obj=changed[i]
            for key in path[:-1]:
                obj=obj[key]
            obj[path[-1]]="different"
            with self.assertRaises(ValueError):
                check(*changed)
