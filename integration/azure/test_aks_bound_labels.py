"""Only the topology of the selected AKS node may appear after binding."""

from unittest import TestCase
from unittest.mock import Mock, patch

from aks_scheduler import bound_labels, checksum


class Placement(TestCase):
    def test_only_the_two_observed_labels_after_binding(self):
        topology = {
            "topology.kubernetes.io/region": "eastus",
            "topology.kubernetes.io/zone": "0",
        }
        node = dict(name="peer", uid="node", bootID="boot")
        policy = dict(node=node, labels={"app": "proof"}, gallery={"region": "eastus"})
        api = Mock()
        api.request.return_value = dict(
            metadata=dict(name="peer", uid="node", labels=topology),
            status=dict(nodeInfo=dict(bootID="boot")),
        )
        pod = dict(
            metadata=dict(labels={**policy["labels"], **topology}),
            spec=dict(nodeName="peer"),
        )
        with patch.dict("os.environ", clear=True):
            self.assertFalse(bound_labels(api, policy, pod, False))
            self.assertTrue(bound_labels(api, policy, pod, True))
            with patch.dict(pod["spec"], nodeName="other"):
                self.assertFalse(bound_labels(api, policy, pod, True))
            with patch.dict(api.request.return_value["metadata"], uid="different"):
                self.assertFalse(bound_labels(api, policy, pod, True))
            pin = checksum(dict(policy=checksum(policy), node=node, topology=topology))
            for options in ({}, {"ONB17_PEER_TOPOLOGY_SHA384": pin}):
                with patch.dict("os.environ", options):
                    self.assertTrue(bound_labels(api, policy, pod, True))
                    for key, value in (
                        ("app", "other"),
                        ("new", "label"),
                        ("topology.kubernetes.io/zone", "1"),
                        ("topology.kubernetes.io/region", "westus"),
                    ):
                        with patch.dict(pod["metadata"]["labels"], {key: value}):
                            self.assertFalse(bound_labels(api, policy, pod, True))
            with patch.dict("os.environ", ONB17_PEER_TOPOLOGY_SHA384="bad"):
                self.assertFalse(bound_labels(api, policy, pod, True))
