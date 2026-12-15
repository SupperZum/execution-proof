"""The Pod observer and controller must have their own bounded API identities."""

from hashlib import sha384
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from aks_access import controls, subjects
from aks_api import AKS_SERVER, Kubernetes
from aks_role_access import check_identity, credentials, install, review
from test_aks_scheduler import fixture, uid


class Identities(unittest.TestCase):
    def setUp(self):
        self.policy, _ = fixture(1000)
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.api = Mock(client=None)
        self.roles = {}
        for role in ("controller", "pod-issuer", "worker", "scheduler", "auditor"):
            principal = uid()
            self.roles[role] = dict(client=uid(), object=principal, username=principal)
        self.p = dict(self.policy, kubernetes_clients=self.roles)

    def test_no_collisions_or_free_choice_of_operator_name(self):
        accounts = subjects(self.p, "control")
        self.assertEqual(accounts["auditor"]["kind"], "User")
        self.assertEqual(accounts["verifier"]["kind"], "ServiceAccount")
        self.assertEqual(accounts["worker"]["name"], self.roles["worker"]["object"])
        self.roles["retirement"] = self.roles["controller"]
        rendered = controls(self.p, "control", "adaptor")
        self.assertFalse(any(row["kind"] == "User" for row in rendered))
        self.assertIn(self.roles["worker"]["object"], json.dumps(rendered))
        for role in (
            dict(self.roles["worker"], username=uid()),
            self.roles["worker"],
            self.roles["auditor"],
            dict(self.roles["pod-issuer"], client=self.p["gallery"]["client"]),
        ):
            self.roles["pod-issuer"] = role
            with self.assertRaises(ValueError):
                subjects(self.p, "control")

    def test_directed_msi_authentication_has_no_fallback(self):
        with patch("aks_api.ssl.create_default_context"), patch("arm_identity._managed_session") as session:
            kw = dict(server="https://cluster", ca="ca")
            for extra in ({}, dict(managed_client=uid(), token="/projected")):
                with self.assertRaises(ValueError):
                    Kubernetes(**kw, **extra)
            client = self.roles["auditor"]["client"]
            api = Kubernetes(**kw, managed_client=client)
            session.return_value = (None, {"Authorization": "Bearer simulated"})
            self.assertEqual(api.authorization(), "Bearer simulated")
            session.assert_called_once_with(client, AKS_SERVER)
            session.side_effect = OSError()
            with self.assertRaises(OSError):
                api.authorization()
        self.api.review.return_value = {"userInfo": {"username": self.roles["auditor"]["object"]}}
        with self.assertRaises(ValueError):
            check_identity(self.api, self.p, "control", "auditor")
        self.api.client = client
        check_identity(self.api, self.p, "control", "auditor")
        self.api.review.return_value = {"userInfo": {"username": "admin"}}
        with self.assertRaises(ValueError):
            check_identity(self.api, self.p, "control", "auditor")

    def test_kubectl_uses_the_identity_broker_noninteractively(self):
        client = uid()
        entry = credentials(dict(managed_client=client))["exec"]
        self.assertEqual(entry["interactiveMode"], "Never")
        self.assertEqual(entry["args"][-3:], ["exec-credential", client, AKS_SERVER])
        self.assertEqual(entry["env"], [dict(name="ONB17_IDENTITY_SOCKET", value="/run/onb17-identity.sock")])
        self.assertNotIn("msi", entry["args"])
        with self.assertRaises(ValueError):
            credentials(dict(managed_client=client, token="/var/run/token"))
        with patch.dict("os.environ", {"ONB17_IDENTITY_SOCKET": "/run/onb17-identity.sock"}), patch(
            "aks_identity_broker.request_token",
            return_value={"token_type": "Bearer", "access_token": "k.8.s", "expires_on": "1797252589"},
        ) as token:
            from aks_identity_broker import exec_credential

            result = exec_credential(client, AKS_SERVER)
        token.assert_called_once_with("/run/onb17-identity.sock", client, AKS_SERVER)
        self.assertEqual(result["status"]["token"], "k.8.s")
        self.assertEqual(result["kind"], "ExecCredential")

    def test_fail_closed_on_unavailable_or_excessive_privileges(self):
        for status in ({"allowed": True}, {"allowed": False}, {"allowed": True, "evaluationError": "closed"}):
            self.api.review.return_value = status
            with self.assertRaises(ValueError):
                review(self.api, self.policy, "controller")
        self.api.review.side_effect = OSError("unavailable")
        with self.assertRaises(OSError):
            review(self.api, self.policy, "pod-issuer")

    def test_projected_access_does_not_copy_token_bytes(self):
        with (
            patch("aks_role_access.Kubernetes"),
            patch("aks_role_access.review"),
            patch("aks_role_access.check_identity", return_value="expected"),
            patch("aks_role_access.subprocess.run") as run,
        ):
            token = self.work / "identity"
            token.write_bytes(b"synthetic-service-identity")
            cfg = dict(server="https://apiserver", ca="/approved/ca.crt", token=str(token))
            run.return_value = Mock(returncode=0, stdout=b'{"status":{"userInfo":{"username":"expected"}}}')
            install(self.work, self.policy, "control", "pod-issuer", cfg)
            settings = (self.work / "acceptance/tls/kubeconfig").read_bytes()
            self.assertNotIn(token.read_bytes(), settings)
            self.assertEqual(json.loads(settings)["users"][0]["user"], dict(tokenFile=str(token)))
            run.return_value = Mock(returncode=0, stdout=b'{"status":{"userInfo":{"username":"foreign"}}}')
            with self.assertRaises(ValueError):
                install(self.work, self.policy, "control", "pod-issuer", cfg)
