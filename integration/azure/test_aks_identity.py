import importlib.util
from io import BytesIO
import os
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from aks_identity import ARM, AUTHORITY, STORAGE, TOKEN_PATH, Workload
from aks_observer import ArmReader
from blob_journal import BlobJournal


def available():
    try:
        return bool(importlib.util.find_spec("azure.identity"))
    except ModuleNotFoundError:
        return False


def uid():
    return str(uuid4())


class Identity(unittest.TestCase):
    def setUp(self):
        self.client, self.tenant = uid(), uid()
        self.config = dict(
            client_id=self.client, tenant=self.tenant, account="proof-collector", namespace="proof"
        )
        self.scope = "/subscriptions/" + uid() + "/resourceGroups/evidence"
        self.blob = dict(
            storage_account="localfixture",
            container="evidence",
            identity_client_id=self.client,
            subscription_id=self.scope.split("/")[2],
            resource_group="evidence",
            minimum_retention_days=1,
        )
        self.env = dict(
            AZURE_AUTHORITY_HOST=AUTHORITY + "/",
            AZURE_FEDERATED_TOKEN_FILE=TOKEN_PATH,
            AZURE_CLIENT_ID=self.client,
            AZURE_TENANT_ID=self.tenant,
            POD_NAMESPACE="proof",
            SERVICE_ACCOUNT="proof-collector",
        )
        self.enterContext(patch.dict(os.environ, self.env, clear=True))
        self.imds = self.enterContext(
            patch("blob_journal._managed_session", side_effect=AssertionError("IMDS"))
        )
        self.reader = self.enterContext(
            patch("aks_observer._managed_session", side_effect=AssertionError("IMDS"))
        )

    def test_projected_credentials_never_select_imds(self):
        with self.assertRaises(ValueError):
            BlobJournal(self.blob, "collector-v1", 8192)
        with self.assertRaises(ValueError):
            ArmReader(self.scope, self.client)

    @unittest.skipUnless(available(), "requires locked AKS Python dependencies")
    def test_exchange_failure_and_credential_separation(self):
        from azure.identity import WorkloadIdentityCredential

        cred = Workload(self.config, self.client)
        self.assertIsInstance(cred.credential, WorkloadIdentityCredential)
        with patch.object(cred.credential, "get_token", side_effect=OSError("synthetic-detail")):
            with self.assertRaisesRegex(OSError, "exchange unavailable") as error:
                cred.authorize(ARM)
            self.assertNotIn("synthetic-detail", str(error.exception))
        with self.assertRaises(ValueError):
            cred.authorize("https://example.test")
        for name in (*self.env, "AZURE_CLIENT_SECRET", "MSI_ENDPOINT", "AZURE_KUBERNETES_TOKEN_PROXY"):
            with (
                self.subTest(name=name),
                patch.dict(os.environ, {name: "unrelated"}),
                self.assertRaises(ValueError),
            ):
                Workload(self.config, self.client)
        with self.assertRaises(ValueError):
            Workload(self.config, uid())

    @unittest.skipUnless(available(), "requires locked AKS Python dependencies")
    def test_blob_and_arm_use_exact_audiences(self):
        from azure.identity import WorkloadIdentityCredential

        requests = []

        def issue(scope):
            requests.append(scope)
            return SimpleNamespace(token="synthetic", expires_on=2**32)

        def properties(opener, url, headers, limit):
            path = url.removeprefix(ARM).split("?")[0]
            self.assertEqual(headers, {"Authorization": "Bearer synthetic"})
            return dict(id=path, properties=dict(state="Locked", immutabilityPeriodSinceCreationInDays=1))

        self.enterContext(patch.object(WorkloadIdentityCredential, "get_token", side_effect=issue))
        self.enterContext(patch("blob_journal._bounded_json", side_effect=properties))
        self.enterContext(patch("aks_observer._bounded_json", side_effect=properties))
        opener = Mock()
        opener.open.side_effect = [BytesIO(), BytesIO(b"entry")]
        self.enterContext(patch("aks_identity.build_opener", return_value=opener))
        store = BlobJournal(dict(self.blob, workload_identity=self.config), "collector-v1", 8192)
        store.request("slot", b"entry")
        self.assertEqual(store.request("slot"), b"entry")
        self.assertEqual(opener.open.call_args_list[0].args[0].get_header("If-none-match"), "*")
        reader = ArmReader(self.scope, self.client, self.config)
        reader.resource(self.scope + "/providers/Microsoft.Compute/virtualMachines/canary")
        self.assertEqual(
            requests, [ARM + "/.default", STORAGE + ".default", STORAGE + ".default", ARM + "/.default"]
        )
        self.imds.assert_not_called()
        self.reader.assert_not_called()
