from unittest import TestCase
from unittest.mock import patch

from blob_journal import BlobJournal


class ManagementReadbackTest(TestCase):
    def create(self, state="Locked", versioning=False, append=False, days=7):
        config = {"storage_account": "fixturestore", "container": "evidence",
                  "identity_client_id": "359c521c-114e-40ba-b79e-5de40db9c888",
                  "subscription_id": "afc08b90-c445-4412-a799-e9f53aa27888",
                  "resource_group": "evidence", "minimum_retention_days": 7}
        def read(opener, uri, headers, bound):
            path = uri.split(".com")[1].split("?")[0]
            properties = ({"state": state, "allowProtectedAppendWrites": append,
                           "immutabilityPeriodSinceCreationInDays": days}
                          if path.endswith("/immutabilityPolicies/default") else {"isVersioningEnabled": versioning})
            return {"id": path, "properties": properties}
        with patch("blob_journal._managed_session", return_value=(None, {})), patch("blob_journal._bounded_json", side_effect=read):
            return BlobJournal(config, "sample", 8192)

    def test_policy_is_pinned_before_use(self):
        self.assertTrue(self.create().url.endswith("/evidence/sample/"))
        for change in ({"state":"Unlocked"}, {"versioning":True}, {"append":True}, {"days":6}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.create(**change)
