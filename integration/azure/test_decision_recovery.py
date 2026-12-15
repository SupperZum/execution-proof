from http.client import RemoteDisconnected
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest.mock import Mock, patch

from archive_delivery import authority_values
from test_authority_service import FixtureAuthority, ImmutableObjects, encode


class DecisionRecovery(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.journal = ImmutableObjects()
        self.intent = {"statement": {"authority": "a", "tenant": "t", "attempt_id": "x"}}
        self.config = {"intent": root / "intent", "policy": root / "policy"}
        self.config["intent"].write_bytes(encode(self.intent))
        self.config["policy"].write_bytes(encode({"revision": 1}))
        self.endpoint = self.enterContext(patch("archive_delivery.Endpoint")).return_value

    def begin(self):
        return authority_values("authority", "begin", [self.intent])

    def test_commit_without_response(self):
        first, second = Mock(), Mock()
        self.endpoint.connection.side_effect = [first, second]
        observed = []

        def decide():
            authority = FixtureAuthority(self.config, self.journal)
            value = authority.execute("begin", [self.intent])
            observed.append(value)
            if len(observed) == 1:
                raise RemoteDisconnected()
            raw = encode(value)
            response = Mock(status=200)
            response.getheader.side_effect = {"Content-Length": str(len(raw))}.get
            response.read.return_value = raw
            return response

        first.getresponse.side_effect = second.getresponse.side_effect = decide
        decision = self.begin()
        self.assertEqual(observed, [decision, decision])
        self.assertEqual(len(self.journal.slots), 1)
        self.assertEqual(first.request.call_args, second.request.call_args)
        self.assertEqual(first.request.call_args.args[2], encode([self.intent]))

    def test_non_retriable_responses(self):
        for fault in (403, 409, 422, ssl.SSLCertVerificationError(), TimeoutError()):
            with self.subTest(fault=fault):
                self.endpoint.reset_mock()
                connection = self.endpoint.connection.return_value
                if isinstance(fault, int):
                    connection.getresponse.return_value = Mock(status=fault)
                else:
                    connection.getresponse.side_effect = fault
                with self.assertRaises((ValueError, OSError)):
                    self.begin()
                self.endpoint.connection.assert_called_once()

    def test_disconnected_twice(self):
        self.endpoint.connection.return_value.getresponse.side_effect = RemoteDisconnected()
        with self.assertRaises((ValueError, OSError)):
            self.begin()
        self.assertEqual(self.endpoint.connection.call_count, 2)
