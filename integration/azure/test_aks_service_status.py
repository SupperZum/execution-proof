"""Job RPC failure reporting must not expose tickets or server responses."""

from hashlib import sha256
from unittest import TestCase
from unittest.mock import Mock, patch

from urllib.error import HTTPError

from aks_api import ApiError
from aks_services import Services, report_failure


class Status(TestCase):
    def test_rejected_request_reports_only_route_and_code(self):
        client = Services.__new__(Services)
        client.reader = False
        endpoint = Mock()
        client.clients = {"verifier": endpoint}
        client.pins = {"verifier": sha256(b"fixture").hexdigest()}
        connection = endpoint.connection.return_value
        connection.sock.getpeercert.return_value = b"fixture"
        response = connection.getresponse.return_value
        for status in (403, 409, 503):
            response.status = status
            with patch("aks_services.report") as report, self.assertRaisesRegex(ValueError, "unavailable"):
                client.call("ready", {"job": "private"})
            report.assert_called_once_with("service_refused", action="ready", role="verifier", http=status)
            response.read.assert_not_called()

    def test_authenticated_service_error_omits_request_and_exception_details(self):
        for error, fields in (
            (HTTPError("private", 429, "private", None, None), dict(error="upstream_http", http=429)),
            (ApiError(403), dict(error="kubernetes", http=403)),
            (ApiError("private"), dict(error="kubernetes")),
            (TimeoutError("private"), dict(error="timeout")),
            (OSError("private"), dict(error="unavailable")),
            (ValueError("private"), dict(error="validation")),
        ):
            with self.subTest(category=fields["error"]), patch("aks_services.report") as report:
                report_failure("observe", "verifier", error)
                report.assert_called_once_with("service_failure", action="observe", role="verifier", **fields)
