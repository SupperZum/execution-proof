import json
import os
import socket
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import aks_identity_broker as broker
import arm_identity

CONTROLLER = "11111111-1111-4111-8111-111111111111"
ISSUER = "22222222-2222-4222-8222-222222222222"
AUDIENCE = "api://33333333-3333-4333-8333-333333333333"


def table():
    return broker.load(
        json.dumps(broker.roles_for({"controller": CONTROLLER, "pod-issuer": ISSUER}, AUDIENCE)).encode()
    )


class Broker(unittest.TestCase):
    def exchange(self, request, uid_of_caller, roles=None):
        roles = roles or table()
        calls = []
        uids = {
            "onb17-authority": os.getuid() if uid_of_caller == "authority" else 4444,
            "onb17-controller": os.getuid() if uid_of_caller == "controller" else 4242,
            "onb17-pod-issuer": os.getuid() if uid_of_caller == "pod-issuer" else 4343,
        }

        def lookup(name):
            return SimpleNamespace(pw_uid=uids[name])

        def fetch(client, resource):
            calls.append((client, resource))
            return {"token_type": "Bearer", "access_token": "a.b.c", "expires_on": "1797252589"}

        server, client = socket.socketpair()
        errors = []

        def serve():
            try:
                broker.respond(server, roles, fetch, lookup)
            except Exception as error:  # noqa: BLE001 - collected for the assertion
                errors.append(error)
            finally:
                server.close()

        # An unknown peer is rejected before the first read. Leave no
        # unread request on that socket, which would race EOF with ECONNRESET.
        with client:
            if uid_of_caller != "nobody":
                client.sendall(json.dumps(request).encode())
            client.shutdown(socket.SHUT_WR)
            worker = threading.Thread(target=serve)
            worker.start()
            try:
                reply = broker.read_bounded(client, 1 << 15)
            finally:
                worker.join()
        return reply, calls, errors

    def test_authority_reads_the_journal_policy_but_cannot_access_kubernetes(self):
        client = "44444444-4444-4444-8444-444444444444"
        roles = broker.load(json.dumps(broker.roles_for({"authority": client}, AUDIENCE)).encode())
        for resource in (arm_identity.ARM, broker.STORAGE, AUDIENCE):
            with self.subTest(resource=resource):
                _, calls, errors = self.exchange(dict(client=client, resource=resource), "authority", roles)
                self.assertEqual(errors, [])
                self.assertEqual(calls, [(client, resource)])
        for identity, resource in ((client, broker.AKS_SERVER), (CONTROLLER, arm_identity.ARM)):
            reply, calls, errors = self.exchange(dict(client=identity, resource=resource), "authority", roles)
            self.assertFalse(reply)
            self.assertFalse(calls)
            self.assertIsInstance(errors[0], PermissionError)

    def test_issues_only_the_callers_identity_and_audience(self):
        reply, calls, errors = self.exchange(
            {"client": CONTROLLER, "resource": broker.AKS_SERVER}, "controller"
        )
        self.assertEqual(errors, [])
        self.assertEqual(calls, [(CONTROLLER, broker.AKS_SERVER)])
        self.assertEqual(json.loads(reply)["access_token"], "a.b.c")

    def test_refuses_foreign_identity_audience_and_unknown_account(self):
        for request, who in (
            ({"client": ISSUER, "resource": arm_identity.ARM}, "controller"),
            ({"client": CONTROLLER, "resource": broker.STORAGE}, "controller"),
            ({"client": CONTROLLER, "resource": arm_identity.ARM}, "nobody"),
            ({"client": CONTROLLER, "resource": arm_identity.ARM, "extra": 1}, "controller"),
        ):
            reply, calls, errors = self.exchange(request, who)
            self.assertEqual((reply, calls), (b"", []))
            self.assertIsInstance(errors[0], PermissionError)

    def test_controller_transport_probe_never_returns_storage_credentials(self):
        roles = broker.load(
            json.dumps(
                broker.roles_for(
                    {"controller": CONTROLLER, "pod-issuer": ISSUER}, AUDIENCE, staging="onb17stage"
                )
            )
        )
        request = dict(client=CONTROLLER, probe="staging")
        with (
            patch("arm_identity._managed_session", return_value=(None, {})),
            patch("aks_preflight.storage_marker") as marker,
        ):
            reply, calls, errors = self.exchange(request, "controller", roles)
            self.assertEqual((json.loads(reply), calls, errors), ({"staging": "onb17stage"}, [], []))
            marker.assert_called_once_with(None, {}, "onb17stage.blob.core.windows.net")
        for body, role in (
            (dict(client=CONTROLLER, resource=broker.STORAGE), "controller"),
            (dict(request, client=ISSUER), "pod-issuer"),
            (dict(request, account="other"), "controller"),
            (dict(request, probe="other"), "controller"),
        ):
            reply, calls, errors = self.exchange(body, role, roles)
            self.assertEqual((reply, calls), (b"", []))
            self.assertIsInstance(errors[0], PermissionError)

    def test_policy_rejects_shared_clients_and_unknown_audiences(self):
        doubled = broker.roles_for({"controller": CONTROLLER, "pod-issuer": CONTROLLER}, AUDIENCE)
        with self.assertRaises(ValueError):
            broker.load(json.dumps(doubled).encode())
        wrong = broker.roles_for({"controller": CONTROLLER}, AUDIENCE)
        wrong["roles"]["controller"]["resources"].append("http://169.254.169.254/")
        with self.assertRaises(ValueError):
            broker.load(json.dumps(wrong).encode())
        with self.assertRaises(ValueError):
            broker.roles_for({"collector": CONTROLLER}, AUDIENCE)

    def test_guard_limits_link_local_services_to_root_and_broker(self):
        rules = broker.guard_rules()
        self.assertIn('ip daddr 169.254.169.254 meta skuid "onb17-identity" accept', rules)
        self.assertIn("ip daddr 169.254.169.254 counter reject", rules)
        self.assertIn("ip daddr 168.63.129.16 counter reject", rules)
        self.assertLess(
            rules.index("168.63.129.16 udp dport 53 accept"), rules.index("168.63.129.16 counter reject")
        )
        unit = broker.units("/opt/onb17/python/bin/python3", "/opt/onb17/integration/azure")
        self.assertIn("User=onb17-identity", unit["onb17-identity@.service"])
        self.assertNotIn("User=root", unit["onb17-identity@.service"])

    def test_managed_session_uses_the_broker_when_configured(self):
        seen = []

        def request(path, client, resource):
            seen.append((path, client, resource))
            return {"token_type": "Bearer", "access_token": "x.y.z"}

        with (
            patch.dict(os.environ, {"ONB17_IDENTITY_SOCKET": "/run/onb17-identity.sock"}),
            patch("aks_identity_broker.request_token", side_effect=request),
            patch("arm_identity._imds_token", side_effect=AssertionError("IMDS")),
        ):
            _, headers = arm_identity._managed_session(CONTROLLER, arm_identity.ARM)
        self.assertEqual(headers["Authorization"], "Bearer x.y.z")
        self.assertEqual(seen, [("/run/onb17-identity.sock", CONTROLLER, arm_identity.ARM)])


if __name__ == "__main__":
    unittest.main()
