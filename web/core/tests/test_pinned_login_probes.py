"""Strict host-key verification for the credential / MFA login probes: authoritative pin, fail closed, no TOFU."""
from __future__ import annotations

import base64
import hashlib
from unittest import mock

import paramiko
from django.test import SimpleTestCase, TestCase

from core import models
from core.services.credentials import linux_mfa as lm
from core.services.credentials import pinned_ssh
from core.services.credentials import r1_pilot_runner as rr

KEY_BLOB = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(range(32))
OTHER_BLOB = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(range(1, 33))
PIN = "SHA256:" + base64.b64encode(hashlib.sha256(KEY_BLOB).digest()).decode().rstrip("=")
OTHER = "SHA256:" + base64.b64encode(hashlib.sha256(OTHER_BLOB).digest()).decode().rstrip("=")
SECRET = "TESTONLYprotected-Response-123456"
R3 = lm.TARGETS["R3"]


class FakeKey:
    def __init__(self, blob):
        self.blob = blob

    def asbytes(self):
        return self.blob


def presenting(blob, *, authenticated=True):
    transport = mock.MagicMock()
    transport.get_remote_server_key.return_value = FakeKey(blob)
    transport.is_authenticated.return_value = authenticated
    transport.open_session.return_value.makefile.return_value.read.return_value = b"0\n"
    transport.open_session.return_value.makefile_stderr.return_value.read.return_value = b""
    return transport


class CheckTransportTests(SimpleTestCase):
    def test_the_matching_key_is_accepted_and_returned(self):
        self.assertEqual(pinned_ssh.check_transport(presenting(KEY_BLOB), PIN), PIN)

    def test_a_changed_key_or_an_empty_pin_fails_closed(self):
        for name, transport, expected in (("changed key", presenting(OTHER_BLOB), PIN), ("no pin", presenting(KEY_BLOB), ""),
                                          ("no transport", None, PIN)):
            with self.subTest(case=name), self.assertRaises(pinned_ssh.HostKeyPinError) as raised:
                pinned_ssh.check_transport(transport, expected)
            self.assertEqual(raised.exception.code, pinned_ssh.HOST_KEY_MISMATCH)

    def test_fingerprint_returns_the_openssh_sha256_form(self):
        self.assertEqual(pinned_ssh.fingerprint(FakeKey(KEY_BLOB)), PIN)

    def test_pinned_policy_accepts_the_pinned_key(self):
        policy = pinned_ssh.pinned_policy(PIN)
        self.assertIsNone(policy.missing_host_key(None, "192.0.2.3", FakeKey(KEY_BLOB)))

    def test_pinned_policy_refuses_an_unknown_key_and_never_adds_it(self):
        policy = pinned_ssh.pinned_policy(PIN)
        policy.missing_host_key(None, "192.0.2.3", FakeKey(KEY_BLOB))
        with self.assertRaisesRegex(paramiko.SSHException, "HOST_KEY_MISMATCH"):
            policy.missing_host_key(None, "192.0.2.3", FakeKey(OTHER_BLOB))
        self.assertNotIsInstance(policy, paramiko.AutoAddPolicy)


class AuthoritativePinTests(TestCase):
    def device(self, name, *, verified=""):
        from core.tests.helpers import lifecycle as L
        device = L.adopt(name).device
        device.verified_host_key = verified
        device._lifecycle_write = True          # test fixture only: the lifecycle service is the production writer
        device.save()
        return models.ManagedDevice.objects.get(pk=device.pk)

    def path(self, device, pin, *, approval="APPROVED", active=True, endpoint="192.0.2.50"):
        nma = models.NmasManagementAttachment.objects.first() or models.NmasManagementAttachment.objects.create(
            name="nma", host_interface="eth1", upstream_device="mgmt_swt", source_address="192.168.200.100",
            network="192.168.200.0/24", failure_domain="mgmt", created_by="t")
        path = models.ManagementPath.objects.create(
            device=device, path_type=models.ManagementPathType.DIRECT_OOB, preference_class=1, endpoint_address=endpoint,
            credential_source=models.ManagementCredentialSource.INVENTORY, credential_reference=device.name, expected_host_key=pin,
            nmas_attachment=nma, approval_state=models.ManagementApproval.APPROVED, health_state=models.ManagementPathHealth.HEALTHY,
            created_by="t")
        models.ManagementPath.objects.filter(pk=path.pk).update(approval_state=approval, is_active=active)
        return path

    def test_the_inventory_pin_is_authoritative_for_the_legacy_route(self):
        self.assertEqual(pinned_ssh.authoritative_pin("R3", inventory={"network_devices": {"R3": {"ssh_host_key": PIN}}}), PIN)

    def test_an_approved_active_path_that_agrees_with_the_verified_identity_is_authoritative(self):
        device = self.device("S1", verified=PIN)
        self.path(device, PIN)
        self.assertEqual(pinned_ssh.authoritative_pin("S1", inventory={}), PIN)

    def test_missing_or_conflicting_pins_are_refused(self):
        stale = self.device("S2", verified=OTHER)
        self.path(stale, PIN)                                   # path pin no longer equals the verified identity
        for name, device, code in (("unknown device", "PINTEST-NONE", pinned_ssh.HOST_KEY_PIN_MISSING),
                                   ("stale identity", "S2", pinned_ssh.HOST_KEY_PIN_CONFLICT)):
            with self.subTest(case=name), self.assertRaises(pinned_ssh.HostKeyPinError) as raised:
                pinned_ssh.authoritative_pin(device, inventory={})
            self.assertEqual(raised.exception.code, code)
        with self.assertRaises(pinned_ssh.HostKeyPinError):
            pinned_ssh.authoritative_pin("R3", inventory={"network_devices": {"R3": {"ssh_host_key": "SHA256:short"}}})


class ProbeFailClosedTests(SimpleTestCase):
    def setUp(self):
        patcher = mock.patch.object(pinned_ssh, "authoritative_pin", return_value=PIN)
        patcher.start(); self.addCleanup(patcher.stop)

    def keyboard(self, blob):
        transport = presenting(blob)
        with mock.patch("socket.create_connection", return_value=mock.MagicMock()), mock.patch("paramiko.Transport", return_value=transport):
            return lm.ssh_keyboard_login(R3, SECRET), transport

    def test_keyboard_login_with_the_correct_key_authenticates(self):
        found, transport = self.keyboard(KEY_BLOB)
        self.assertEqual(found, {"login": "ACCEPT", "privileged": True})
        transport.auth_interactive.assert_called_once()

    def test_keyboard_login_with_a_mismatched_key_never_sends_the_response(self):
        found, transport = self.keyboard(OTHER_BLOB)
        self.assertEqual(found, {"login": "ERROR", "error": pinned_ssh.HOST_KEY_MISMATCH})
        transport.auth_interactive.assert_not_called()
        self.assertNotIn(SECRET, str(found))

    def test_keyboard_login_without_a_pin_never_connects(self):
        with mock.patch.object(pinned_ssh, "authoritative_pin", side_effect=pinned_ssh.HostKeyPinError(pinned_ssh.HOST_KEY_PIN_CONFLICT)), \
                mock.patch("socket.create_connection") as connect:
            self.assertEqual(lm.ssh_keyboard_login(R3, SECRET), {"login": "ERROR", "error": pinned_ssh.HOST_KEY_PIN_CONFLICT})
        connect.assert_not_called()

    def test_key_and_password_logins_install_the_pinned_policy_and_report_a_mismatch(self):
        client = mock.MagicMock()
        client.connect.side_effect = paramiko.SSHException("HOST_KEY_MISMATCH")
        with mock.patch("paramiko.SSHClient", return_value=client), mock.patch.object(lm, "load_ssh_private_key", return_value="key"):
            self.assertEqual(lm.ssh_key_login(R3), {"login": "ERROR", "error": "HOST_KEY_MISMATCH"})
            self.assertEqual(lm.ssh_password_login(R3, "r3-breakglass", SECRET), {"login": "ERROR", "error": "HOST_KEY_MISMATCH"})
        for call in client.set_missing_host_key_policy.call_args_list:
            self.assertNotIsInstance(call.args[0], paramiko.AutoAddPolicy)
            self.assertIsInstance(call.args[0], paramiko.MissingHostKeyPolicy)

    def test_human_single_login_with_a_mismatched_key_never_sends_the_factors(self):
        transport = presenting(OTHER_BLOB)
        with mock.patch("socket.create_connection", return_value=mock.MagicMock()), mock.patch("paramiko.Transport", return_value=transport):
            found = rr.single_password_login("nmas-admin", SECRET, address="192.0.2.10", device="R2")
        self.assertEqual(found, {"login": "UNREACHABLE", "stage": "host-key", "error": pinned_ssh.HOST_KEY_MISMATCH})
        transport.auth_password.assert_not_called()

    def test_human_single_login_with_the_correct_key_authenticates(self):
        transport = presenting(KEY_BLOB)
        with mock.patch("socket.create_connection", return_value=mock.MagicMock()), mock.patch("paramiko.Transport", return_value=transport):
            found = rr.single_password_login("nmas-admin", SECRET, address="192.0.2.10", device="R2")
        self.assertEqual(found["login"], rr.ACCEPT)
        transport.auth_password.assert_called_once()

    def test_no_credential_probe_uses_auto_add(self):
        import inspect
        for module in (lm, rr, pinned_ssh):
            self.assertNotIn("AutoAddPolicy()", inspect.getsource(module))
