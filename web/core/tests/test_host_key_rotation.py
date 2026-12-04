"""lifecycle.rotate_host_key: an independent human replaces a VERIFIED Ubuntu/FRR device's host key with the ENROLLED one."""

from __future__ import annotations

from django.test import TestCase, override_settings
from django.utils import timezone

from core import models
from core.services.devices import lifecycle
from core.tests.helpers import lifecycle as L

OLD, NEW, OTHER = "SHA256:" + "A" * 43, "SHA256:" + "B" * 43, "SHA256:" + "C" * 43
DIGEST = "d" * 64


def _inventory(pin):
    return {"network_devices": {"R3": {"ssh_host_key": pin}}}


@override_settings(NMAS_AUTOMATION_ACTORS=("nmas-demo-operator",), NMAS_DELEGATED_EXECUTORS=("nmas-agent",))
class RotateHostKeyTests(TestCase):
    def setUp(self):
        self.device = L.adopt("R3", role="router").device
        self.assertEqual(self.device.platform, models.Platform.UBUNTU_FRR)
        self.device.identity_state, self.device.verified_host_key = "VERIFIED", OLD
        self.device.identity_verified_by, self.device.identity_verified_at = "first-verifier", timezone.now()
        self.device._lifecycle_write = True
        self.device.save()

    def rotate(self, key=NEW, *, actor="dhruv", digest=DIGEST, enrolled=NEW):
        return lifecycle.rotate_host_key(self.device, key, evidence_digest=digest, actor=actor, inventory=_inventory(enrolled))

    def test_an_independent_human_rotates_to_the_enrolled_key_and_the_old_key_is_kept(self):
        result = self.rotate()
        self.assertTrue(result.ok, result.codes)
        self.device.refresh_from_db()
        self.assertEqual((self.device.verified_host_key, self.device.identity_verified_by), (NEW, "dhruv"))
        event = models.DeviceLifecycleEvent.objects.filter(device=self.device, action="ROTATE_HOST_KEY").last()
        self.assertEqual((event.evidence["previous_host_key"], event.evidence["evidence_digest"]), (OLD, DIGEST))

    def test_refusals_change_nothing(self):
        for name, kwargs, code in (("automation principal", {"actor": "nmas-demo-operator"}, "ACTOR_NOT_AUTHORIZED"),
                                   ("delegated executor", {"actor": "nmas-agent"}, "ACTOR_NOT_AUTHORIZED"),
                                   ("source principal", {"actor": "source:nmas-observer-v1"}, "ACTOR_NOT_AUTHORIZED"),
                                   ("not enrolled", {"enrolled": OTHER}, "HOST_KEY_NOT_ENROLLED"),
                                   ("no evidence", {"digest": "x"}, "ENROLLMENT_EVIDENCE_REQUIRED"),
                                   ("same key", {"key": OLD, "enrolled": OLD}, "HOST_KEY_INVALID"),
                                   ("malformed", {"key": "nope", "enrolled": "nope"}, "HOST_KEY_INVALID")):
            with self.subTest(name):
                result = self.rotate(**kwargs)
                self.assertFalse(result.ok)
                self.assertIn(code, result.codes)
                self.device.refresh_from_db()
                self.assertEqual(self.device.verified_host_key, OLD)

    def test_ceos_pins_are_not_rotated_here(self):
        switch = L.adopt("S1").device
        self.assertEqual(switch.platform, models.Platform.ARISTA_CEOS)
        result = lifecycle.rotate_host_key(switch, NEW, evidence_digest=DIGEST, actor="dhruv",
                                           inventory={"network_devices": {"S1": {"ssh_host_key": NEW}}})
        self.assertIn("HOST_KEY_ROTATION_UNSUPPORTED", result.codes)


@override_settings(NMAS_AUTOMATION_ACTORS=("nmas-demo-operator",), NMAS_DELEGATED_EXECUTORS=("nmas-agent",))
class RotateHostKeyWebTests(TestCase):
    def setUp(self):
        from unittest import mock
        from django.test import Client
        from core.services.identity.policy import Action
        from core.tests.runner import make_test_operator, sign_in
        self.device = L.adopt("R3", role="router").device
        self.device.identity_state, self.device.verified_host_key = "VERIFIED", OLD
        self.device.identity_verified_by, self.device.identity_verified_at = "first-verifier", timezone.now()
        self.device._lifecycle_write = True
        self.device.save()
        self.client = Client()
        sign_in(self.client, make_test_operator("web-approver", actions=[Action.VIEW, Action.APPROVE]))
        self.inventory = mock.patch("core.services.health.inventory.load_inventory", return_value=_inventory(NEW))
        self.inventory.start()
        self.addCleanup(self.inventory.stop)

    def post(self, **form):
        from django.urls import reverse
        self.device.refresh_from_db()
        return self.client.post(reverse("core:managed_device_rotate_host_key", args=[self.device.device_id]),
                                {"expected_version": self.device.version, **form})

    def test_an_approver_rotates_from_the_device_page(self):
        response = self.post(new_host_key=NEW, evidence_digest=DIGEST)
        self.assertEqual(response.status_code, 302)
        self.device.refresh_from_db()
        self.assertEqual((self.device.verified_host_key, self.device.identity_verified_by), (NEW, "web-approver"))

    def test_an_unenrolled_key_is_refused_from_the_device_page(self):
        self.post(new_host_key=OTHER, evidence_digest=DIGEST)
        self.device.refresh_from_db()
        self.assertEqual(self.device.verified_host_key, OLD)
