"""A governed restoration of a natively onboarded (ZTP / commissioned) device, end to end on the pinned commissioning transport.

    * the decommissioned device is reachable over its pinned transport ONLY while its own governed restoration is open
      (``transport._restoration_open``): READ / WRITE for the restoration's precheck and run, nothing after it closes;
    * the restoration's successor (origin RESTORED, ``predecessor`` = the original) is the same device -- restoration verified its
      host key and brought back its exact configuration -- so it keeps its predecessor's completed credential transition
      (``transport.credential_transition``), resolves on the transport (``transport.device_for``) and can carry its downstream
      device's attachment (``attachments.commissioned_upstream_problems``);
    * a RESTORED record that does not descend from a native device inherits nothing.
"""

from __future__ import annotations

import hashlib

from core import models
from core.services.commissioning import transport
from core.services.devices import attachments
from core.tests.helpers import lifecycle as L
from core.tests.test_commissioning import Base

S, R = models.DeviceLifecycleState, models.RestorationState


def force(device, **fields):
    """Test-only: put a device record straight into a lifecycle position (the services' own transitions are covered elsewhere)."""
    for name, value in fields.items():
        setattr(device, name, value)
    device._lifecycle_write = True  # pylint: disable=protected-access
    device.save()
    device.refresh_from_db()
    return device


class NativeRestorationBase(Base):
    def retire(self):
        """The bootstrapped native device, then DECOMMISSIONED with a baseline snapshot and its decommission record."""
        self.ready()
        self.assertIsNotNone(transport.credential_transition(self.device))
        text = "hostname NEW1\n"
        self.snapshot = models.DeviceConfigSnapshot.objects.create(
            device=self.device, purpose=models.DeviceConfigSnapshot.Purpose.DECOMMISSION_BASELINE, platform=self.device.platform,
            text=text, sha256=hashlib.sha256(text.encode()).hexdigest(), state_digest="d", captured_by=L.OPERATOR, source="test")
        self.record = models.DecommissionRecord.objects.create(device=self.device, reason="t", requested_by=L.OPERATOR,
                                                               approved_by=L.APPROVER, state=models.DecommissionState.DECOMMISSIONED,
                                                               baseline=self.snapshot)
        force(self.device, lifecycle_state=S.DECOMMISSIONED, admission_state=models.ProductionAdmissionState.ADMITTED)

    def restoration(self, state=R.REQUESTED, approved_by=""):
        return models.RestorationRecord.objects.create(decommission=self.record, device=self.device, snapshot=self.snapshot,
                                                       state=state, requested_by=L.OPERATOR, approved_by=approved_by)

    def successor(self, predecessor=None):
        row = models.ManagedDevice(name=self.device.name, platform=self.device.platform, role=self.device.role,
                                   origin=models.DeviceOrigin.RESTORED, predecessor=predecessor or self.device,
                                   lifecycle_state=S.IN_SERVICE, admission_state=models.ProductionAdmissionState.ADMITTED,
                                   identity_state=models.IdentityVerificationState.VERIFIED,
                                   verified_host_key=self.device.verified_host_key, registered_by=L.OPERATOR,
                                   inventory_authority=self.device.inventory_authority,
                                   identity_verified_by=self.device.identity_verified_by, identity_verified_at=self.device.identity_verified_at,
                                   verified_serial=self.device.verified_serial, verified_base_mac=self.device.verified_base_mac,
                                   expected_serial=self.device.expected_serial, expected_base_mac=self.device.expected_base_mac)
        row._lifecycle_write = True  # pylint: disable=protected-access
        row.save()
        return row


class RetiredTransportTests(NativeRestorationBase):
    def test_open_restoration_reaches_the_decommissioned_device(self):
        self.retire()
        self.restoration()
        self.assertEqual(transport.device_for(self.device.name).pk, self.device.pk)
        self.assertEqual(transport.problems(self.device, purpose="WRITE"), [])
        self.assertTrue(transport.write_authorized(self.device))

    def test_decommissioned_device_without_open_restoration_is_unreachable(self):
        self.retire()
        self.assertIsNone(transport.device_for(self.device.name))
        self.assertIn("LIFECYCLE_STATE", transport.problems(self.device))
        self.assertFalse(transport.write_authorized(self.device))

    def test_closed_restoration_never_keeps_the_transport(self):
        self.retire()
        self.restoration(state=R.RESTORED, approved_by=L.APPROVER)
        self.assertIsNone(transport.device_for(self.device.name))
        self.assertIn("LIFECYCLE_STATE", transport.problems(self.device))


class RetiredSuccessorTransportTests(NativeRestorationBase):
    """A restored successor that is decommissioned again is restorable again (CHG-032: R6 / R7 were RESTORED successors)."""

    def retire_successor(self):
        self.retire()
        successor = self.successor()
        text = "hostname NEW1\n"
        snapshot = models.DeviceConfigSnapshot.objects.create(
            device=successor, purpose=models.DeviceConfigSnapshot.Purpose.DECOMMISSION_BASELINE, platform=successor.platform,
            text=text, sha256=hashlib.sha256(text.encode()).hexdigest(), state_digest="d", captured_by=L.OPERATOR, source="test")
        record = models.DecommissionRecord.objects.create(device=successor, reason="t", requested_by=L.OPERATOR, approved_by=L.APPROVER,
                                                          state=models.DecommissionState.DECOMMISSIONED, baseline=snapshot)
        force(successor, lifecycle_state=S.DECOMMISSIONED)
        return successor, record, snapshot

    def test_device_for_returns_the_decommissioned_successor_with_an_open_restoration(self):
        successor, record, snapshot = self.retire_successor()
        models.RestorationRecord.objects.create(decommission=record, device=successor, snapshot=snapshot, state=R.REQUESTED,
                                                requested_by=L.OPERATOR)
        self.assertEqual(transport.device_for(self.device.name).pk, successor.pk)
        self.assertEqual(transport.problems(successor, purpose="WRITE"), [])
        self.assertEqual(transport.credential_transition(successor).pk, transport.credential_transition(self.device).pk)

    def test_device_for_returns_none_for_a_decommissioned_successor_without_restoration(self):
        self.retire_successor()
        self.assertIsNone(transport.device_for(self.device.name))


class SuccessorTransportTests(NativeRestorationBase):
    def test_restored_successor_keeps_the_predecessor_transition(self):
        self.retire()
        original = transport.credential_transition(self.device)
        successor = self.successor()
        self.assertEqual(transport.credential_transition(successor).pk, original.pk)
        self.assertEqual(transport.device_for(self.device.name).pk, successor.pk)
        self.assertEqual(transport.problems(successor, purpose="WRITE"), [])
        self.assertEqual([row.pk for row in transport.lineage(successor)], [successor.pk, self.device.pk])

    def test_restored_record_without_native_predecessor_inherits_no_transition(self):
        self.retire()
        stranger = L.register("NEW2", serial="SN-NEW2", mac="00:1c:73:00:00:02").device
        successor = self.successor(predecessor=stranger)
        self.assertIsNone(transport.credential_transition(successor))
        self.assertIn("CREDENTIAL_NOT_TRANSITIONED", transport.problems(successor))

    def test_restored_successor_is_a_commissioned_upstream(self):
        self.retire()
        self.successor()
        self.assertEqual(attachments.commissioned_upstream_problems(self.device.name), [])

    def test_unknown_upstream_is_not_a_commissioned_upstream(self):
        self.assertEqual([b["code"] for b in attachments.commissioned_upstream_problems("NOPE9")], ["UPSTREAM_UNKNOWN"])

    def test_lineage_of_an_original_device_has_no_predecessor(self):
        self.ready()
        self.assertEqual([row.pk for row in transport.lineage(self.device)], [self.device.pk])
        self.assertEqual(list(transport.lineage(None)), [])
