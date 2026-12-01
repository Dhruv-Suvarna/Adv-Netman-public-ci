"""Retire-only decommissioning closes the never-admitted device's management access (MPATH-000014 regression).

A retire-only record (a device that never reached production: no device write) used to leave its ManagementPaths APPROVED, so a
retired DEV-000017 kept MPATH-000014 until it was revoked by hand (CHG-033).  It now closes access through the same owning services
as a full decommissioning (``management.paths.revoke_path``), and only for the record's own device row: another device's path --
including an in-service successor that reuses the name -- is never touched.  Records finished before the fix are closed by
``reconcile_retired_access``, idempotently, without rewriting the record.
"""

from __future__ import annotations

from unittest import mock

from django.test import TestCase

from core import models
from core.services.decommission import service as svc
from core.tests.helpers import lifecycle as L
from core.tests.helpers import management as M

D, S, A = models.DecommissionState, models.DeviceLifecycleState, models.ManagementApproval


class RetireOnlyAccessTests(TestCase):
    def setUp(self):
        self.env = M.lab()
        self.active_path = M.path(self.env["devices"]["R1"], self.env["nmas"], attachment=self.env["oob"], endpoint="192.168.200.1")
        self.device = L.register("NEW9", serial="SER-NEW9", mac="02:00:00:00:09:09").device
        self.device.lifecycle_state, self.device._lifecycle_write = S.ISOLATED, True   # test-only: commissioning, never admitted
        self.device.save()
        self.path = self.approved_path_of(self.device, endpoint="192.168.200.9")

    def approved_path_of(self, device, *, endpoint):
        """An APPROVED, inactive path row of ``device`` (MPATH-000014's shape): a registered path's fields on another device row."""
        model = models.ManagementPath
        fields = {f.name: getattr(self.active_path, f.name) for f in model._meta.concrete_fields   # pylint: disable=protected-access
                  if f.name not in ("id", "created_at", "updated_at")}
        fields.update(device=device, endpoint_address=endpoint, is_active=False, activated_at=None, version=1)
        return model.objects.create(**fields)

    def retire(self):
        record = svc.request(self.device, actor=L.OPERATOR, reason="never admitted").record
        svc.evaluate(record, actor=L.OPERATOR, runtime=None)
        record.refresh_from_db()
        self.assertTrue(svc.approve(record, actor=L.APPROVER, confirmation=record.record_id).ok)
        record.refresh_from_db()
        result = svc.execute(record, actor=L.APPROVER, confirmation=record.record_id, runtime=None)
        self.assertTrue(result.ok, result.codes)
        record.refresh_from_db()
        return record

    def test_retire_only_decommission_revokes_the_devices_own_management_paths(self):
        record = self.retire()
        self.path.refresh_from_db()
        self.assertEqual((record.state, self.path.approval_state), (D.DECOMMISSIONED, A.REVOKED))
        self.assertEqual(record.outcome["retired"]["management_paths"], [{"path": self.path.path_id, "revoked": True, "codes": []}])
        self.assertIn(record.record_id, self.path.reason)

    def test_retire_only_decommission_never_revokes_another_devices_path(self):
        before = (self.active_path.approval_state, self.active_path.is_active, self.active_path.version)
        self.retire()
        self.active_path.refresh_from_db()
        self.assertEqual((self.active_path.approval_state, self.active_path.is_active, self.active_path.version), before)
        self.assertEqual(before[0], A.APPROVED)

    def test_retire_access_refuses_a_device_still_in_service(self):
        record = self.retire()
        r1 = self.env["devices"]["R1"]
        with self.assertRaises(svc.AccessRetirementRefused):
            svc._retire_access(r1, actor=L.APPROVER, record=record)   # pylint: disable=protected-access
        self.active_path.refresh_from_db()
        self.assertEqual(self.active_path.approval_state, A.APPROVED)

    def test_retired_access_pending_returns_open_paths_of_a_record_finished_before_the_fix(self):
        with mock.patch.object(svc, "_retire_access", return_value={"management_paths": [], "ztp_sessions": []}):
            record = self.retire()                                         # the pre-fix behaviour: the path stays APPROVED
        self.assertEqual(svc.retired_access_pending(record), {"management_paths": [self.path.path_id], "ztp_sessions": []})

    def test_reconcile_retired_access_revokes_left_over_paths_once_and_keeps_the_record(self):
        with mock.patch.object(svc, "_retire_access", return_value={"management_paths": [], "ztp_sessions": []}):
            record = self.retire()
        outcome_before = dict(record.outcome)
        first = svc.reconcile_retired_access(record, actor=L.APPROVER)
        self.assertTrue(first.ok, first.codes)
        self.path.refresh_from_db()
        self.assertEqual(self.path.approval_state, A.REVOKED)
        record.refresh_from_db()
        self.assertEqual(record.outcome, outcome_before)                   # the record is evidence: never rewritten
        self.assertTrue(models.AuditEvent.objects.filter(object_id=record.record_id, summary__endswith="retired access reconciled").exists())
        again = svc.reconcile_retired_access(record, actor=L.APPROVER)    # idempotent: nothing open, nothing written
        self.assertEqual((again.ok, again.detail.get("already")), (True, True))
        self.assertEqual(models.AuditEvent.objects.filter(object_id=record.record_id, summary__endswith="retired access reconciled").count(), 1)
        self.active_path.refresh_from_db()
        self.assertEqual(self.active_path.approval_state, A.APPROVED)

    def test_reconcile_retired_access_refuses_a_record_that_is_not_decommissioned(self):
        record = svc.request(self.device, actor=L.OPERATOR, reason="never admitted").record
        result = svc.reconcile_retired_access(record, actor=L.APPROVER)
        self.assertEqual((result.ok, result.codes), (False, ["DECOMMISSION_STATE_INVALID"]))
        self.path.refresh_from_db()
        self.assertEqual(self.path.approval_state, A.APPROVED)


class RetiredAccessCommandTests(RetireOnlyAccessTests):
    def run_command(self, *args):
        import io
        import json

        from django.core.management import call_command

        out = io.StringIO()
        call_command("nmas_decommission", "retired-access", *args, stdout=out)
        return json.loads(out.getvalue())

    def test_retired_access_report_lists_open_paths_without_changing_them(self):
        with mock.patch.object(svc, "_retire_access", return_value={"management_paths": [], "ztp_sessions": []}):
            self.retire()
        report = self.run_command()
        self.assertEqual((report["with_open_access"], report["applied"]), (1, False))
        self.path.refresh_from_db()
        self.assertEqual(self.path.approval_state, A.APPROVED)

    def test_retired_access_apply_closes_them_and_a_second_run_finds_nothing(self):
        with mock.patch.object(svc, "_retire_access", return_value={"management_paths": [], "ztp_sessions": []}):
            self.retire()
        applied = self.run_command("--apply", "--actor", L.APPROVER)
        self.assertEqual(applied["records"][0]["ok"], True)
        self.assertEqual(self.run_command()["with_open_access"], 0)

    def test_retired_access_apply_without_an_actor_is_refused(self):
        from django.core.management.base import CommandError

        with self.assertRaises(CommandError):
            self.run_command("--apply")


class RetiredAccessDirectCases(RetireOnlyAccessTests):
    def test_retired_access_pending_is_empty_without_open_access(self):
        record = self.retire()                                        # the fix already revoked the path
        self.assertEqual(svc.retired_access_pending(record), {"management_paths": [], "ztp_sessions": []})
