"""Stalled operator/AI case reconciliation and the NOT_APPLIED amendment (the 2026-11-17 R2 validation residue).

Six R2 health-alarm cases were left in TESTING / AI_INVESTIGATING after later cases repaired the same injected fault with verified
Changes, and RPL-810ebadc8bf9 stayed ABORTED_UNRESTORED although its Change Engine run was BLOCKED before any device write.  A
stale case closes only on fresh evidence (the repaired target re-read now, protected flows measured) or, when it never asserted a
fault, on the engineer's note; age is never the reason.  The aborted plan is amended append-only, never rewritten.
"""

from __future__ import annotations

import io
import json
from datetime import datetime, timedelta, timezone

from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase

from core import models
from core.services.config_workbench import snapshots
from core.services.troubleshooting import governance as gov
from core.services.troubleshooting import reconcile, recovery
from core.services.troubleshooting import repository as repo
from core.tests.helpers.workbench import use_scope
from core.tests.test_config_workbench import SWITCH
from core.tests.test_config_workflows import DEVICE, fetch_factory

T0 = datetime(2026, 11, 17, 5, 50, tzinfo=timezone.utc)
IFACE = "Ethernet2"
TRUNK = "interface Ethernet2\n   description S1_S2_TRUNK\n   switchport mode trunk\n   switchport trunk allowed vlan 10,20,50\n"
FAULTED = SWITCH.replace(TRUNK, TRUNK + "   shutdown\n")
OP = {"kind": "interface_enable", "device": DEVICE, "interface": IFACE, "intended_state": "admin_up"}
NOTE = "2026-11-17 owner lab validation residue"


def open_case(*, at=T0, state="TESTING", title="S1 health alarm"):
    actor = repo.Actor("operator", "user")
    case = repo.open_case(actor, trigger_source="operator", title=title, symptom="health degraded", runbook="RB02",
                          service_intent={"service": "x"}, affected_scope={"devices": [DEVICE]}, now=at)
    for nxt in {"OPEN": (), "TESTING": ("COLLECTING", "TESTING"), "AI_INVESTIGATING": ("COLLECTING", "TESTING", "AI_INVESTIGATING")}[state]:
        case = repo.transition_case(actor, case, nxt, reason="t", now=at)
    return case


def plan_for(case, status="RISK_ASSESSED"):
    return models.TsRemediationPlan.objects.create(record_id=repo._rid("RPL"), case=case, basis="AI_INFERRED", status=status,  # pylint: disable=protected-access
                                                   tier=2, risk="HIGH", operations=[OP], evidence_ids=["EV-1"])


def repaired_case(at):
    """A later RESOLVED_VERIFIED case with an APPLIED repair of OP (test-only: state set directly)."""
    case = open_case(at=at)
    plan = plan_for(case, status="RESOLVED")
    models.TsActionExecution.objects.create(record_id=repo._rid("ACT"), case=case, plan=plan, status="APPLIED", executed_at=at,  # pylint: disable=protected-access
                                            idempotency_key=f"t:{plan.record_id}",
                                            command_or_intent={"change_id": "CHG-20261117-0004", "operation": OP})
    models.TsCase.objects.filter(pk=case.pk).update(state="RESOLVED_VERIFIED")
    case.refresh_from_db()
    return case


class StaleHarness(TestCase):
    def setUp(self):
        use_scope(self)
        self.text = SWITCH
        self.flows = {"H1-H2-v4": {"loss_pct": 0.0}}
        self.maintenance = ""

    def deps(self):
        rdeps = recovery.RecoveryDeps(
            snapshot=lambda device, actor: snapshots.capture_snapshot(device, actor=actor, session_factory=fetch_factory(self.text)),
            intent=lambda device: {IFACE: "up"})
        return reconcile.StaleDeps(recovery=rdeps, flows=lambda: [{"name": n} for n in self.flows], measure=lambda f: dict(self.flows),
                                   maintenance=lambda devices: self.maintenance, now=lambda: T0 + timedelta(days=13))

    def run_(self, case, **kw):
        kw.setdefault("actor_name", "dhruv")
        kw.setdefault("note", NOTE)
        return reconcile.reconcile_stale(case.case_id, deps=self.deps(), **kw)


class SupersededTests(StaleHarness):
    def test_reconcile_stale_closes_a_case_superseded_by_a_verified_repair_on_fresh_evidence(self):
        case = open_case()
        plan = plan_for(case)
        later = repaired_case(T0 + timedelta(hours=1))
        v = self.run_(case, superseded_by=later.case_id, apply=True)
        self.assertEqual((v.outcome, v.applied, v.closed_state), ("CLOSE_SUPERSEDED", True, "UNRESOLVED"), v.reasons)
        case.refresh_from_db()
        self.assertEqual((case.state, case.disposition["outcome"], case.disposition["nmas_performed_repair"]),
                         ("UNRESOLVED", "SUPERSEDED_BY_VERIFIED_REPAIR", False))
        self.assertEqual(case.disposition["repair_change"], "CHG-20261117-0004")
        plan.refresh_from_db()
        self.assertEqual(plan.status, "EXPIRED")                                     # never executed after the fact

    def test_reconcile_stale_dry_run_writes_nothing(self):
        case = open_case()
        later = repaired_case(T0 + timedelta(hours=1))
        before = models.TsAuditEvent.objects.filter(case=case).count()
        v = self.run_(case, superseded_by=later.case_id)
        self.assertEqual((v.outcome, v.applied), ("CLOSE_SUPERSEDED", False))
        self.assertEqual(models.TsAuditEvent.objects.filter(case=case).count(), before)

    def test_reconcile_stale_escalates_when_the_fault_is_present_again(self):
        case = open_case()
        later = repaired_case(T0 + timedelta(hours=1))
        self.text = FAULTED
        v = self.run_(case, superseded_by=later.case_id, apply=True)
        self.assertEqual(v.outcome, "ESCALATE")
        self.assertIn("CONDITION_PRESENT", v.reasons[0])
        case.refresh_from_db()
        self.assertEqual(case.state, "TESTING")
        self.assertTrue(models.TsAuditEvent.objects.filter(case=case, action="ENGINEER_RECONCILIATION", result="ESCALATE").exists())

    def test_reconcile_stale_escalates_without_measured_protected_flows(self):
        case = open_case()
        later = repaired_case(T0 + timedelta(hours=1))
        self.flows = {}
        self.assertEqual(self.run_(case, superseded_by=later.case_id).reasons, ["PROTECTED_FLOWS_NOT_VERIFIED"])

    def test_reconcile_stale_refuses_an_earlier_or_unverified_superseding_case(self):
        later = repaired_case(T0)
        case = open_case(at=T0 + timedelta(hours=1))
        self.assertEqual(self.run_(case, superseded_by=later.case_id).reasons, ["SUPERSEDING_CASE_OPENED_EARLIER"])
        open_one = open_case(at=T0 + timedelta(hours=2))
        self.assertEqual(self.run_(case, superseded_by=open_one.case_id).reasons, ["SUPERSEDING_CASE_NOT_VERIFIED TESTING"])

    def test_reconcile_stale_retains_a_case_with_live_work(self):
        case = open_case()
        plan_for(case, status="APPROVED")
        later = repaired_case(T0 + timedelta(hours=1))
        v = self.run_(case, superseded_by=later.case_id, apply=True)
        self.assertEqual(v.outcome, "RETAIN")
        self.assertTrue(v.reasons[0].startswith("PLAN_IN_FLIGHT"))
        case.refresh_from_db()
        self.assertEqual(case.state, "TESTING")


class InconclusiveTests(StaleHarness):
    def test_reconcile_stale_closes_a_case_that_never_asserted_a_fault(self):
        case = open_case(state="AI_INVESTIGATING")
        handoff = models.TsAIHandoff.objects.create(record_id=repo._rid("AIH"), case=case, status="OPEN")  # pylint: disable=protected-access
        v = self.run_(case, apply=True)
        self.assertEqual((v.outcome, v.closed_state), ("CLOSE_INCONCLUSIVE", "UNRESOLVED"))
        case.refresh_from_db()
        self.assertEqual((case.state, case.disposition["outcome"]), ("UNRESOLVED", "INCONCLUSIVE_CLOSED"))
        handoff.refresh_from_db()
        self.assertEqual(handoff.status, "ESCALATED")

    def test_reconcile_stale_closes_an_open_case_whose_handoff_never_returned_externally_blocked(self):
        case = open_case(state="OPEN")
        v = self.run_(case, apply=True)
        self.assertEqual(v.closed_state, "EXTERNALLY_BLOCKED")
        case.refresh_from_db()
        self.assertEqual(case.disposition["outcome"], "HANDOFF_NEVER_RETURNED")

    def test_reconcile_stale_retains_a_case_that_asserted_a_fault_without_a_superseding_repair(self):
        case = open_case()
        plan_for(case)
        v = self.run_(case, apply=True)
        self.assertEqual(v.outcome, "RETAIN")
        self.assertTrue(v.reasons[0].startswith("FAULT_ASSERTED"))

    def test_reconcile_stale_refuses_without_an_engineer_note_or_on_a_closed_case(self):
        case = open_case()
        self.assertEqual(self.run_(case, note="  ").reasons, ["ENGINEER_AND_NOTE_REQUIRED"])
        self.run_(case, apply=True)
        self.assertEqual(self.run_(case).outcome, "REFUSED")


def blocked_attempt(case, *, outcome="BLOCKED", results=0):
    """An ABORTED_UNRESTORED plan whose execution points at a Change whose run ended ``outcome`` with ``results`` Configlet rows."""
    plan = plan_for(case, status="ABORTED_UNRESTORED")
    change = models.Change.objects.create(title="Automated recovery: S1 Ethernet2 admin up", created_by="nmas-policy:ARP-TEST-001")
    models.TsActionExecution.objects.create(record_id=repo._rid("ACT"), case=case, plan=plan, status="FAILED", executed_at=T0,  # pylint: disable=protected-access
                                            idempotency_key=f"t:{plan.record_id}", command_or_intent={"change_id": change.change_id})
    return plan, change, outcome, results


class AmendmentTests(StaleHarness):
    def fake_runs(self, change, outcome, results):
        from types import SimpleNamespace  # noqa: PLC0415
        from unittest import mock  # noqa: PLC0415

        run = SimpleNamespace(run_id="run-1", outcome=outcome, summary={"blockers": ["CONFIGURATION_VALIDATION_NOT_PASSING"]},
                              results=SimpleNamespace(count=lambda: results))
        manager = SimpleNamespace(all=lambda: [run])
        return mock.patch.object(models.Change, "execution_runs", new=property(lambda self: manager))

    def test_amend_not_applied_records_an_append_only_amendment(self):
        plan, change, outcome, results = blocked_attempt(open_case())
        with self.fake_runs(change, outcome, results):
            out = reconcile.amend_not_applied(plan.record_id, actor_name="dhruv", note=NOTE, apply=True, now=T0)
            again = reconcile.amend_not_applied(plan.record_id, actor_name="dhruv", note=NOTE, apply=True, now=T0)
        self.assertEqual((out["outcome"], out["applied"]), ("AMEND_NOT_APPLIED", True))
        self.assertEqual(again["outcome"], "ALREADY_AMENDED")
        plan.refresh_from_db()
        self.assertEqual(plan.status, "ABORTED_UNRESTORED")                         # the record itself is never rewritten
        row = models.TsAuditEvent.objects.get(case=plan.case, action="EXECUTION_OUTCOME_AMENDED")
        self.assertEqual(json.loads(row.rationale)["corrected_interpretation"], "NOT_APPLIED (no device write; nothing to restore)")

    def test_amend_not_applied_refuses_a_run_that_wrote_to_a_device(self):
        plan, change, _outcome, _results = blocked_attempt(open_case())
        with self.fake_runs(change, "FAILED_COMPENSATION_INCOMPLETE", 1):
            out = reconcile.amend_not_applied(plan.record_id, actor_name="dhruv", note=NOTE, apply=True, now=T0)
        self.assertEqual((out["outcome"], out["applied"]), ("REFUSED", False))
        self.assertFalse(models.TsAuditEvent.objects.filter(case=plan.case, action="EXECUTION_OUTCOME_AMENDED").exists())

    def test_amend_not_applied_refuses_another_status_or_a_missing_note(self):
        case = open_case()
        self.assertEqual(reconcile.amend_not_applied(plan_for(case).record_id, actor_name="dhruv", note=NOTE)["reasons"],
                         ["PLAN_STATUS RISK_ASSESSED"])
        plan, *_ = blocked_attempt(case)
        self.assertEqual(reconcile.amend_not_applied(plan.record_id, actor_name="dhruv", note="")["reasons"], ["ENGINEER_AND_NOTE_REQUIRED"])


class CommandTests(StaleHarness):
    def test_command_stale_dry_run_returns_the_verdict(self):
        case = open_case(state="OPEN")
        out = io.StringIO()
        call_command("nmas_ts_reconcile_case", case.case_id, "--stale", "--actor", "dhruv", "--note", NOTE, stdout=out)
        self.assertEqual(json.loads(out.getvalue())["outcome"], "CLOSE_INCONCLUSIVE")
        case.refresh_from_db()
        self.assertEqual(case.state, "OPEN")

    def test_command_refuses_a_stale_run_without_an_actor_and_an_unknown_plan_amendment(self):
        case = open_case()
        with self.assertRaises(CommandError):
            call_command("nmas_ts_reconcile_case", case.case_id, "--stale", "--note", NOTE, stdout=io.StringIO())
        with self.assertRaises(CommandError):
            call_command("nmas_ts_reconcile_case", "RPL-000000000000", "--amend-not-applied", "--actor", "dhruv", "--note", NOTE,
                         stdout=io.StringIO())


class RunnerNotAppliedTests(TestCase):
    def test_executing_plan_may_become_blocked_when_nothing_was_applied(self):
        self.assertIn("BLOCKED", gov._NEXT["EXECUTING"])                             # pylint: disable=protected-access
        self.assertEqual(recovery.NOT_MUTATED_OUTCOMES, (models.ExecutionOutcome.BLOCKED, models.ExecutionOutcome.FAILED_NO_MUTATION))

    def test_blocker_codes_returns_the_runs_blockers_or_a_placeholder(self):
        from types import SimpleNamespace  # noqa: PLC0415

        result = SimpleNamespace(run=SimpleNamespace(summary={"blockers": [{"code": "CONFIGURATION_VALIDATION_NOT_PASSING"}, "X"]}))
        self.assertEqual(recovery._blocker_codes(result), ["CONFIGURATION_VALIDATION_NOT_PASSING", "X"])  # pylint: disable=protected-access
        self.assertEqual(recovery._blocker_codes(SimpleNamespace(run=None)), ["no blocker detail"])          # pylint: disable=protected-access


class DirectCases(StaleHarness):
    """Direct positive calls (the other tests reach reconcile_stale through a helper)."""

    def test_reconcile_stale_returns_close_inconclusive_for_a_case_with_only_a_note(self):
        case = open_case()
        v = reconcile.reconcile_stale(case.case_id, actor_name="dhruv", note=NOTE, deps=self.deps())
        self.assertEqual((v.outcome, v.applied), ("CLOSE_INCONCLUSIVE", False))

    def test_amend_returns_and_records_an_append_only_amendment(self):
        plan, change, outcome, results = blocked_attempt(open_case())
        with AmendmentTests.fake_runs(self, change, outcome, results):
            out = reconcile.amend_not_applied(plan.record_id, actor_name="dhruv", note=NOTE, apply=True, now=T0)
        self.assertEqual(out["outcome"], "AMEND_NOT_APPLIED")
