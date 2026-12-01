"""The remediation-script library: identified issues are fixed ONLY by pre-existing NMAS scripts.

* coverage: every finding a runbook can raise maps to a registered script or a stated manual disposition (no drift);
* NMAS proposes from the script (no model), a human approves the exact script-derived delta, and NMAS executes it through the
  REAL Change Engine; the change history reports it as HUMAN_APPROVAL with its evidence;
* the investigating agent may only SELECT a registered script, or report a runbook gap for a library extension.
"""

from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from django.conf import settings
from django.test import SimpleTestCase, TestCase

from core import models
from core.services.troubleshooting import ai, baselines, faults, intake
from core.services.troubleshooting import governance as gov
from core.services.troubleshooting import recovery
from core.services.troubleshooting import remediations
from core.services.troubleshooting import repository as repo
from core.services.troubleshooting.remediations import base, proposals
from core.services.troubleshooting.remediations.interface_admin_enable import SCRIPT
from core.services.troubleshooting.runbooks.base import Finding, Result
from core.tests.test_troubleshooting_ai import AiBase, rt
from core.tests.test_troubleshooting_governance import ROLLBACK, T0
from core.tests.test_troubleshooting_recovery_execution import DEVICE, IFACE, OP, RecoveryExecutionTests

RUNBOOKS = Path(settings.REPO_ROOT) / "web" / "core" / "services" / "troubleshooting" / "runbooks"
ACK = ["I understand this may affect production traffic"]


def runbook_finding_ids() -> set[str]:
    """Every literal finding id a runbook can raise: the first argument of each ``Finding(...)`` call."""
    found = set()
    for path in RUNBOOKS.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "Finding" and node.args \
                    and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                found.add(node.args[0].value)
    return found


class CoverageTests(SimpleTestCase):
    def test_every_runbook_finding_has_a_script_or_a_stated_manual_disposition_and_none_is_stale(self):
        raised = runbook_finding_ids()
        self.assertGreater(len(raised), 80)
        self.assertEqual(sorted(raised - set(remediations.COVERAGE)), [], "undocumented findings: add a script or a Manual reason")
        self.assertEqual(sorted(set(remediations.COVERAGE) - raised), [], "coverage entries for findings no runbook raises")

    def test_every_registered_script_matches_its_coverage_kind_and_categories(self):
        categories = {v for k, v in vars(faults).items() if k.isupper() and isinstance(v, str)}
        for script in remediations.SCRIPTS.values():
            with self.subTest(script=script.id):
                self.assertIn(script.kind, gov.OP_KINDS)
                self.assertTrue(script.findings and script.rollback_steps)
                self.assertEqual({remediations.COVERAGE[f] for f in script.findings}, {script.id})
                self.assertTrue(set(script.categories) <= categories)

    def test_coverage_for_returns_the_script_or_the_manual_reason(self):
        self.assertIs(remediations.coverage_for("F-admin-state"), SCRIPT)
        manual = remediations.coverage_for("F-optics")
        self.assertEqual((type(manual), manual.kind), (base.Manual, base.PHYSICAL))

    def test_coverage_for_an_unknown_finding_is_none(self):
        self.assertIsNone(remediations.coverage_for("F-not-a-finding"))

    def test_script_lookup_returns_the_registered_script(self):
        self.assertIs(remediations.script_for_operation(OP), SCRIPT)
        self.assertIs(remediations.script_for_category(faults.ADMIN_STATE_MISMATCH), SCRIPT)

    def test_script_lookup_without_a_registered_script_is_none(self):
        for op in ({"kind": "config_hotfix"}, {"kind": "acl_change"}, "no shutdown", None):
            with self.subTest(op=op):
                self.assertIsNone(remediations.script_for_operation(op))
        self.assertIsNone(remediations.script_for_category(faults.LINK_FLAPPING))

    def test_manual_disposition_refuses_an_unknown_kind_or_a_missing_reason(self):
        with self.assertRaises(ValueError):
            base.Manual("WHATEVER", "a long enough reason here")
        with self.assertRaises(ValueError):
            base.Manual(base.PHYSICAL, "short")


class ApprovalHarness(TestCase):
    """The recovery execution harness (real Change Engine, FakeEos with Ethernet2 shut, an active policy for the same target)
    without its tests."""

    FLOWS = [{"name": "H1-H2-v4", "container": "h1", "dst": "x"}]

    def setUp(self):
        self.case = self.plan = self.eos = self.policy_file = self.sources = self.tmp = None
        self.sent, self.intent, self.flows_ok, self.lying_postcheck, self.ci_status = [], {}, True, False, "PASS"
        RecoveryExecutionTests.setUp(self)

    def write_policy(self, data):
        RecoveryExecutionTests.write_policy(self, data)

    def deps(self):
        out = RecoveryExecutionTests.deps(self)
        out.protected_flows = lambda: list(self.FLOWS)
        return out

    def no_policy(self):
        self.write_policy({**recovery_policy_disabled()})

    def scripted_plan(self):
        ev = repo.store_evidence(repo.Actor("operator", "user"), self.case, source_type="cli", device=DEVICE,
                                 command_or_api="show running-config", adapter="test", raw="interface Ethernet2\n   shutdown")
        return proposals.propose_scripted(self.case, SCRIPT, {"device": DEVICE, "interface": IFACE}, evidence_ids=[ev.evidence_id])

    def approve(self, plan):
        return gov.approve(repo.Actor("approver", "user"), plan.record_id, gov.Ports(), acknowledgements=ACK, reason="restore intended admin state")


def recovery_policy_disabled():
    from core.tests.test_troubleshooting_recovery_execution import policy
    return policy(enabled=False)


class ScriptedProposalTests(ApprovalHarness):
    def test_propose_scripted_creates_one_script_bound_plan_by_nmas(self):
        plan = self.scripted_plan()
        self.assertEqual((plan.status, plan.basis, plan.operations), ("RISK_ASSESSED", "DERIVED", [OP]))
        self.assertEqual((plan.approval["proposed_by"], plan.approval["proposer_type"], plan.approval["script"]["id"]),
                         ("nmas-script:REM-IFACE-ADMIN-ENABLE", "system", "REM-IFACE-ADMIN-ENABLE"))
        self.assertEqual(self.scripted_plan().record_id, plan.record_id)                      # one scripted plan per fault
        self.assertEqual(proposals.open_plan_for(self.case, SCRIPT, OP).record_id, plan.record_id)
        self.assertTrue(models.TsAuditEvent.objects.filter(case=self.case, action="SCRIPTED_REMEDIATION_PROPOSED").exists())

    def test_propose_scripted_refuses_an_unregistered_script_or_an_outside_device(self):
        fake = base.RemediationScript(**{**SCRIPT.__dict__, "id": "REM-FAKE"})
        with self.assertRaises(gov.GovernanceRefused) as cm:
            proposals.propose_scripted(self.case, fake, {"device": DEVICE, "interface": IFACE}, evidence_ids=["EV-1"])
        self.assertEqual(cm.exception.code, "SCRIPT_NOT_REGISTERED")
        with self.assertRaises(repo.AccessDenied):
            ev = repo.store_evidence(repo.Actor("operator", "user"), self.case, source_type="cli", device=DEVICE, command_or_api="x",
                                     adapter="test", raw="x")
            proposals.propose_scripted(self.case, SCRIPT, {"device": "R9", "interface": IFACE}, evidence_ids=[ev.evidence_id])
        self.assertIsNone(proposals.open_plan_for(self.case, SCRIPT, {**OP, "device": "R9"}))

    def test_governance_refuses_a_plan_bound_to_an_unregistered_or_mismatched_script(self):
        actor = repo.Actor("nmas-script:X", "system", devices=frozenset({DEVICE}))
        ev = repo.store_evidence(actor, self.case, source_type="cli", device=DEVICE, command_or_api="x", adapter="test", raw="x")
        for script, code in (({"id": "REM-NOPE", "version": "1"}, "SCRIPT_NOT_REGISTERED"),
                             ({"id": SCRIPT.id, "version": "9"}, "SCRIPT_NOT_REGISTERED")):
            with self.subTest(code=code), self.assertRaises(gov.GovernanceRefused) as cm:
                gov.propose(actor, self.case, operations=[OP], causal_evidence_ids=[ev.evidence_id], rollback_plan=ROLLBACK,
                            addressed_fault="admin down", script=script)
            self.assertEqual(cm.exception.code, code)
        with self.assertRaises(gov.GovernanceRefused) as cm:
            gov.propose(actor, self.case, operations=[{"kind": "counter_clear", "device": DEVICE}], causal_evidence_ids=[ev.evidence_id],
                        rollback_plan=ROLLBACK, addressed_fault="admin down", script={"id": SCRIPT.id, "version": SCRIPT.version})
        self.assertEqual(cm.exception.code, "SCRIPT_OPERATION_MISMATCH")

    def test_propose_for_diagnosis_creates_the_scripted_plan_for_a_covered_root_cause(self):
        ev = repo.store_evidence(repo.Actor("operator", "user"), self.case, source_type="cli", device=DEVICE, command_or_api="x",
                                 adapter="test", raw="x")
        diagnosis = {"outcome": "ROOT_CAUSE_IDENTIFIED_REMEDIATION_PENDING",
                     "root_cause": {"finding": "F-admin-state", "test": "HC29", "evidence": [ev.evidence_id]}}
        results = {"HC29": Result("FAIL", observed={"mismatches": [
            {"device": DEVICE, "interface": IFACE, "observed": "down", "intended": "up"},
            {"device": DEVICE, "interface": "Ethernet9", "observed": "up", "intended": "down"}]},      # reverse direction: not this script
            finding=Finding("F-admin-state", "x", "L1"))}
        out = proposals.propose_for_diagnosis(self.case, diagnosis, results)
        self.assertEqual((out["coverage"], len(out["plans"]), out["refused"]), ("REM-IFACE-ADMIN-ENABLE", 1, []))
        self.assertEqual(models.TsRemediationPlan.objects.get(record_id=out["plans"][0]).operations, [OP])

    def test_propose_for_diagnosis_proposes_nothing_for_manual_unknown_or_unproven_findings(self):
        for finding, outcome, coverage in (("F-optics", "ROOT_CAUSE_IDENTIFIED_REMEDIATION_PENDING", "MANUAL:PHYSICAL"),
                                           ("F-unknown", "ROOT_CAUSE_IDENTIFIED_REMEDIATION_PENDING", "UNDOCUMENTED"),
                                           ("F-admin-state", "INCONCLUSIVE_ESCALATED", "")):
            with self.subTest(finding=finding):
                out = proposals.propose_for_diagnosis(self.case, {"outcome": outcome, "root_cause": {"finding": finding, "test": "HC29"}}, {})
                self.assertEqual((out["coverage"], out["plans"]), (coverage, []))
        self.assertEqual(models.TsRemediationPlan.objects.filter(approval__script__isnull=False).count(), 0)


class ApprovedExecutionTests(ApprovalHarness):
    def test_prepare_then_human_approval_then_nmas_executes_exactly_the_approved_delta(self):
        plan = self.scripted_plan()
        self.no_policy()
        self.assertEqual(recovery.unprepared_plans(policy_file=self.policy_file), [plan.record_id])
        prepared = recovery.prepare_scripted(plan.record_id, deps=self.deps())
        self.assertEqual((prepared["result"], prepared["delta"]), ("AWAITING_APPROVAL", ["interface Ethernet2", "   no shutdown"]))
        self.assertEqual(self.eos.sent, [])                                                    # the dry run is read-only
        plan.refresh_from_db()
        self.assertEqual((plan.status, plan.dry_run["script"], plan.dry_run["restore"][-1].strip()), ("DRY_RUN_PASS", SCRIPT.id, "shutdown"))
        self.assertEqual(recovery.approved_plans(), [])
        self.approve(plan)
        self.assertEqual(recovery.approved_plans(), [plan.record_id])
        out = recovery.execute_approved(plan.record_id, deps=self.deps())
        self.assertEqual(out["result"], "VERIFIED", out)
        self.assertEqual([[c for c in cmds if c != "exit"] for cmds in self.eos.sent], [["interface Ethernet2", "no shutdown"]])
        change = models.Change.objects.get(change_id=out["change"])
        rec = change.metadata["recovery"]
        self.assertEqual((rec["authorization_type"], rec["human_approval"], rec["approved_by"], rec["policy_id"], rec["script"]["id"]),
                         ("HUMAN_APPROVAL", True, "approver", "", SCRIPT.id))
        run = change.execution_runs.get()
        self.assertEqual((run.outcome, run.actor), ("SUCCEEDED", "nmas-script:REM-IFACE-ADMIN-ENABLE"))
        auth = baselines.execution_authorization(run, human_approved=False)
        self.assertEqual((auth["authorization_mode"], auth["authorized"], auth["approved_by"]), ("HUMAN_APPROVAL", True, "approver"))
        plan.refresh_from_db()
        self.assertEqual((plan.status, plan.approval["mode"], plan.approval["approved_by"]), ("RESOLVED", "HUMAN_APPROVAL", "approver"))
        self.case.refresh_from_db()
        self.assertEqual(self.case.state, "RESOLVED_VERIFIED")
        self.assertTrue(models.TsAuditEvent.objects.filter(case=self.case, action="SCRIPTED_REMEDIATION_EXECUTED").exists())

    def test_execute_approved_refuses_a_delta_that_changed_since_approval_and_blocks_the_plan(self):
        plan = self.scripted_plan()
        recovery.prepare_scripted(plan.record_id, deps=self.deps())
        plan.refresh_from_db()
        plan.dry_run = {**plan.dry_run, "delta": ["interface Ethernet2", "   description changed"]}
        plan.save()
        self.approve(plan)
        out = recovery.execute_approved(plan.record_id, deps=self.deps())
        self.assertEqual((out["result"], out["code"]), ("REFUSED", "DELTA_CHANGED_SINCE_APPROVAL"))
        self.assertEqual(self.eos.sent, [])
        plan.refresh_from_db()
        self.assertEqual(plan.status, "BLOCKED")

    def test_execute_approved_refuses_an_unapproved_plan_or_one_approved_without_a_script_delta(self):
        plan = self.scripted_plan()
        with self.assertRaises(recovery.RecoveryRefused) as cm:
            recovery.execute_approved(plan.record_id, deps=self.deps())
        self.assertEqual(cm.exception.code, "PLAN_NOT_ELIGIBLE")
        models.TsRemediationPlan.objects.filter(pk=plan.pk).update(status="APPROVED", approval={**plan.approval, "approved_by": "approver"})
        with self.assertRaises(recovery.RecoveryRefused) as cm:
            recovery.execute_approved(plan.record_id, deps=self.deps())
        self.assertEqual(cm.exception.code, "NO_APPROVED_DELTA")
        plan.refresh_from_db()
        self.assertEqual(plan.status, "BLOCKED")                                              # never retried by the watcher
        self.assertEqual(self.eos.sent, [])

    def test_prepare_scripted_refuses_without_healthy_protected_flows(self):
        plan = self.scripted_plan()
        self.flows_ok = False
        out = recovery.prepare_scripted(plan.record_id, deps=self.deps())
        self.assertIn("PROTECTED_FLOWS_NOT_HEALTHY", out["reasons"])
        self.FLOWS = []                                                                        # none configured: never "healthy"
        self.flows_ok = True
        other = self.scripted_plan()
        deps = self.deps()
        deps.flows = recovery.sample_flows
        self.assertIn("PROTECTED_FLOWS_NOT_HEALTHY", recovery.prepare_scripted(other.record_id, deps=deps)["reasons"])

    def test_prepare_scripted_refuses_without_a_fault_or_against_intent(self):
        plan = self.scripted_plan()
        self.intent = {IFACE: "down"}                                                         # intentionally disabled: never "fix" it
        out = recovery.prepare_scripted(plan.record_id, deps=self.deps())
        self.assertEqual((out["result"], out["code"]), ("BLOCKED", "FACTS_DENY"))
        self.assertIn("INTENT_DOES_NOT_REQUIRE_STATE", out["reasons"])
        healthy = self.scripted_plan()                                                        # a new plan (the first is BLOCKED)
        self.eos.text = self.eos.text.replace("   shutdown\n", "", 1)
        out = recovery.prepare_scripted(healthy.record_id, deps=self.deps())
        self.assertEqual((out["result"], out["code"]), ("BLOCKED", "NOOP"))
        self.assertEqual(self.eos.sent, [])

    def test_unprepared_and_approved_queues_exclude_policy_covered_and_unbound_plans(self):
        plan = self.scripted_plan()
        self.assertEqual(recovery.unprepared_plans(policy_file=self.policy_file), [])          # the active policy runs it unattended
        self.assertNotIn(self.plan.record_id, recovery.unprepared_plans(policy_file=self.policy_file))   # an AI plan without a script
        self.assertEqual(recovery.approved_plans(), [])
        self.assertNotIn(plan.record_id, recovery.undecided_plans(policy_file=self.policy_file))

    def test_execution_authorization_without_matching_records_is_not_authorized(self):
        run = SimpleNamespace(change=SimpleNamespace(change_id="CHG-20990101-0001"), actor="nmas-script:REM-IFACE-ADMIN-ENABLE")
        auth = baselines.execution_authorization(run, human_approved=False)
        self.assertEqual((auth["authorization_mode"], auth["authorized"]), ("NONE", False))
        self.assertIn("NOT treated as authorized", auth["authorization_note"])


class ApprovedExecutionGateTests(SimpleTestCase):
    def ctx(self, **kw):
        base_ctx = {"now": T0, "executions": (), "authoritative_intent": "admin_up", "observed_admin_state": "down", "observed_at": T0,
                    "maintenance_active": False, "conflicting_change": False, "management_path_healthy": True,
                    "protected_flows_healthy": True, "rollback_ready": True, "observed_oper_state": "down"}
        return gov.RecoveryContext(**{**base_ctx, **kw})

    def test_evaluate_approved_execution_accepts_current_facts(self):
        out = gov.evaluate_approved_execution(OP, self.ctx(), risk="HIGH")
        self.assertEqual((out["authorized"], out["authorization_type"], out["reasons"]), (True, "HUMAN_APPROVAL", []))

    def test_evaluate_approved_execution_refuses_stale_or_contrary_facts(self):
        from datetime import timedelta
        for kw, reason in (({"observed_at": T0 - timedelta(minutes=10)}, "EVIDENCE_STALE"),
                           ({"authoritative_intent": "admin_down"}, "INTENT_DOES_NOT_REQUIRE_STATE"),
                           ({"maintenance_active": True}, "MAINTENANCE_ACTIVE"),
                           ({"observed_admin_state": "up", "observed_oper_state": "down"}, "INEFFECTIVE_OPERATION_ADMIN_UP_OPER_DOWN")):
            with self.subTest(reason=reason):
                out = gov.evaluate_approved_execution(OP, self.ctx(**kw), risk="HIGH")
                self.assertFalse(out["authorized"])
                self.assertIn(reason, out["reasons"])


class AgentSelectionTests(AiBase):
    def setUp(self):
        super().setUp()
        self.h = self.handoff()
        self.ag = self.agent_for(self.h)

    def submit(self, gap):
        return ai.call_tool(self.ag, self.h.record_id, "submit_investigation_result",
                            {"outcome": "INCONCLUSIVE", "summary": "carrier lost on r1 Ethernet1; no registered script", "runbook_gap": gap},
                            nonce=f"gap-{id(gap)}", rt=rt(self.case), now=T0)

    def test_runbook_gap_is_accepted_and_recorded_for_a_library_extension(self):
        out = self.submit({"finding": "F-new", "fault_domain": "L1", "identification_step": "compare both link ends' DOM levels",
                           "remediation": "restore the intended FEC mode on both ends", "evidence_ids": [self.ev.evidence_id, "EV-fabricated"]})
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["data"]["runbook_gap"]["identification_step"], "compare both link ends' DOM levels")
        row = models.TsAuditEvent.objects.get(case=self.case, action="RUNBOOK_GAP_REPORTED")
        self.assertEqual((row.result, row.evidence_ids), ("LIBRARY_EXTENSION_REQUIRED", [self.ev.evidence_id]))

    def test_runbook_gap_with_device_commands_or_without_an_identification_step_is_refused(self):
        for gap in ({"identification_step": "x", "remediation": "configure terminal then no shutdown"},
                    {"remediation": "restore intent"}, {"identification_step": "x", "commands": "y"}):
            with self.subTest(gap=sorted(gap)):
                self.assertEqual(self.submit(gap)["error_code"], "INVALID_ARGUMENTS")
        self.assertFalse(models.TsAuditEvent.objects.filter(case=self.case, action="RUNBOOK_GAP_REPORTED").exists())


class IntakeFallbackTests(TestCase):
    def test_intake_falls_back_to_the_ai_when_governance_refuses_the_script_proposal(self):
        from core.tests.test_tg_ts_intake_units import incident, sample
        mail, dispatched = [], []
        inc = incident()
        inc.classification = faults.classify_interface(sample(), "up", None, now=T0)
        self.assertEqual((inc.classification.category, inc.classification.condition_confirmed), (faults.ADMIN_STATE_MISMATCH, True))
        deps = intake.IntakeDeps(run_case=lambda actor, cid, deps: None, open_handoff=lambda actor, case, **kw: SimpleNamespace(record_id="AIH-0123456789ab"),
                                 dispatch=lambda hid: dispatched.append(hid) or True, notify=lambda s, b: mail.append(s), maintenance=None,
                                 policy_lookup=lambda op: None)
        with mock.patch.object(proposals, "propose_scripted", side_effect=gov.GovernanceRefused("INEFFECTIVE_OPERATION", "contradicted")):
            out = intake.open_incident(inc, deps, now=T0)
        self.assertEqual((out["dispatch_started"], dispatched), (True, ["AIH-0123456789ab"]))
        self.assertTrue(models.TsAuditEvent.objects.filter(action="SCRIPTED_REMEDIATION_REFUSED").exists())


class RunbookExecutionGuardTests(SimpleTestCase):
    """The runbooks are Python executed by ``engine.Engine``; the model is never handed runbook text to follow."""

    def test_every_runbook_step_is_a_callable_python_function_with_a_stated_expectation(self):
        from core.services.troubleshooting.runbooks import REGISTRY

        self.assertEqual(sorted(REGISTRY), ["RB01", "RB02", "RB03", "RB04", "RB05", "RB06", "RB07"])
        for runbook in REGISTRY.values():
            for spec in runbook.tests:
                with self.subTest(test=spec.id):
                    self.assertTrue(callable(spec.fn) and spec.expected)
                    self.assertEqual(Path(spec.fn.__code__.co_filename).parent, RUNBOOKS)        # defined in runbook code

    def test_model_request_carries_only_the_test_catalog_never_runbook_document_text(self):
        import json

        from core.services.troubleshooting import ai_runtime as air
        from core.services.troubleshooting.runbooks import REGISTRY

        docs = Path(settings.REPO_ROOT) / "docs" / "troubleshooting" / "runbooks"
        for runbook in REGISTRY.values():
            with self.subTest(runbook=runbook.id):
                catalog = air.RuntimeDiagnosticRunner.catalog(SimpleNamespace(rb=runbook))
                self.assertEqual({k for row in catalog for k in row}, {"test_id", "title", "layer", "expected"})
                body = json.dumps(air.build_request({}, identity={}, catalog=catalog, seq=1))
                prose = [ln.strip() for ln in (docs / runbook.doc).read_text().splitlines()
                         if len(ln.strip()) > 60 and not ln.lstrip().startswith(("|", "#", "-", "*", "`"))]
                self.assertTrue(prose)
                self.assertEqual([ln for ln in prose if ln in body], [])

    def test_ai_modules_never_read_a_runbook_document(self):
        for name in ("ai.py", "ai_runtime.py"):
            tree = ast.parse((RUNBOOKS.parent / name).read_text())
            with self.subTest(module=name):
                self.assertFalse([n for n in ast.walk(tree) if isinstance(n, ast.Attribute) and n.attr == "doc"])
                self.assertNotIn("docs/troubleshooting/runbooks", (RUNBOOKS.parent / name).read_text())


class LibraryUnitTests(ApprovalHarness):
    """Direct cases for the small library/runner symbols (POS and NEG each)."""

    def ctx(self, **kw):
        from datetime import timedelta  # noqa: PLC0415

        facts = {"now": T0, "executions": (), "authoritative_intent": "admin_up", "observed_admin_state": "down", "observed_at": T0,
                 "maintenance_active": False, "conflicting_change": False, "management_path_healthy": True,
                 "protected_flows_healthy": True, "rollback_ready": True, "observed_oper_state": "down"}
        stale = kw.pop("stale", False)
        if stale:
            facts["observed_at"] = T0 - timedelta(minutes=30)
        return gov.RecoveryContext(**{**facts, **kw})

    def authority(self, policy=None):
        from core.tests.test_troubleshooting_recovery_execution import policy as policy_raw  # noqa: PLC0415

        pol = recovery._policy(policy_raw()) if policy else None  # pylint: disable=protected-access
        return recovery._Authority(mode=gov.AUTOMATED_RECOVERY if pol else gov.HUMAN_APPROVAL,  # pylint: disable=protected-access
                                   actor_name=f"nmas-script:{SCRIPT.id}", stage="approval RPL-x", raw={}, evidence_age=300,
                                   policy=pol, approved_by="" if pol else "approver")

    def test_remediation_catalog_returns_the_registered_script_metadata(self):
        from core.services.troubleshooting import ai_runtime as air  # noqa: PLC0415

        self.assertEqual(air.remediation_catalog(), [{"id": SCRIPT.id, "version": SCRIPT.version, "title": SCRIPT.title,
                                                       "operation_kind": "interface_enable", "findings": ["F-admin-state"],
                                                       "categories": ["ADMIN_STATE_MISMATCH"]},
                                                      {"id": "REM-IFACE-MTU-DEFAULT", "version": "1",
                                                       "title": "Restore the intended default MTU (no mtu)", "operation_kind": "mtu_change",
                                                       "findings": ["F-mtu"], "categories": ["MTU_DRIFT"]}])

    def test_authority_gate_passes_current_facts_and_label_names_the_authorizer(self):
        human = self.authority()
        self.assertEqual((human.gate(OP, self.ctx(), "HIGH")["authorized"], human.label()), (True, "human approval by approver"))
        standing = self.authority(policy=True)
        self.assertTrue(standing.label().startswith("standing policy ARP-TEST-001 (owner authorization OWNER-TEST)"))

    def test_authority_gate_refuses_stale_evidence_or_maintenance(self):
        out = self.authority().gate(OP, self.ctx(stale=True), "HIGH")
        self.assertEqual((out["authorized"], "EVIDENCE_STALE" in out["reasons"]), (False, True))
        self.assertFalse(self.authority(policy=True).gate(OP, self.ctx(maintenance_active=True), "HIGH")["authorized"])

    def test_approved_and_unprepared_queues_are_empty_with_no_eligible_plan(self):
        self.no_policy()
        self.assertEqual((recovery.approved_plans(), recovery.unprepared_plans(policy_file=self.policy_file)), ([], []))
        plan = self.scripted_plan()
        models.TsRemediationPlan.objects.filter(pk=plan.pk).update(status="BLOCKED")
        self.assertEqual((recovery.approved_plans(), recovery.unprepared_plans(policy_file=self.policy_file)), ([], []))

    def test_manual_disposition_accepts_a_known_kind_with_a_reason(self):
        entry = base.Manual(base.NOT_SCRIPTED, "a reason long enough to review")
        self.assertEqual((entry.kind, entry.reason), (base.NOT_SCRIPTED, "a reason long enough to review"))

    def test_script_derivation_exception_returns_its_code_and_detail(self):
        exc = base.ScriptRefused("SCOPE_VIOLATION", "broader delta")
        self.assertEqual((exc.code, exc.detail, str(exc)), ("SCOPE_VIOLATION", "broader delta", "SCOPE_VIOLATION: broader delta"))

    def test_script_refusal_without_a_detail_has_no_separator(self):
        exc = base.ScriptRefused("NOOP")
        self.assertEqual((exc.code, exc.detail, str(exc)), ("NOOP", "", "NOOP"))

    def test_script_derive_refuses_an_interface_that_is_not_shut(self):
        from core.services.config_workbench import snapshots  # noqa: PLC0415
        from core.tests.test_config_workflows import fetch_factory  # noqa: PLC0415

        healthy = self.eos.text.replace("   shutdown\n", "", 1)
        snap, _ = snapshots.capture_snapshot(DEVICE, actor="operator", session_factory=fetch_factory(healthy))
        with self.assertRaises(base.ScriptRefused) as cm:
            SCRIPT.derive(snap, {"device": DEVICE, "interface": IFACE})
        self.assertEqual(cm.exception.code, "NOOP")
