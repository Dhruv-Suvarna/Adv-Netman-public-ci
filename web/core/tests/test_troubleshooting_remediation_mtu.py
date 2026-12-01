"""REM-IFACE-MTU-DEFAULT: the second registered remediation script, human-approval only.

End to end on an isolated fixture target (the real Change Engine against an in-memory cEOS, never a lab device): NMAS proposes the
plan from the script, derives the exact delta read-only (``prepare_scripted``), a human other than the proposer approves it, and
NMAS executes exactly that delta (``execute_approved``) and verifies it.  The script only removes a drifted MTU override where
tracked intent declares the platform default, never chooses an MTU, and no standing policy may ever cover it.
"""

from __future__ import annotations

from django.test import SimpleTestCase

from core import models
from core.services.config_workbench import snapshots
from core.services.troubleshooting import governance as gov
from core.services.troubleshooting import recovery, remediations
from core.services.troubleshooting import repository as repo
from core.services.troubleshooting.remediations import base, proposals
from core.services.troubleshooting.remediations import interface_mtu_default as mtu
from core.services.troubleshooting.runbooks import hc
from core.tests.test_config_workbench import SWITCH
from core.tests.test_config_workflows import DEVICE, fetch_factory
from core.tests.test_troubleshooting_remediation_library import ACK, ApprovalHarness

SCRIPT = mtu.SCRIPT
IFACE = "Vlan40"
BLOCK = "interface Vlan40\n   ip address 192.168.40.2/24\n"
assert BLOCK in SWITCH
DRIFTED = SWITCH.replace(BLOCK, BLOCK + "   mtu 1400\n")
OP = {"kind": "mtu_change", "device": DEVICE, "interface": IFACE, "intended_state": "mtu_default"}


class MtuHarness(ApprovalHarness):
    def setUp(self):
        super().setUp()
        self.eos.text = DRIFTED
        self.mtu_intent = {IFACE: "default"}
        self.no_policy()

    def deps(self):
        out = super().deps()
        out.mtu_intent = lambda device: self.mtu_intent
        return out

    def snapshot(self, text=None):
        snap, _ = snapshots.capture_snapshot(DEVICE, actor="operator", session_factory=fetch_factory(text or self.eos.text))
        return snap

    def mtu_plan(self):
        ev = repo.store_evidence(repo.Actor("operator", "user"), self.case, source_type="cli", device=DEVICE,
                                 command_or_api="show running-config", adapter="test", raw=BLOCK + "   mtu 1400")
        return proposals.propose_scripted(self.case, SCRIPT, {"device": DEVICE, "interface": IFACE}, evidence_ids=[ev.evidence_id])

    def approve(self, plan):
        return gov.approve(repo.Actor("approver", "user"), plan.record_id, gov.Ports(), acknowledgements=ACK,
                           reason="restore the intended default MTU")


class HumanApprovedMtuTests(MtuHarness):
    def test_prepare_then_human_approval_then_nmas_executes_exactly_no_mtu(self):
        plan = self.mtu_plan()
        self.assertEqual((plan.operations, plan.approval["proposed_by"]), ([OP], "nmas-script:REM-IFACE-MTU-DEFAULT"))
        prepared = recovery.prepare_scripted(plan.record_id, deps=self.deps())
        self.assertEqual((prepared["result"], prepared["delta"]), ("AWAITING_APPROVAL", ["interface Vlan40", "   no mtu 1400"]))
        self.assertEqual(self.eos.sent, [])                                                    # the dry run is read-only
        plan.refresh_from_db()
        self.assertEqual((plan.status, plan.dry_run["restore"]), ("DRY_RUN_PASS", ["interface Vlan40", "   mtu 1400"]))
        self.approve(plan)
        out = recovery.execute_approved(plan.record_id, deps=self.deps())
        self.assertEqual(out["result"], "VERIFIED", out)
        self.assertEqual([[c for c in cmds if c != "exit"] for cmds in self.eos.sent], [["interface Vlan40", "no mtu 1400"]])
        self.assertEqual(self.eos.text, SWITCH)                                                # nothing else on the device changed
        rec = models.Change.objects.get(change_id=out["change"]).metadata["recovery"]
        self.assertEqual((rec["authorization_type"], rec["approved_by"], rec["script"]["id"], rec["policy_id"]),
                         ("HUMAN_APPROVAL", "approver", SCRIPT.id, ""))
        plan.refresh_from_db()
        self.assertEqual((plan.status, plan.approval["approved_by"]), ("RESOLVED", "approver"))

    def test_prepare_scripted_refuses_an_interface_whose_intent_states_an_explicit_mtu(self):
        self.mtu_intent = {IFACE: 1400}                                                       # the override IS the intent
        out = recovery.prepare_scripted(self.mtu_plan().record_id, deps=self.deps())
        self.assertEqual((out["result"], out["code"]), ("BLOCKED", "FACTS_DENY"))
        self.assertIn("INTENT_DOES_NOT_REQUIRE_STATE", out["reasons"])
        self.mtu_intent = {}                                                                  # interface absent from the template
        out = recovery.prepare_scripted(self.mtu_plan().record_id, deps=self.deps())
        self.assertIn("INTENT_UNAVAILABLE", out["reasons"])
        self.assertEqual(self.eos.sent, [])

    def test_prepare_scripted_refuses_an_interface_already_at_the_default(self):
        self.eos.text = SWITCH
        out = recovery.prepare_scripted(self.mtu_plan().record_id, deps=self.deps())
        self.assertEqual((out["result"], out["code"]), ("BLOCKED", "NOOP"))

    def test_execute_approved_refuses_when_the_override_changed_since_approval(self):
        plan = self.mtu_plan()
        recovery.prepare_scripted(plan.record_id, deps=self.deps())
        self.approve(plan)
        self.eos.text = SWITCH.replace(BLOCK, BLOCK + "   mtu 1300\n")                        # a different value appeared
        out = recovery.execute_approved(plan.record_id, deps=self.deps())
        self.assertEqual((out["result"], out["code"]), ("REFUSED", "DELTA_CHANGED_SINCE_APPROVAL"))
        self.assertEqual(self.eos.sent, [])

    def test_no_standing_policy_may_cover_mtu_change(self):
        self.assertNotIn("mtu_change", gov.RECOVERY_OPERATIONS)
        plan = self.mtu_plan()
        self.assertEqual(recovery.unprepared_plans(policy_file=self.policy_file), [plan.record_id])


class MtuScriptUnitTests(MtuHarness):
    def test_mtu_line_returns_the_override_under_the_interface(self):
        line, value = mtu.mtu_line(self.snapshot(), IFACE)
        self.assertEqual(value, 1400)
        self.assertEqual(self.snapshot().text.splitlines()[line - 1].strip(), "mtu 1400")

    def test_mtu_line_without_an_override_is_none(self):
        self.assertIsNone(mtu.mtu_line(self.snapshot(SWITCH), IFACE))
        self.assertIsNone(mtu.mtu_line(self.snapshot(), "Vlan50"))                           # another interface's block

    def test_derive_refuses_an_interface_without_an_override(self):
        with self.assertRaises(base.ScriptRefused) as cm:
            SCRIPT.derive(self.snapshot(SWITCH), {"device": DEVICE, "interface": IFACE})
        self.assertEqual(cm.exception.code, "NOOP")

    def test_script_states_return_intended_and_observed_tokens(self):
        scope = {"device": DEVICE, "interface": IFACE}
        pre = SCRIPT.observe(self.snapshot(), scope)
        self.assertEqual(recovery.script_states(SCRIPT, self.deps(), scope, pre), ("mtu_default", "mtu_1400"))
        admin = remediations.SCRIPTS["REM-IFACE-ADMIN-ENABLE"]
        self.intent = {IFACE: "up"}
        self.assertEqual(recovery.script_states(admin, self.deps(), scope, {"admin": "down"}), ("admin_up", None))

    def test_script_states_without_intent_return_none(self):
        self.mtu_intent = None
        scope = {"device": DEVICE, "interface": IFACE}
        self.assertEqual(recovery.script_states(SCRIPT, self.deps(), scope, {"mtu": "default"}), (None, "mtu_default"))

    def test_plan_in_scope_refuses_a_broader_plan(self):
        derivation = SCRIPT.derive(self.snapshot(), {"device": DEVICE, "interface": IFACE})

        class Cfg:   # pylint: disable=too-few-public-methods
            target_device, rendered_config, rollback_config = DEVICE, "interface Vlan40\n   no mtu 1400", "interface Vlan40\n   mtu 1400"

        self.assertTrue(SCRIPT.plan_in_scope([Cfg], derivation))
        Cfg.rendered_config += "\n   shutdown"
        self.assertFalse(SCRIPT.plan_in_scope([Cfg], derivation))


class MtuPureTests(SimpleTestCase):
    def test_targets_returns_interfaces_below_the_expected_mtu(self):
        observed = {"mtus": {"S1:Vlan40": 1400, "S2:Vlan40": 1500, "bad": 1200, "S3:Eth1": "x"}, "expected_mtu": 1500}
        self.assertEqual(SCRIPT.targets(observed), [{"device": "S1", "interface": "Vlan40"}])

    def test_targets_without_mtus_returns_nothing(self):
        self.assertEqual(SCRIPT.targets({}), [])

    def test_fact_gates_for_a_non_admin_operation_compare_the_scripts_tokens(self):
        from core.tests.test_troubleshooting_governance import T0  # noqa: PLC0415

        facts = {"now": T0, "executions": (), "authoritative_intent": "mtu_default", "observed_admin_state": None, "observed_at": T0,
                 "maintenance_active": False, "conflicting_change": False, "management_path_healthy": True,
                 "protected_flows_healthy": True, "rollback_ready": True}
        drifted = gov.evaluate_approved_execution(OP, gov.RecoveryContext(**facts, observed_state="mtu_1400"), risk="MEDIUM")
        self.assertEqual((drifted["authorized"], drifted["noop"]), (True, False))
        fixed = gov.evaluate_approved_execution(OP, gov.RecoveryContext(**facts, observed_state="mtu_default"), risk="MEDIUM")
        self.assertEqual((fixed["authorized"], fixed["noop"]), (False, True))

    def test_fact_gates_refuse_a_non_admin_operation_without_an_observation(self):
        from core.tests.test_troubleshooting_governance import T0  # noqa: PLC0415

        ctx = gov.RecoveryContext(now=T0, executions=(), authoritative_intent="mtu_default", observed_admin_state=None, observed_at=T0,
                                  maintenance_active=False, conflicting_change=False, management_path_healthy=True,
                                  protected_flows_healthy=True, rollback_ready=True)
        self.assertIn("OBSERVED_STATE_UNAVAILABLE", gov.evaluate_approved_execution(OP, ctx, risk="MEDIUM")["reasons"])

    def test_validate_operation_requires_the_mtu_default_state(self):
        self.assertEqual(gov.validate_operation(OP), "")
        self.assertIn("requires intended_state='mtu_default'", gov.validate_operation({**OP, "intended_state": "admin_up"}))


class MtuIntentTests(SimpleTestCase):
    def test_intended_mtus_returns_default_or_the_literal_value(self):
        blocks = {"Ethernet1": "   mtu 9000\n   no switchport\n", "Ethernet2": "   description x\n"}
        with self._blocks(blocks):
            self.assertEqual(hc._intended_mtus("R1"), {"Ethernet1": 9000, "Ethernet2": "default"})  # pylint: disable=protected-access

    def test_intended_mtus_without_a_template_is_none(self):
        with self._blocks(None):
            self.assertIsNone(hc._intended_mtus("R1"))                                         # pylint: disable=protected-access
            self.assertIsNone(hc._intended_admin_states("R1"))                                 # pylint: disable=protected-access

    def test_template_interfaces_returns_literal_blocks_only(self):
        from unittest import mock  # noqa: PLC0415

        text = "interface Ethernet1\n   mtu 9000\n!\ninterface Ethernet2\n   {{ x }}\n!\n"
        with mock.patch("pathlib.Path.read_text", side_effect=["network_devices:\n  R1: {template: r1.j2}\n", text]):
            self.assertEqual(hc._template_interfaces("R1"), {"Ethernet1": "   mtu 9000\n"})   # pylint: disable=protected-access

    def test_template_interfaces_for_an_unknown_device_is_none(self):
        from unittest import mock  # noqa: PLC0415

        with mock.patch("pathlib.Path.read_text", return_value="network_devices: {}\n"):
            self.assertIsNone(hc._template_interfaces("NOPE"))                                 # pylint: disable=protected-access

    @staticmethod
    def _blocks(value):
        from unittest import mock  # noqa: PLC0415

        return mock.patch.object(hc, "_template_interfaces", return_value=value)
