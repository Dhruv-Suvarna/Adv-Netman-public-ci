"""Owner-delegated approve-once grants: issue / scope / expiry / revocation / audit, and their use by the cEOS reconcile."""

from __future__ import annotations

import subprocess
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.test import TestCase, override_settings
from django.utils import timezone

from core import models
from core.models import AuditEvent, AuditEventType, DelegatedChangeGrant, DelegatedChangeGrantUse
from core.services.credentials import r1_pilot as p
from core.services.credentials.r1_pilot_runner import PilotEvidence
from core.services import delegated_grants as g
from core.tests.test_r1_mfa_pilot import FakeEos, PilotHarness

EXEC = "aaa authorization exec default local group NMAS-HUMAN-MFA none"


def _user(name, *groups):
    user = get_user_model().objects.create_user(name, password=None)
    for group in groups:
        user.groups.add(Group.objects.get(name=group))
    return get_user_model().objects.get(pk=user.pk)        # fresh permission cache


class GrantFixture:
    def make_users(self):
        self.owner = _user("owner-dhruv", "NMAS Approver")
        self.agent = _user("nmas-agent", "NMAS Executor")
        self.viewer = _user("viewer", "NMAS Viewer")

    def issue(self, **overrides):
        now = timezone.now()
        kwargs = dict(executor="nmas-agent", operation="ceos-mfa-reconcile", devices=["R1", "R2"], permitted_lines=[EXEC],
                      verification="MACHINE", reason="exec-authorization line on the managed cEOS fleet",
                      expires_at=now + timedelta(hours=2), max_uses=2)
        kwargs.update(overrides)
        return g.issue(self.owner, **kwargs)


@override_settings(NMAS_DELEGATED_EXECUTORS=("nmas-agent",))
class GrantServiceTests(GrantFixture, TestCase):
    def setUp(self):
        self.make_users()

    def use(self, grant, **overrides):
        kwargs = dict(executor="nmas-agent", operation="ceos-mfa-reconcile", device="R1", step="reconcile", lines=[EXEC])
        kwargs.update(overrides)
        return g.authorize(grant.grant_id, **kwargs)

    def assertRefused(self, code, fn, *args, **kwargs):
        with self.assertRaises(g.GrantRefused) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_owner_issues_and_executor_uses_within_scope_with_audit(self):
        grant = self.issue()
        self.assertEqual(g.state(grant), "ACTIVE")
        self.use(grant)
        self.use(grant, step="reconcile-confirm")
        self.assertEqual(g.used_count(grant), 1)               # confirm completes the apply, it does not consume a use
        events = AuditEvent.objects.filter(event_type=AuditEventType.DELEGATED_GRANT_CHANGED)
        self.assertEqual([e.outcome for e in events.order_by("pk")], ["issued", "admitted", "admitted"])
        self.assertEqual(events.order_by("pk")[1].actor, "nmas-agent on behalf of owner-dhruv")
        self.assertTrue(events.order_by("pk")[1].metadata["delegated_automation"])

    def test_issue_requires_an_authenticated_approver_and_a_non_approving_executor(self):
        self.assertRefused("OWNER_NOT_AUTHORIZED", g.issue, self.viewer, executor="nmas-agent", operation="ceos-mfa-reconcile",
                           devices=["R1"], permitted_lines=[EXEC], verification="HUMAN", reason="x",
                           expires_at=timezone.now() + timedelta(hours=1), max_uses=1)
        self.assertRefused("EXECUTOR_NOT_CONFIGURED", self.issue, executor="viewer")
        self.agent.groups.add(Group.objects.get(name="NMAS Approver"))
        self.assertRefused("EXECUTOR_CAN_APPROVE", self.issue)

    def test_the_executor_can_never_issue_a_grant_to_itself(self):
        self.agent.groups.add(Group.objects.get(name="NMAS Approver"))
        agent = get_user_model().objects.get(pk=self.agent.pk)
        self.assertRefused("OWNER_IS_EXECUTOR", g.issue, agent, executor="nmas-agent", operation="ceos-mfa-reconcile",
                           devices=["R1"], permitted_lines=[EXEC], verification="HUMAN", reason="x",
                           expires_at=timezone.now() + timedelta(hours=1), max_uses=1)

    def test_issue_refuses_unscoped_lines_devices_windows_and_budgets(self):
        self.assertRefused("LINES_OUT_OF_SCOPE", self.issue, permitted_lines=["username x privilege 15 nopassword"])
        self.assertRefused("LINES_OUT_OF_SCOPE", self.issue, permitted_lines=["aaa authorization exec default <provider:x>"])
        self.assertRefused("DEVICES_OUT_OF_SCOPE", self.issue, devices=["R3"])
        self.assertRefused("WINDOW_INVALID", self.issue, expires_at=timezone.now() + timedelta(hours=25))
        self.assertRefused("WINDOW_INVALID", self.issue, expires_at=timezone.now() - timedelta(minutes=1))
        self.assertRefused("USES_INVALID", self.issue, max_uses=0)
        self.assertRefused("OPERATION_UNSUPPORTED", self.issue, operation="anything")
        self.assertFalse(DelegatedChangeGrant.objects.exists())

    def test_out_of_scope_uses_are_refused_and_recorded(self):
        grant = self.issue()
        for code, overrides in (("GRANT_EXECUTOR_MISMATCH", {"executor": "someone-else"}),
                                ("GRANT_DEVICE_OUT_OF_SCOPE", {"device": "S1"}),
                                ("GRANT_LINES_OUT_OF_SCOPE", {"lines": [EXEC, "aaa authorization commands all default none"]}),
                                ("GRANT_OPERATION_OUT_OF_SCOPE", {"operation": "linux"}),
                                ("GRANT_STEP_OUT_OF_SCOPE", {"step": "stage2"}),
                                ("GRANT_NO_APPLY_UNDER_GRANT", {"step": "reconcile-confirm"})):
            with self.subTest(code):
                self.assertRefused(code, self.use, grant, **overrides)
        self.assertEqual(DelegatedChangeGrantUse.objects.filter(admitted=False).count(), 6)
        self.assertEqual(g.used_count(grant), 0)

    def test_expired_not_yet_valid_revoked_and_exhausted_grants_are_refused(self):
        now = timezone.now()
        grant = self.issue(max_uses=1)
        self.assertRefused("GRANT_EXPIRED", g.authorize, grant.grant_id, executor="nmas-agent", operation="ceos-mfa-reconcile",
                           device="R1", step="reconcile", lines=[EXEC], now=now + timedelta(hours=3))
        later = self.issue(not_before=now + timedelta(hours=1), expires_at=now + timedelta(hours=2))
        self.assertRefused("GRANT_NOT_YET_VALID", self.use, later)
        self.use(grant)
        self.assertRefused("GRANT_USES_EXHAUSTED", self.use, grant, device="R2")
        self.assertEqual(g.state(grant), "EXHAUSTED")
        fresh = self.issue()
        g.revoke(fresh.grant_id, self.owner, reason="done")
        self.assertRefused("GRANT_REVOKED", self.use, fresh)
        self.assertRefused("GRANT_REVOKED", g.revoke, fresh.grant_id, self.owner, reason="again")
        self.assertEqual(g.state(DelegatedChangeGrant.objects.get(pk=fresh.pk)), "REVOKED")

    def test_only_owner_approver_or_security_admin_may_revoke(self):
        grant = self.issue()
        self.assertRefused("NOT_AUTHORIZED", g.revoke, grant.grant_id, self.agent, reason="x")
        self.assertRefused("NOT_AUTHORIZED", g.revoke, grant.grant_id, self.viewer, reason="x")
        g.revoke(grant.grant_id, self.owner, reason="x")

    def test_grants_are_immutable_and_never_deleted(self):
        grant = self.issue()
        grant.devices = ["R1", "R2", "S1"]
        with self.assertRaises(ValueError):
            grant.save()
        with self.assertRaises(ValueError):
            DelegatedChangeGrant.objects.get(pk=grant.pk).delete()
        DelegatedChangeGrant.objects.filter(pk=grant.pk).update(permitted_lines=[EXEC, "aaa authorization exec default none"])
        self.assertRefused("GRANT_SCOPE_TAMPERED", self.use, grant)
        use = DelegatedChangeGrantUse.objects.first()
        with self.assertRaises(ValueError):
            use.save()


class EosWithFlash(FakeEos):
    """FakeEos plus the flash/startup operations used by a drift-preserving persist."""

    def __call__(self, argv, input=None, env=None, **kwargs):
        if argv[-1:] == ["/mnt/flash/startup-config"] and "cat" in argv:
            self.calls.append({"argv": list(argv), "input": input, "env": dict(env or {})})
            return subprocess.CompletedProcess(argv, 0, self.text(self.startup), "")
        if "sh" in argv and argv[-1].startswith("set -o noclobber"):
            self.calls.append({"argv": list(argv), "input": None, "env": dict(env or {})})
            name = argv[-1].rsplit("/", 1)[-1]
            if name in self.flash:
                return subprocess.CompletedProcess(argv, 1, "", "exists")
            self.flash[name] = input.encode()
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[-3:] == ["Cli", "-p", "15"] and (input or "").startswith("copy flash:") and "startup-config" in input:
            self.calls.append({"argv": list(argv), "input": input, "env": dict(env or {})})
            self.startup = self.flash[input.split()[1].split(":", 1)[1]].decode().splitlines()
            return subprocess.CompletedProcess(argv, 0, "", "")
        return super().__call__(argv, input=input, env=env, **kwargs)


@override_settings(NMAS_DELEGATED_EXECUTORS=("nmas-agent",))
class GrantedReconcileTests(GrantFixture, PilotHarness):
    def setUp(self):
        super().setUp()
        self.eos = EosWithFlash()
        self.original_lines = list(self.eos.running)
        self.deps.transport = p.EosCliTransport(runner=self.eos, scanner_factory=self.deps.transport.scanner_factory)
        self.deps.ssh_login = self.eos.ssh_login
        self.make_users()

    def activate_then_drift(self, *, unsaved=()):
        self.run_to_stage2()
        self.assertTrue(self.runner.verify("post-stage2")["PASS"])
        self.runner.confirm()
        self.assertTrue(self.runner.persist()["ok"])
        self.eos.running = [line for line in self.eos.running if line != EXEC]
        self.eos.startup = list(self.eos.running)
        for line in unsaved:
            self.eos.running.insert(len(self.eos.running) - 1, line)
        self.eos.sessions.clear()
        self.approval.reset_mock()

    def delegate(self, grant):
        self.deps.grant, self.deps.executor = grant.grant_id, "nmas-agent"

    def test_machine_verified_grant_arms_confirms_and_saves_without_any_phrase_or_human_factor(self):
        self.activate_then_drift()
        self.delegate(self.issue())
        armed = self.runner.reconcile()
        self.assertEqual(armed["reconcile"]["grant"], "DGRANT-000001")
        self.assertEqual(armed["reconcile"]["on_behalf_of"], "owner-dhruv")
        verified = self.runner.verify_machine()
        self.assertTrue(verified["PASS"], verified)
        done = self.runner.reconcile_confirm()
        self.assertTrue(done["ok"], done)
        self.assertEqual((done["proof"], done["human_proof"]), ("MACHINE", "PENDING"))
        self.assertIn(EXEC, self.eos.startup)
        self.approval.assert_not_called()
        self.assertEqual(self.secrets_everywhere(), [])

    def test_human_verification_grant_does_not_accept_machine_evidence(self):
        self.activate_then_drift()
        self.delegate(self.issue(verification="HUMAN"))
        self.runner.reconcile()
        self.assertTrue(self.runner.verify_machine()["PASS"])
        with self.assertRaisesRegex(p.PilotError, "No passing verify-positive"):
            self.runner.reconcile_confirm()
        PilotEvidence().record("verify:positive", ok=True, known=p.SecretSet(), at=self.clock(), actor="test")
        self.assertEqual(self.runner.reconcile_confirm()["human_proof"], "VERIFIED")

    def test_phrase_mode_never_accepts_machine_evidence(self):
        self.activate_then_drift()
        self.runner.reconcile()
        self.runner.verify_machine()
        with self.assertRaisesRegex(p.PilotError, "No passing verify-positive"):
            self.runner.reconcile_confirm()
        self.assertNotIn(EXEC, self.eos.startup)

    def test_revocation_inside_the_timer_blocks_the_confirm(self):
        self.activate_then_drift()
        grant = self.issue()
        self.delegate(grant)
        self.runner.reconcile()
        self.runner.verify_machine()
        g.revoke(grant.grant_id, self.owner, reason="stop")
        with self.assertRaisesRegex(p.PilotError, "GRANT_REVOKED"):
            self.runner.reconcile_confirm()
        self.assertNotIn(EXEC, self.eos.startup)

    def test_a_timer_armed_by_phrase_cannot_be_confirmed_by_a_grant(self):
        self.activate_then_drift()
        self.runner.reconcile()
        self.delegate(self.issue())
        self.runner.verify_machine()
        with self.assertRaisesRegex(p.PilotError, "different authorization"):
            self.runner.reconcile_confirm()

    def test_out_of_scope_grant_changes_nothing(self):
        self.activate_then_drift()
        self.delegate(self.issue(devices=["R2"]))
        with self.assertRaisesRegex(p.PilotError, "GRANT_DEVICE_OUT_OF_SCOPE"):
            self.runner.reconcile()
        self.assertNotIn(f"configure session {p.reconcile_session('R1')}", self.inputs())

    def test_a_grant_never_covers_other_rollout_steps(self):
        self.delegate(self.issue())
        with self.assertRaisesRegex(p.PilotError, "covers only reconcile"):
            self.runner.stage1()

    def test_unsaved_drift_is_preserved_live_and_not_saved(self):
        drift = "ip route 198.51.100.0/24 Null0"
        self.activate_then_drift(unsaved=[drift])
        self.delegate(self.issue())
        with self.assertRaisesRegex(p.PilotError, "unsaved configuration"):
            self.runner.reconcile()
        armed = self.runner.reconcile(preserve_unsaved=True)
        self.assertEqual(armed["reconcile"]["unsaved_drift"], [{"op": "+", "line": drift, "after": armed["reconcile"]["unsaved_drift"][0]["after"]}])
        self.runner.verify_machine()
        done = self.runner.reconcile_confirm()
        self.assertTrue(done["ok"], done)
        self.assertEqual(done["persist_mode"], "saved-plus-reviewed-lines")
        self.assertIn(EXEC, self.eos.startup)
        self.assertNotIn(drift, self.eos.startup)
        self.assertIn(drift, self.eos.running)
        self.assertNotIn("write memory", self.inputs()[self.inputs().rfind("reconcile"):])

    def test_access_state_drift_is_never_preserved(self):
        self.activate_then_drift(unsaved=["username stray privilege 15 nopassword"])
        self.delegate(self.issue())
        with self.assertRaisesRegex(p.PilotError, "unsaved access"):
            self.runner.reconcile(preserve_unsaved=True)

    def test_drift_that_changes_during_the_timer_blocks_the_save(self):
        self.activate_then_drift(unsaved=["ip route 198.51.100.0/24 Null0"])
        self.delegate(self.issue())
        self.runner.reconcile(preserve_unsaved=True)
        self.runner.verify_machine()
        self.eos.running.insert(len(self.eos.running) - 1, "ip route 203.0.113.0/24 Null0")
        with self.assertRaisesRegex(p.PilotError, "drift changed"):
            self.runner.reconcile_confirm()
        self.assertNotIn(EXEC, self.eos.startup)


@override_settings(NMAS_DELEGATED_EXECUTORS=("nmas-agent",))
class GrantWebTests(TestCase):
    def setUp(self):
        from django.test import Client
        from core.services.identity.policy import Action
        from core.tests.runner import make_test_operator, sign_in
        self.executor = make_test_operator("nmas-agent", actions=[Action.VIEW, Action.EXECUTE])
        self.owner, self.viewer = Client(), Client()
        sign_in(self.owner, make_test_operator("web-owner", actions=[Action.VIEW, Action.APPROVE]))
        sign_in(self.viewer, make_test_operator("web-viewer", actions=[Action.VIEW]))
        self.form = {"executor": "nmas-agent", "operation": "ceos-mfa-reconcile", "devices": ["R2", "S1"], "lines": EXEC,
                     "verification": "MACHINE", "reason": "fleet exec line", "hours": "2", "max_uses": "2", "confirm": "on"}

    def test_approver_issues_and_revokes_from_the_website(self):
        from django.urls import reverse
        response = self.owner.post(reverse("core:grant_issue"), self.form)
        self.assertEqual(response.status_code, 302, getattr(response, "content", b"")[:400])
        grant = DelegatedChangeGrant.objects.get()
        self.assertEqual((grant.owner, grant.executor, grant.devices), ("web-owner", "nmas-agent", ["R2", "S1"]))
        page = self.owner.get(reverse("core:grant_detail", args=[grant.pk]))
        self.assertContains(page, grant.grant_id)
        self.assertContains(self.owner.get(reverse("core:grant_list")), grant.grant_id)
        self.owner.post(reverse("core:grant_revoke", args=[grant.pk]), {"reason": "done"})
        self.assertIsNotNone(DelegatedChangeGrant.objects.get().revoked_at)

    def test_issue_needs_the_confirmation_and_the_approver_role(self):
        from django.urls import reverse
        self.assertContains(self.owner.post(reverse("core:grant_issue"), {**self.form, "confirm": ""}), "Tick the confirmation")
        self.assertEqual(self.viewer.post(reverse("core:grant_issue"), self.form).status_code, 403)
        self.assertFalse(DelegatedChangeGrant.objects.exists())
        self.assertEqual(self.viewer.get(reverse("core:grant_list")).status_code, 200)
