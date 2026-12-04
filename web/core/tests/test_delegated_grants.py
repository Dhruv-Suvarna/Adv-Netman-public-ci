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

    def test_issue_is_refused_without_confirmation_or_the_approver_role(self):
        from django.urls import reverse
        self.assertContains(self.owner.post(reverse("core:grant_issue"), {**self.form, "confirm": ""}), "Tick the confirmation")
        self.assertEqual(self.viewer.post(reverse("core:grant_issue"), self.form).status_code, 403)
        self.assertFalse(DelegatedChangeGrant.objects.exists())
        with self.subTest("refused: a viewer sees no issue action on the list"):
            self.assertNotContains(self.viewer.get(reverse("core:grant_list")), reverse("core:grant_issue"))

    def test_unknown_grant_and_repeated_revocation_are_refused(self):
        from django.urls import reverse
        self.assertEqual(self.owner.get(reverse("core:grant_detail", args=[999])).status_code, 404)
        self.owner.post(reverse("core:grant_issue"), self.form)
        grant = DelegatedChangeGrant.objects.get()
        self.owner.post(reverse("core:grant_revoke", args=[grant.pk]), {"reason": "first"})
        again = self.owner.post(reverse("core:grant_revoke", args=[grant.pk]), {"reason": "second"})
        self.assertIn("notice=GRANT_REVOKED", again["Location"])
        self.assertEqual(self.owner.post(reverse("core:grant_revoke", args=[999]), {}).status_code, 404)


@override_settings(NMAS_DELEGATED_EXECUTORS=("nmas-agent",))
class GrantPrimitiveTests(GrantFixture, TestCase):
    """Direct proofs of each public boundary (positive and refusal)."""

    def setUp(self):
        self.make_users()

    def test_executors_returns_the_configured_principals(self):
        self.assertEqual(g.executors(), ("nmas-agent",))

    def test_parse_ref_accepts_both_forms(self):
        self.assertEqual((g.parse_ref("DGRANT-000007"), g.parse_ref("7"), g.parse_ref(7)), (7, 7, 7))

    def test_parse_ref_rejects_invalid_references(self):
        for ref in ("DGRANT-x", "", "OBSAUTH-1"):
            with self.subTest(ref=ref), self.assertRaises(g.GrantRefused):
                g.parse_ref(ref)

    def scope(self, **overrides):
        now = timezone.now()
        base = dict(owner="o", executor="e", operation="ceos-mfa-reconcile", devices=["R2", "R1"], permitted_lines=[EXEC],
                    verification="HUMAN", reason="r", not_before=now, expires_at=now + timedelta(hours=1), max_uses=1)
        base.update(overrides)
        return base

    def test_scope_digest_returns_a_stable_order_independent_digest(self):
        scope = self.scope()
        self.assertEqual(g.scope_digest(**scope), g.scope_digest(**{**scope, "devices": ["R1", "R2"]}))

    def test_scope_digest_differs_for_an_invalid_widened_scope(self):
        scope = self.scope()
        self.assertNotEqual(g.scope_digest(**scope), g.scope_digest(**{**scope, "devices": ["R1", "R2", "S1"]}))
        self.assertNotEqual(g.scope_digest(**scope), g.scope_digest(**{**scope, "max_uses": 2}))

    def test_summary_returns_the_grant_scope_and_state(self):
        grant = self.issue()
        self.assertEqual(g.summary(grant)["state"], "ACTIVE")
        self.assertEqual(g.summary(grant)["used"], 0)

    def test_summary_of_a_revoked_grant_is_refused_state(self):
        grant = g.revoke(self.issue().grant_id, self.owner, reason="stop")
        self.assertEqual(g.summary(grant)["state"], "REVOKED")

    def test_grant_refused_returns_its_code_and_message(self):
        self.assertEqual(g.GrantRefused("GRANT_EXPIRED", "detail").code, "GRANT_EXPIRED")

    def test_state_of_an_expired_or_premature_grant_is_refused(self):
        grant = self.issue()
        self.assertEqual(g.state(grant, now=grant.expires_at), "EXPIRED")
        self.assertEqual(g.state(grant, now=grant.not_before - timedelta(seconds=1)), "NOT_YET_VALID")

    def test_grant_refused_carries_its_code(self):
        refused = g.GrantRefused("GRANT_EXPIRED", "detail")
        self.assertEqual((refused.code, str(refused)), ("GRANT_EXPIRED", "GRANT_EXPIRED: detail"))

    def test_grant_refused_without_detail_is_refused_code_only(self):
        self.assertEqual(str(g.GrantRefused("GRANT_REVOKED")), "GRANT_REVOKED")

    def test_models_save_once_and_accept_one_revocation(self):
        now = timezone.now()
        fields = dict(owner="owner-dhruv", executor="nmas-agent", operation="ceos-mfa-reconcile", devices=["R1"],
                      permitted_lines=[EXEC], verification="HUMAN", reason="r", not_before=now,
                      expires_at=now + timedelta(hours=1), max_uses=1)
        grant = DelegatedChangeGrant(**fields, scope_digest=g.scope_digest(**fields))
        grant.save()
        use = DelegatedChangeGrantUse(grant=grant, device="R1", step="reconcile", executor="nmas-agent", admitted=True)
        use.save()
        grant.revoked_at, grant.revoked_by = now, "owner-dhruv"
        grant.save()
        self.assertEqual(DelegatedChangeGrant.objects.get(pk=grant.pk).revoked_by, "owner-dhruv")
        self.assertEqual(str(grant), f"{grant.grant_id} ceos-mfa-reconcile R1 -> nmas-agent")

    def test_models_refuse_invalid_rows_edits_and_deletes(self):
        now = timezone.now()
        with self.assertRaises(ValueError):
            DelegatedChangeGrant(owner="x", executor="x", operation="ceos-mfa-reconcile", devices=["R1"], permitted_lines=[],
                                 verification="HUMAN", reason="r", not_before=now, expires_at=now + timedelta(hours=1),
                                 max_uses=1, scope_digest="0" * 64).save()
        grant = self.issue()
        self.use = g.authorize(grant.grant_id, executor="nmas-agent", operation="ceos-mfa-reconcile", device="R1",
                               step="reconcile", lines=[EXEC])
        row = DelegatedChangeGrantUse.objects.get()
        with self.assertRaises(ValueError):
            row.delete()
        with self.assertRaises(ValueError):
            row.save()


class DriftPrimitiveTests(TestCase):
    STARTUP = "! Startup-config last modified at x\n! device: a (cEOS)\nhostname R2\n!\naaa authentication login console local\naaa authorization commands all default local\n!\nend\n"
    RUNNING = "! Command: show running-config\n! device: b (cEOS)\nhostname R2\n!\naaa authentication login console local\naaa authorization commands all default local\n!\nip route 198.51.100.0/24 Null0\nend\n"

    def test_config_body_returns_configuration_lines_without_banners(self):
        self.assertEqual(p.config_body(self.STARTUP)[:1], ["hostname R2"])

    def test_config_body_of_invalid_empty_text_is_empty(self):
        self.assertEqual(p.config_body(""), [])

    def test_config_drift_returns_anchored_unsaved_lines(self):
        drift = p.config_drift(p.config_body(self.STARTUP), p.config_body(self.RUNNING))
        self.assertEqual(drift, [{"op": "+", "line": "ip route 198.51.100.0/24 Null0", "after": "!"}])

    def test_config_drift_ignores_the_reviewed_lines_on_both_sides_never_reporting_them(self):
        running = p.config_body(self.RUNNING) + [EXEC]
        self.assertEqual(len(p.config_drift(p.config_body(self.STARTUP) + [EXEC], running, ignore=[EXEC])), 1)

    def test_unsafe_drift_returns_nothing_for_routing_lines(self):
        self.assertEqual(p.unsafe_drift([{"op": "+", "line": "   set metric 100", "after": "x"}]), [])

    def test_unsafe_drift_rejects_access_and_secret_lines(self):
        lines = ["username x privilege 15 nopassword", "radius-server host 1.1.1.1 key 7 ABC", "   snmp community secret"]
        self.assertEqual(len(p.unsafe_drift([{"op": "+", "line": line, "after": ""} for line in lines])), 3)

    def test_startup_with_lines_inserts_exactly_the_reviewed_line_in_place(self):
        running = p.config_body(self.RUNNING)
        running.insert(running.index("aaa authorization commands all default local"), EXEC)
        candidate = p.startup_with_lines(self.STARTUP, running, [EXEC])
        self.assertEqual([line for line in candidate.splitlines() if line != EXEC], self.STARTUP.splitlines())
        self.assertEqual(candidate.splitlines().index(EXEC), self.STARTUP.splitlines().index("aaa authorization commands all default local"))

    def test_startup_with_lines_refuses_an_ambiguous_or_invalid_position(self):
        with self.assertRaises(p.PilotError):
            p.startup_with_lines(self.STARTUP, ["   indented"], ["   indented"])
        with self.assertRaises(p.PilotError):
            p.startup_with_lines(self.STARTUP, [EXEC, EXEC], [EXEC])


class FlashTransportTests(TestCase):
    def transport(self, rc=0, stdout=""):
        calls = []

        def runner(argv, **kwargs):
            calls.append((argv, kwargs))
            return subprocess.CompletedProcess(argv, rc, stdout, "")
        return p.EosCliTransport(container="clab-x-R2", runner=runner), calls

    def test_read_flash_returns_the_file_text(self):
        transport, calls = self.transport(stdout="hostname R2\n")
        self.assertEqual(transport.read_flash("/mnt/flash/startup-config"), "hostname R2\n")
        self.assertEqual(calls[0][0][-2:], ["cat", "/mnt/flash/startup-config"])

    def test_read_flash_rejects_invalid_paths_and_reports_absent_files(self):
        transport, _ = self.transport(rc=1)
        with self.assertRaises(p.PilotError):
            transport.read_flash("/etc/shadow")
        self.assertIsNone(transport.read_flash("/mnt/flash/nmas-x.cfg"))

    def test_put_flash_writes_a_new_file_through_stdin_only(self):
        transport, calls = self.transport()
        self.assertTrue(transport.put_flash("nmas-reconcile-startup-1.cfg", "hostname R2\n"))
        argv, kwargs = calls[0]
        self.assertEqual(kwargs["input"], "hostname R2\n")
        self.assertNotIn("hostname", " ".join(argv))
        self.assertIn("noclobber", argv[-1])

    def test_put_flash_rejects_invalid_names_and_reports_refused_writes(self):
        transport, _ = self.transport(rc=1)
        with self.assertRaises(p.PilotError):
            transport.put_flash("../startup-config", "x")
        self.assertFalse(transport.put_flash("nmas-exists.cfg", "x"))
