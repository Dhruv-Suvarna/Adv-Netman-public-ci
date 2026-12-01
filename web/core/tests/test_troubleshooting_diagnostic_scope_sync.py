"""Root-side diagnostic-worker scope tooling (deploy/sandbox): diagnostic_scope_sync.py and the overlay's prune/sync.

Pure-function tests with nft / ip / systemd / filesystem side effects mocked: no root, no namespace, no unit is touched."""

from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import tempfile
from unittest import mock

from django.test import SimpleTestCase

from core.services.test_governance.constants import REPO_ROOT


def _load(name):
    spec = importlib.util.spec_from_file_location(f"nmas_sandbox_{name.removesuffix('.py')}", REPO_ROOT / "deploy" / "sandbox" / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sync = _load("diagnostic_scope_sync.py")
overlay = _load("diagnostic_target_overlay.py")

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
AUTH = {"authorization_id": "OWNER-TEST-AUTH-0001", "expires_at": "2026-12-31T00:00:00Z", "granted_by": "owner", "note": "test"}
BASE = {"activation_id": "CHG-BASE-0001", "config_digest": "a" * 64, "targets": {"192.168.200.2"}}
POLICY = {"targets": [{"address": "192.168.200.1", "port": 22}]}


def scope(targets, refs, devices=None):
    return {"schema": sync.SCOPE_SCHEMA, "devices": devices or [], "targets": targets, "credential_refs": refs}


class DiagnosticScopeSyncTests(SimpleTestCase):
    def test_check_scope_returns_sorted_targets_and_identity_keys(self):
        wanted = sync.check_scope(scope(["192.168.200.10", "192.168.200.2"], ["runtime://device-credentials/r2-nmas-diag"]))
        self.assertEqual(wanted, {"targets": ["192.168.200.2", "192.168.200.10"], "keys": ["r2-nmas-diag"]})

    def test_check_scope_refuses_a_non_diagnostic_identity(self):
        with self.assertRaises(sync.Refused):
            sync.check_scope(scope(["192.168.200.2"], ["runtime://device-credentials/nmas-demo-r6-svc"]))

    def test_check_scope_refuses_a_non_unicast_target(self):
        with self.assertRaises(sync.Refused):
            sync.check_scope(scope(["127.0.0.1"], []))

    def test_overlay_policy_returns_only_targets_beyond_the_base(self):
        policy = sync.overlay_policy({"targets": ["192.168.200.1", "192.168.200.2", "10.254.251.2"]}, BASE, AUTH)
        self.assertEqual([t["address"] for t in policy["targets"]], ["192.168.200.1", "10.254.251.2"])
        self.assertEqual((policy["authorization_id"], policy["expires_at"], policy["base_config_digest"]),
                         (AUTH["authorization_id"], AUTH["expires_at"], "a" * 64))

    def test_overlay_policy_refuses_more_than_sixteen_targets(self):
        many = [f"10.0.0.{i}" for i in range(1, 18)]
        with self.assertRaises(sync.Refused):
            sync.overlay_policy({"targets": many}, BASE, AUTH)

    def test_dropin_text_returns_exact_host_allows(self):
        text = sync.dropin_text({"targets": ["192.168.200.1", "192.168.200.2"]}, AUTH)
        allows = [l for l in text.splitlines() if l.startswith("IPAddressAllow=")]
        self.assertEqual(allows, ["IPAddressAllow=", "IPAddressAllow=192.168.200.1/32", "IPAddressAllow=192.168.200.2/32"])
        self.assertIn(f"BindReadOnlyPaths={sync.STORE_COPY}:", text)

    def test_dropin_text_rejects_subnets_and_unlisted_addresses(self):
        text = sync.dropin_text({"targets": ["192.168.200.1"]}, AUTH)
        allows = [l.split("=", 1)[1] for l in text.splitlines() if l.startswith("IPAddressAllow=") and l != "IPAddressAllow="]
        self.assertEqual(allows, ["192.168.200.1/32"])
        self.assertNotIn("any", allows)

    def test_store_copy_returns_only_the_referenced_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "monitoring" / "runtime" / "device-credentials"
            store.mkdir(parents=True)
            entry = {"current": {"value": "v", "version": "1"}, "pending": None}
            (store / "store.json").write_text(json.dumps({"schema_version": 1, "secrets": {"r1-nmas-diag": entry, "ceos-admin": entry}}))
            with mock.patch.object(sync, "DEPLOY", Path(tmp)):
                copy = json.loads(sync.store_copy(["r1-nmas-diag"]))
                self.assertEqual(copy, {"schema_version": 1, "secrets": {"r1-nmas-diag": entry}})
                with self.assertRaises(sync.Refused):
                    sync.store_copy(["r9-nmas-diag"])

    def test_authorization_returns_the_unexpired_grant(self):
        with mock.patch.object(sync, "_root_json", return_value=dict(AUTH)):
            self.assertEqual(sync.authorization(NOW)["authorization_id"], AUTH["authorization_id"])

    def test_authorization_refuses_an_expired_grant(self):
        expired = {**AUTH, "expires_at": (NOW - timedelta(seconds=1)).isoformat()}
        with mock.patch.object(sync, "_root_json", return_value=expired):
            with self.assertRaises(sync.Refused):
                sync.authorization(NOW)

    def test_run_plan_returns_the_changes_and_writes_nothing(self):
        document = scope(["192.168.200.1", "192.168.200.2"], ["runtime://device-credentials/r1-nmas-diag"],
                         devices=[{"device": "R1", "eligible": True}, {"device": "R8", "eligible": False, "reason": "NO_APPROVED_MANAGEMENT_PATH"}])
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(sync, "authorization", return_value=AUTH), mock.patch.object(sync, "base", return_value=BASE), \
                mock.patch.object(sync, "store_copy", return_value=b"{}"), mock.patch.object(sync, "OVERLAY", Path(tmp) / "o.json"), \
                mock.patch.object(sync, "DROPIN", Path(tmp) / "d.conf"), mock.patch.object(sync, "STORE_COPY", Path(tmp) / "s.json"), \
                mock.patch.object(sync, "_write") as write, mock.patch("subprocess.run") as run:
            report = sync.run(False, scope=document, now=NOW)
        write.assert_not_called()
        run.assert_not_called()
        self.assertEqual((report["excluded"], report["applied"], report["dropin_changed"]),
                         ({"R8": "NO_APPROVED_MANAGEMENT_PATH"}, False, True))



class SyncInputTests(SimpleTestCase):
    def env_file(self, text):
        handle = tempfile.NamedTemporaryFile("w", suffix=".env", delete=False, encoding="utf-8")
        with handle:
            handle.write(text)
        self.addCleanup(Path(handle.name).unlink)
        return Path(handle.name)

    def test_env_values_returns_keys_and_unquoted_values(self):
        path = self.env_file('ACTIVATION_ID="CHG-BASE-0001"\nTARGETS=tcp:192.168.200.2:22 tcp:192.168.200.3:22\n')
        self.assertEqual(sync.env_values(path), {"ACTIVATION_ID": "CHG-BASE-0001", "TARGETS": "tcp:192.168.200.2:22 tcp:192.168.200.3:22"})

    def test_env_values_never_returns_comments_or_lines_without_a_key(self):
        path = self.env_file("# ACTIVATION_ID=commented\n\njust words\n")
        self.assertEqual(sync.env_values(path), {})

    def test_base_returns_the_active_namespace_targets(self):
        values = {"ACTIVATION_ID": "CHG-BASE-0001", "TARGETS": "tcp:192.168.200.2:22 tcp:192.168.200.3:22"}
        state = {"status": "active", "activation_id": "CHG-BASE-0001", "config_digest": "b" * 64}
        with mock.patch.object(sync, "env_values", return_value=values), mock.patch.object(sync, "_root_json", return_value=state):
            self.assertEqual(sync.base(), {"activation_id": "CHG-BASE-0001", "config_digest": "b" * 64,
                                           "targets": {"192.168.200.2", "192.168.200.3"}})

    def test_render_scope_returns_the_command_json_run_as_the_web_user(self):
        doc = scope(["192.168.200.1"], ["runtime://device-credentials/r1-nmas-diag"])
        done = mock.Mock(returncode=0, stdout="warning line\n" + json.dumps(doc) + "\n")
        with mock.patch.object(sync, "env_values", return_value={"DJANGO_SETTINGS_MODULE": "x"}), \
                mock.patch.object(sync.pwd, "getpwnam", return_value=mock.Mock(pw_dir="/home/student")), \
                mock.patch.object(sync.subprocess, "run", return_value=done) as run:
            self.assertEqual(sync.render_scope(), doc)
        argv = run.call_args.args[0]
        self.assertEqual((argv[:4], argv[-1]), (["runuser", "-u", sync.WEB_USER, "--"], "nmas_ts_diagnostic_scope"))
        self.assertEqual(run.call_args.kwargs["env"]["DJANGO_SETTINGS_MODULE"], "x")

    def test_render_scope_refuses_a_failed_command(self):
        with mock.patch.object(sync, "env_values", return_value={}), \
                mock.patch.object(sync.pwd, "getpwnam", return_value=mock.Mock(pw_dir="/home/student")), \
                mock.patch.object(sync.subprocess, "run", return_value=mock.Mock(returncode=1, stdout="")):
            with self.assertRaises(sync.Refused):
                sync.render_scope()


class OverlayPruneTests(SimpleTestCase):
    def patched(self, elements, routes):
        return (mock.patch.object(overlay, "_base", return_value=({}, "10.255.250.1")),
                mock.patch.object(overlay, "_base_targets", return_value={"192.168.200.2:22"}),
                mock.patch.object(overlay, "_elements", return_value=set(elements)),
                mock.patch.object(overlay, "_ns_elements", return_value=set(elements)),
                mock.patch.object(overlay, "_routes", return_value=set(routes)),
                mock.patch.object(overlay, "_run"))

    def test_prune_returns_and_removes_targets_beyond_base_and_policy(self):
        cms = self.patched({"192.168.200.1:22", "192.168.200.2:22", "192.168.200.9:22"}, {"192.168.200.1", "192.168.200.2", "192.168.200.9"})
        with cms[0], cms[1], cms[2], cms[3], cms[4], cms[5] as run:
            result = overlay.prune(POLICY, "d" * 64)
        self.assertEqual(result, {"status": "pruned", "removed": ["192.168.200.9"]})
        deleted = [c.args for c in run.call_args_list]
        self.assertTrue(any("delete" in a and "192.168.200.9 . 22" in a for a in deleted))
        self.assertTrue(any("route" in a and "del" in a and "192.168.200.9/32" in a for a in deleted))
        self.assertFalse(any("192.168.200.1 . 22" in a or "192.168.200.2 . 22" in a for a in deleted))

    def test_prune_is_empty_when_already_exact(self):
        cms = self.patched({"192.168.200.1:22", "192.168.200.2:22"}, {"192.168.200.1", "192.168.200.2"})
        with cms[0], cms[1], cms[2], cms[3], cms[4], cms[5] as run:
            self.assertEqual(overlay.prune(POLICY, "d" * 64)["removed"], [])
        run.assert_not_called()

    def test_sync_returns_apply_result_with_removed(self):
        with mock.patch.object(overlay, "prune", return_value={"status": "pruned", "removed": ["192.168.200.9"]}), \
                mock.patch.object(overlay, "apply", return_value={"status": "active", "overlay_id": "X", "targets": 1}):
            self.assertEqual(overlay.sync(POLICY, "d" * 64), {"status": "active", "overlay_id": "X", "targets": 1, "removed": ["192.168.200.9"]})



class SandboxEntryPointTests(SimpleTestCase):
    def test_main_returns_zero_and_prints_the_plan(self):
        import io
        from contextlib import redirect_stdout

        out = io.StringIO()
        with mock.patch.object(sync, "run", return_value={"applied": False, "targets": []}) as run, redirect_stdout(out):
            self.assertEqual(sync.main(["plan"]), 0)
        run.assert_called_once_with(False)
        self.assertEqual(json.loads(out.getvalue()), {"applied": False, "targets": []})

    def test_main_refuses_an_unknown_action(self):
        with self.assertRaises(SystemExit):
            sync.main(["delete-everything"])

    def test_prune_refuses_an_inactive_base_namespace(self):
        with mock.patch.object(overlay, "_base", side_effect=overlay.Refused("overlay is not bound to the active base namespace")), \
                mock.patch.object(overlay, "_run") as run:
            with self.assertRaises(overlay.Refused):
                overlay.prune(POLICY, "d" * 64)
        run.assert_not_called()

    def test_sync_refuses_when_apply_is_refused(self):
        with mock.patch.object(overlay, "prune", return_value={"status": "pruned", "removed": []}), \
                mock.patch.object(overlay, "apply", side_effect=overlay.Refused("diagnostic nft target sets differ")):
            with self.assertRaises(overlay.Refused):
                overlay.sync(POLICY, "d" * 64)

    def test_run_refuses_an_expired_authorization_and_changes_nothing(self):
        with mock.patch.object(sync, "authorization", side_effect=sync.Refused("diagnostic scope authorization is expired")), \
                mock.patch.object(sync, "render_scope") as render, mock.patch.object(sync, "_write") as write:
            with self.assertRaises(sync.Refused):
                sync.run(True, now=NOW)
        render.assert_not_called()
        write.assert_not_called()
