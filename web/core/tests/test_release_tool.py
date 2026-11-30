"""``scripts/release/nmas_release.py``: runtime lineage, staged import verification, sustained readiness and automatic rollback.

The import tests build a miniature runtime (a Django settings module and a ``core`` package) and scan it with this interpreter --
the CHG-031 failure (a ``discovery.py`` that imports ``ztp.lease`` installed into a runtime without ``lease.py``) reproduced."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase

_SPEC = importlib.util.spec_from_file_location("nmas_release", Path(settings.REPO_ROOT) / "scripts" / "release" / "nmas_release.py")
R = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(R)


class FakeSystem:
    """Runs file commands for real (without sudo / ownership changes) and answers systemctl from a scripted service table."""

    def __init__(self, states=None):
        self.states = states or {}
        self.calls = []

    def __call__(self, argv, check=True, **kwargs):
        argv = list(argv)
        self.calls.append(argv)
        if argv[:2] == ["sudo", "-n"]:
            argv = argv[2:]
        if argv[0] == "systemctl":
            if argv[1] == "show":
                state = self.states.get(argv[2], [{"active": True, "pid": "100", "restarts": "0"}])
                current = state.pop(0) if len(state) > 1 else state[0]
                out = f"ActiveState={'active' if current['active'] else 'failed'}\nMainPID={current['pid']}\nNRestarts={current['restarts']}\n"
                return subprocess.CompletedProcess(argv, 0, out, "")
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[0] == "chown":
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[0] == "install":
            argv = [a for i, a in enumerate(argv) if a not in ("-o", "-g") and argv[i - 1] not in ("-o", "-g")]
        return subprocess.run(argv, check=check, capture_output=True, text=True, **kwargs)  # noqa: S603 - test argv lists


def runtime_tree(root: Path, *, with_lease: bool):
    """A miniature NMAS runtime: Django settings + core.urls + core.services.ztp (+ lease.py when ``with_lease``)."""
    files = {"web/config/__init__.py": "", "web/config/settings.py": "SECRET_KEY = 'x'\nINSTALLED_APPS = []\nUSE_TZ = True\n",
             "web/core/__init__.py": "", "web/core/urls.py": "urlpatterns = []\n", "web/core/services/__init__.py": "",
             "web/core/services/ztp/__init__.py": "", "web/core/services/ztp/discovery.py": "from . import policy\n",
             "web/core/services/ztp/policy.py": "VALUE = 1\n", "web/core/management/__init__.py": "",
             "web/core/management/commands/__init__.py": ""}
    if with_lease:                     # the web lineage: lease.py exists and discovery imports it
        files["web/core/services/ztp/lease.py"] = "WINDOW = 1\n"
        files["web/core/services/ztp/discovery.py"] = "from . import lease, policy\n"
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)


class Workspace(SimpleTestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="nmas-release-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.web, self.opt, self.src = self.tmp / "web-rt", self.tmp / "opt-rt", self.tmp / "src"
        runtime_tree(self.web, with_lease=True)
        runtime_tree(self.opt, with_lease=False)
        self.src.mkdir()
        (self.src / "discovery.py").write_text("from . import lease, policy\nRE_KEYED = True\n")
        (self.src / "discovery_opt.py").write_text("from . import policy\nRE_KEYED = True\n")
        (self.src / "policy.py").write_text("VALUE = 2\n")

    def runtimes(self, **web):
        python = sys.executable
        return {"web": {"root": str(self.web), "python": python, "settings": "config.settings", "owner": "student", "services": ["svc-web"], **web},
                "opt": {"root": str(self.opt), "python": python, "settings": "config.settings", "owner": "student", "services": ["svc-worker"]}}

    def spec(self, targets, **web):
        return {"change": "CHG-TEST", "runtimes": self.runtimes(**web), "targets": targets}

    def built(self, targets, **web):
        return R.build(self.spec(targets, **web), self.tmp / "release")


class LineageTests(Workspace):
    def test_build_refuses_a_shared_source_for_divergent_runtimes(self):
        with self.assertRaises(R.ReleaseError) as raised:
            self.built([{"rel": "web/core/services/ztp/discovery.py", "source": str(self.src / "discovery.py")}])
        self.assertEqual(raised.exception.code, "LINEAGE_REFUSED")
        self.assertEqual([p["code"] for p in raised.exception.detail], ["RUNTIME_LINEAGE_DIVERGENT"])
        self.assertFalse((self.tmp / "release").exists())

    def test_build_accepts_runtime_specific_sources_and_records_each_lineage(self):
        manifest = self.built([{"rel": "web/core/services/ztp/discovery.py",
                                "sources": {"web": str(self.src / "discovery.py"), "opt": str(self.src / "discovery_opt.py")}},
                               {"rel": "web/core/services/ztp/policy.py", "source": str(self.src / "policy.py")}])
        rows = {(r["runtime"], r["rel"].rsplit("/", 1)[1]): r for r in manifest["targets"]}
        self.assertFalse(rows[("opt", "discovery.py")]["shared"])
        self.assertTrue(rows[("web", "policy.py")]["shared"])
        self.assertNotEqual(rows[("web", "discovery.py")]["source_sha256"], rows[("opt", "discovery.py")]["source_sha256"])
        self.assertEqual(rows[("opt", "discovery.py")]["pre_sha256"], R.sha256_file(self.opt / "web/core/services/ztp/discovery.py"))
        sums = (self.tmp / "release" / "SHA256SUMS").read_text().splitlines()
        self.assertEqual(len(sums), 4)

    def test_build_refuses_a_missing_source_or_an_escaping_path(self):
        with self.assertRaises(R.ReleaseError) as raised:
            self.built([{"rel": "web/core/x.py", "sources": {"web": str(self.src / "nope.py")}}])
        self.assertEqual(raised.exception.detail[0]["code"], "SOURCE_MISSING")
        with self.assertRaises(R.ReleaseError) as escaped:
            self.built([{"rel": "../etc/passwd", "sources": {"web": str(self.src / "policy.py")}}])
        self.assertEqual(escaped.exception.code, "TARGET_PATH_INVALID")

    def test_load_release_rejects_a_tampered_staged_file(self):
        self.built([{"rel": "web/core/services/ztp/policy.py", "sources": {"web": str(self.src / "policy.py")}}])
        (self.tmp / "release" / "files" / "web" / "web/core/services/ztp/policy.py").write_text("VALUE = 666\n")
        with self.assertRaises(R.ReleaseError) as raised:
            R.load_release(self.tmp / "release")
        self.assertEqual(raised.exception.code, "RELEASE_TAMPERED")


def copy_stager(root, into, runner=None):
    del runner
    shutil.copytree(root, into)


class ImportVerificationTests(Workspace):
    def test_verify_imports_refuses_the_chg031_lease_import_into_opt(self):
        self.built([{"rel": "web/core/services/ztp/discovery.py", "sources": {"opt": str(self.src / "discovery.py")}}])
        with self.assertRaises(R.ReleaseError) as raised:
            R.verify_imports(self.tmp / "release", stager=copy_stager)
        self.assertEqual(raised.exception.code, "IMPORT_REGRESSION")
        failures = raised.exception.detail["new_failures"]["opt"]
        self.assertIn("core.services.ztp.discovery", failures)
        self.assertIn("lease", failures["core.services.ztp.discovery"])

    def test_verify_imports_passes_runtime_compatible_sources(self):
        self.built([{"rel": "web/core/services/ztp/discovery.py",
                     "sources": {"web": str(self.src / "discovery.py"), "opt": str(self.src / "discovery_opt.py")}}])
        report = R.verify_imports(self.tmp / "release", stager=copy_stager)
        self.assertEqual((report["web"]["new_failures"], report["opt"]["new_failures"]), ({}, {}))


class ReadinessTests(SimpleTestCase):
    def clock(self):
        ticks = iter(range(0, 1000, 10))
        return lambda: next(ticks)

    def test_readiness_passes_a_service_stable_for_the_settle_window(self):
        fake = FakeSystem({"svc": [{"active": True, "pid": "42", "restarts": "0"}]})
        ok, detail = R.readiness(["svc"], settle=30, interval=0, runner=fake, clock=self.clock(), sleep=lambda _s: None)
        self.assertTrue(ok)
        self.assertGreaterEqual(detail["samples"], 3)

    def test_readiness_fails_a_crash_looping_service_that_is_active_at_first(self):
        fake = FakeSystem({"svc": [{"active": True, "pid": "42", "restarts": "0"}, {"active": True, "pid": "42", "restarts": "0"},
                                   {"active": True, "pid": "57", "restarts": "1"}]})
        ok, detail = R.readiness(["svc"], settle=60, interval=0, runner=fake, clock=self.clock(), sleep=lambda _s: None)
        self.assertFalse(ok)
        self.assertEqual((detail["service"], detail["now"]["restarts"]), ("svc", "1"))


class DeployTests(Workspace):
    def release(self):
        self.built([{"rel": "web/core/services/ztp/policy.py", "source": str(self.src / "policy.py"), "runtimes": ["web"]},
                    {"rel": "web/core/services/ztp/new_module.py", "sources": {"opt": str(self.src / "policy.py")}, "activates": False}])
        return self.tmp / "release"

    def test_deploy_installs_restarts_only_activating_runtimes_and_records_hashes(self):
        fake = FakeSystem()
        report = R.deploy(self.release(), self.tmp / "backups", settle=0, interval=0, runner=fake)
        self.assertEqual(report["outcome"], "DEPLOYED")
        self.assertEqual((self.web / "web/core/services/ztp/policy.py").read_text(), "VALUE = 2\n")
        self.assertEqual(report["runtimes"]["web"]["restarted"], ["svc-web"])
        self.assertEqual(report["runtimes"]["opt"]["restarted"], [])                 # activates: false -- no restart
        self.assertTrue((self.tmp / "backups" / "web__web__core__services__ztp__policy.py").exists())

    def test_deploy_rolls_back_a_runtime_whose_service_fails_readiness(self):
        def ready(services, **_kw):
            return (False, {"service": services[0]}) if not hasattr(ready, "seen") and not setattr(ready, "seen", 1) else (True, {})
        with self.assertRaises(R.ReleaseError) as raised:
            R.deploy(self.release(), self.tmp / "backups", settle=0, interval=0, runner=FakeSystem(), ready=ready)
        report = raised.exception.detail
        self.assertEqual((raised.exception.code, report["outcome"]), ("DEPLOY_ROLLED_BACK", "ROLLED_BACK"))
        self.assertEqual(report["runtimes"]["web"]["failure"]["code"], "ACTIVATION_FAILED")
        self.assertEqual((self.web / "web/core/services/ztp/policy.py").read_text(), "VALUE = 1\n")        # restored
        self.assertTrue(report["runtimes"]["web"]["ready_after_rollback"][0])

    def test_deploy_refuses_drift_before_touching_anything(self):
        release = self.release()
        (self.web / "web/core/services/ztp/policy.py").write_text("VALUE = 'drifted'\n")
        with self.assertRaises(R.ReleaseError) as raised:
            R.deploy(release, self.tmp / "backups", settle=0, interval=0, runner=FakeSystem())
        self.assertEqual(raised.exception.code, "DRIFT")
        self.assertFalse((self.tmp / "backups").exists())

    def test_rollback_returns_each_runtime_to_its_backed_up_files(self):
        release = self.release()
        R.deploy(release, self.tmp / "backups", settle=0, interval=0, runner=FakeSystem())
        report = R.rollback(release, self.tmp / "backups", settle=0, interval=0, runner=FakeSystem(),
                            ready=lambda services, **_kw: (True, {"services": services}))
        self.assertEqual((self.web / "web/core/services/ztp/policy.py").read_text(), "VALUE = 1\n")
        self.assertFalse((self.opt / "web/core/services/ztp/new_module.py").exists())
        self.assertEqual(sorted(report), ["opt", "web"])

    def test_rollback_refuses_a_tampered_release(self):
        release = self.release()
        (release / "files" / "web" / "web/core/services/ztp/policy.py").write_text("VALUE = 666\n")
        with self.assertRaises(R.ReleaseError) as raised:
            R.rollback(release, self.tmp / "backups", settle=0, interval=0, runner=FakeSystem())
        self.assertEqual(raised.exception.code, "RELEASE_TAMPERED")

    def test_main_refuses_a_divergent_shared_source_with_exit_code_3(self):
        spec = self.tmp / "spec.json"
        spec.write_text(json.dumps(self.spec([{"rel": "web/core/services/ztp/discovery.py", "source": str(self.src / "discovery.py")}])))
        self.assertEqual(R.main(["build", "--spec", str(spec), "--out", str(self.tmp / "rel2")]), 3)

    def test_main_builds_a_release_and_returns_0(self):
        spec = self.tmp / "spec.json"
        spec.write_text(json.dumps(self.spec([{"rel": "web/core/services/ztp/policy.py", "sources": {"web": str(self.src / "policy.py")}}])))
        self.assertEqual(R.main(["build", "--spec", str(spec), "--out", str(self.tmp / "rel3")]), 0)
        self.assertTrue((self.tmp / "rel3" / "manifest.json").is_file())


class DirectSymbolTests(Workspace):
    def test_release_exception_carries_its_code_and_detail(self):
        error = R.ReleaseError("DRIFT", {"rel": "x"})
        self.assertEqual((error.code, error.detail, str(error)), ("DRIFT", {"rel": "x"}, "DRIFT"))

    def test_release_error_without_detail_defaults_to_none(self):
        self.assertIsNone(R.ReleaseError("DRIFT").detail)

    def test_sha256_file_returns_the_hex_digest(self):
        self.assertEqual(R.sha256_file(self.src / "policy.py"), __import__("hashlib").sha256(b"VALUE = 2\n").hexdigest())

    def test_sha256_file_marks_a_missing_file_absent(self):
        self.assertEqual(R.sha256_file(self.src / "nope.py"), R.ABSENT)

    def test_plan_targets_returns_one_row_per_runtime_for_a_shared_source(self):
        rows = R.plan_targets(self.spec([{"rel": "web/core/services/ztp/policy.py", "source": str(self.src / "policy.py")}]))
        self.assertEqual(sorted((r["runtime"], r["shared"], r["activates"]) for r in rows), [("opt", True, True), ("web", True, True)])

    def test_plan_targets_refuses_an_unknown_runtime(self):
        with self.assertRaises(R.ReleaseError) as raised:
            R.plan_targets(self.spec([{"rel": "web/core/x.py", "sources": {"elsewhere": str(self.src / "policy.py")}}]))
        self.assertEqual(raised.exception.code, "RUNTIME_UNKNOWN")

    def test_lineage_problems_returns_an_empty_list_for_identical_runtime_files(self):
        rows = R.plan_targets(self.spec([{"rel": "web/core/services/ztp/policy.py", "source": str(self.src / "policy.py")}]))
        self.assertEqual(R.lineage_problems(rows), [])

    def test_lineage_problems_refuses_a_shared_source_over_divergent_files(self):
        rows = R.plan_targets(self.spec([{"rel": "web/core/services/ztp/discovery.py", "source": str(self.src / "discovery.py")}]))
        self.assertEqual([p["code"] for p in R.lineage_problems(rows)], ["RUNTIME_LINEAGE_DIVERGENT"])

    def test_load_release_returns_the_verified_manifest(self):
        self.built([{"rel": "web/core/services/ztp/policy.py", "sources": {"web": str(self.src / "policy.py")}}])
        manifest = R.load_release(self.tmp / "release")
        self.assertEqual([r["rel"] for r in manifest["targets"]], ["web/core/services/ztp/policy.py"])

    def test_import_scan_returns_the_failing_modules_of_a_runtime(self):
        (self.opt / "web/core/services/ztp/discovery.py").write_text("from . import lease\n")
        failures = R.import_scan(self.opt, self.runtimes()["opt"])
        self.assertIn("core.services.ztp.discovery", failures)

    def test_import_scan_raises_when_the_scan_produces_no_report(self):
        def silent(argv, check=True, **_kw):
            return subprocess.CompletedProcess(argv, 1, "", "Traceback: settings broken")
        with self.assertRaises(R.ReleaseError) as raised:
            R.import_scan(self.opt, self.runtimes()["opt"], runner=silent)
        self.assertEqual(raised.exception.code, "IMPORT_SCAN_FAILED")

    def test_service_state_returns_active_pid_and_restarts(self):
        fake = FakeSystem({"svc": [{"active": True, "pid": "42", "restarts": "0"}]})
        self.assertEqual(R.service_state("svc", runner=fake), {"active": True, "pid": "42", "restarts": "0"})

    def test_service_state_reports_a_failed_unit_as_not_active(self):
        fake = FakeSystem({"svc": [{"active": False, "pid": "0", "restarts": "3"}]})
        self.assertFalse(R.service_state("svc", runner=fake)["active"])
