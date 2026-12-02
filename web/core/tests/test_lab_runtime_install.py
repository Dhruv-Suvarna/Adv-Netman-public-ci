"""Versioned Lab 8 host runtime (mgmt-vrf-ensure + demo telemetry) and its installer.

Production ran ``nmas-mgmt-vrf-ensure`` from a change-backup directory and ``nmas-demo-telemetry`` from the deployment checkout
(its base unit from a decommission worktree).  ``deploy/scripts/install_lab_runtime.sh`` installs exactly the runtime files of one
commit, content-addressed (MANIFEST sha256), read-only, behind an atomically flipped ``current`` link, and repoints only those two
units with drop-ins.  ``mgmt_vrf_ensure`` keeps the CHG-029 behaviour: verify, re-apply only what is missing, honour the flag file.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from unittest import mock

from django.conf import settings
from django.test import SimpleTestCase

REPO = Path(settings.REPO_ROOT)
INSTALLER = REPO / "deploy" / "scripts" / "install_lab_runtime.sh"
FILES = ("labs/r4-r6-r7-demo/management_vrf.py", "labs/r4-r6-r7-demo/mgmt_vrf_ensure.py", "labs/r4-r6-r7-demo/collect_lab8_telemetry.py",
         "labs/lab-hosts/lab_hosts_ensure.py", "labs/lab-hosts/hosts.json")


def _ensure():
    spec = importlib.util.spec_from_file_location("mgmt_vrf_ensure", REPO / "labs" / "r4-r6-r7-demo" / "mgmt_vrf_ensure.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HOST_OK = json.dumps([{"host_route": True}])
R4_OK = json.dumps([{"device": "R4", "subinterface": True, "return_route": True, "r7_route": True, "policy_rule": True, "master": "MGMT",
                     "main_table_has_mgmt_prefix": False}])
R4_BROKEN = json.dumps([{"device": "R4", "subinterface": False, "master": "MGMT", "main_table_has_mgmt_prefix": False}])


class EnsureTests(SimpleTestCase):
    def setUp(self):
        self.ensure = _ensure()

    def tool(self, answers):
        """Fake management_vrf.py: ``answers[(action, target)]`` -> stdout (a list is consumed in order)."""
        calls = []

        def fake(cmd, **_kw):
            action, target = cmd[2], cmd[3]
            calls.append((action, target))
            value = answers[(action, target)]
            out = value.pop(0) if isinstance(value, list) else value
            return subprocess.CompletedProcess(cmd, 0, out, "")
        return fake, calls

    def run_main(self, answers, *, eth4=True):
        fake, calls = self.tool(answers)
        ready = subprocess.CompletedProcess([], 0 if eth4 else 1, "", "")
        with mock.patch.object(self.ensure.subprocess, "run", side_effect=lambda cmd, **kw: ready if cmd[0] == "docker" else fake(cmd, **kw)), \
                mock.patch.object(self.ensure.os.path, "exists", return_value=False), contextlib.redirect_stdout(io.StringIO()) as out:
            code = self.ensure.main()
        return code, calls, out.getvalue()

    def test_main_returns_ok_without_applying_when_everything_is_converged(self):
        code, calls, out = self.run_main({("verify", "host"): HOST_OK, ("verify", "R4"): R4_OK})
        self.assertEqual((code, [c for c in calls if c[0] == "apply"]), (0, []))
        self.assertIn('"R4": "OK"', out)

    def test_main_reapplies_only_the_missing_part(self):
        code, calls, out = self.run_main({("verify", "host"): HOST_OK, ("verify", "R4"): [R4_BROKEN, R4_OK], ("apply", "R4"): "{}"})
        self.assertEqual((code, [c for c in calls if c[0] == "apply"]), (0, [("apply", "R4")]))
        self.assertIn("REAPPLIED_OK", out)

    def test_main_never_applies_r4_without_its_eth4_and_fails(self):
        code, calls, out = self.run_main({("verify", "host"): HOST_OK, ("verify", "R4"): R4_BROKEN}, eth4=False)
        self.assertEqual((code, [c for c in calls if c[0] == "apply"]), (1, []))
        self.assertIn("R4_ETH4_ABSENT_NOT_APPLIED", out)

    def test_main_with_the_disabled_flag_does_nothing(self):
        with mock.patch.object(self.ensure.os.path, "exists", return_value=True), \
                mock.patch.object(self.ensure.subprocess, "run") as run, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.ensure.main(), 0)
        run.assert_not_called()

    def test_verify_returns_facts_and_refuses_unparseable_output(self):
        fake, _calls = self.tool({("verify", "host"): "not json", ("verify", "R4"): R4_OK})
        with mock.patch.object(self.ensure.subprocess, "run", side_effect=fake):
            self.assertEqual(self.ensure.verify("host"), (False, {"rc": 0, "parse": "failed"}))
            self.assertTrue(self.ensure.verify("R4")[0])

    def test_run_invokes_the_management_vrf_tool_next_to_it(self):
        done = subprocess.CompletedProcess([], 3, "out", "")
        with mock.patch.object(self.ensure.subprocess, "run", return_value=done) as run:
            self.assertEqual(self.ensure.run("verify", "host"), (3, "out"))
        self.assertEqual(Path(run.call_args.args[0][1]), REPO / "labs" / "r4-r6-r7-demo" / "management_vrf.py")

    def test_r4_ready_returns_whether_eth4_exists(self):
        for code, want in ((0, True), (1, False)):
            with mock.patch.object(self.ensure.subprocess, "run", return_value=subprocess.CompletedProcess([], code)):
                self.assertIs(self.ensure.r4_ready(), want)


class InstallerRenderTests(SimpleTestCase):
    def setUp(self):
        if shutil.which("git") is None or subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True,
                                                         check=False).returncode:
            self.skipTest("installer stages from git; no repository here")
        self.commit = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(self.cleanup)

    def cleanup(self):
        for path, dirs, _files in os.walk(self.tmp):
            for name in [path, *(os.path.join(path, d) for d in dirs)]:
                os.chmod(name, 0o755)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def render(self, *extra):
        return subprocess.run(["bash", str(INSTALLER), "--ref", self.commit, "--web-root", "/srv/nmas/web", "--venv", "/srv/venv",
                               "--render-only", self.tmp, *extra], capture_output=True, text=True, check=False)

    def test_render_stages_a_content_addressed_read_only_release_and_both_dropins(self):
        result = self.render()
        self.assertEqual(result.returncode, 0, result.stderr)
        release = Path(self.tmp) / "releases" / self.commit
        self.assertEqual(Path(os.readlink(Path(self.tmp) / "current")), release)
        manifest = json.loads((release / "MANIFEST.json").read_text())
        self.assertEqual((manifest["commit"], sorted(manifest["files"])), (self.commit, sorted(FILES)))
        for name, digest in manifest["files"].items():
            self.assertEqual(hashlib.sha256((release / name).read_bytes()).hexdigest(), digest)
            self.assertEqual(hashlib.sha256((REPO / name).read_bytes()).hexdigest(), digest)   # == the committed file (clean tree)
        self.assertFalse(os.access(release / FILES[1], os.W_OK))
        self.assert_sealed(release)

    def assert_sealed(self, release):
        """Every directory 0555 and every file a+r, a-w: the units run as a non-root user (CHG-034: a 0500 root failed both)."""
        for path, dirs, files in os.walk(release):
            for name in [path, *(os.path.join(path, d) for d in dirs)]:
                self.assertEqual(os.stat(name).st_mode & 0o777, 0o555, name)
            for name in files:
                mode = os.stat(os.path.join(path, name)).st_mode & 0o777
                self.assertEqual((mode & 0o444, mode & 0o222), (0o444, 0), name)

    def test_render_reseals_an_existing_release_whose_root_is_owner_only(self):
        self.assertEqual(self.render().returncode, 0)
        release = Path(self.tmp) / "releases" / self.commit
        os.chmod(release, 0o500)                                                     # the mode CHG-034 first installed
        self.assertEqual(self.render().returncode, 0)
        self.assert_sealed(release)
        ensure = (Path(self.tmp) / "systemd" / "nmas-mgmt-vrf-ensure.service.d" / "zz-lab-runtime.conf").read_text()
        self.assertIn(f"ExecStart=\nExecStart=/usr/bin/python3 {self.tmp}/current/labs/r4-r6-r7-demo/mgmt_vrf_ensure.py", ensure)
        telemetry = (Path(self.tmp) / "systemd" / "nmas-demo-telemetry.service.d" / "zz-lab-runtime.conf").read_text()
        self.assertIn("Environment=NMAS_WEB_ROOT=/srv/nmas/web", telemetry)
        self.assertIn(f"ExecStart=/srv/venv/bin/python {self.tmp}/current/labs/r4-r6-r7-demo/collect_lab8_telemetry.py", telemetry)
        hosts = (Path(self.tmp) / "systemd" / "nmas-lab-hosts-ensure.service").read_text()
        self.assertIn(f"ExecStart=/usr/bin/python3 {self.tmp}/current/labs/lab-hosts/lab_hosts_ensure.py", hosts)
        self.assertIn("User=student", hosts)
        self.assertIn("ConditionPathExists=!/etc/nmas/lab-hosts-ensure.disabled", hosts)
        timer = (Path(self.tmp) / "systemd" / "nmas-lab-hosts-ensure.timer").read_text()
        self.assertIn("OnUnitInactiveSec=60s", timer)

    def test_render_is_idempotent_and_refuses_an_unknown_commit(self):
        self.assertEqual(self.render().returncode, 0)
        self.assertEqual(self.render().returncode, 0)                                     # same release: reused, not restaged
        self.assertEqual(len(list((Path(self.tmp) / "releases").iterdir())), 1)
        bad = subprocess.run(["bash", str(INSTALLER), "--ref", "0" * 40, "--web-root", "/srv/nmas/web", "--render-only", self.tmp],
                             capture_output=True, text=True, check=False)
        self.assertNotEqual(bad.returncode, 0)

    def test_install_without_root_or_arguments_is_refused(self):
        missing = subprocess.run(["bash", str(INSTALLER), "--render-only", self.tmp], capture_output=True, text=True, check=False)
        self.assertNotEqual(missing.returncode, 0)
        if os.geteuid() != 0:
            live = subprocess.run(["bash", str(INSTALLER), "--ref", self.commit, "--web-root", str(REPO / "web")],
                                  capture_output=True, text=True, check=False)
            self.assertIn("run with sudo", live.stderr)


class EnsureDirectCases(SimpleTestCase):
    """Single-polarity direct cases for mgmt_vrf_ensure.run / verify (test-governance)."""

    def test_run_reports_the_failed_exit_code_of_the_tool(self):
        ensure = _ensure()
        with mock.patch.object(ensure.subprocess, "run", return_value=subprocess.CompletedProcess([], 2, "", "boom")):
            self.assertEqual(ensure.run("apply", "R4"), (2, ""))

    def test_verify_refuses_malformed_tool_output(self):
        ensure = _ensure()
        with mock.patch.object(ensure.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "<html>", "")):
            self.assertEqual(ensure.verify("R4"), (False, {"rc": 1, "parse": "failed"}))
