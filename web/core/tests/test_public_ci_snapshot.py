"""Sanitized public-CI snapshot builder and fail-closed verifier."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import yaml
from django.test import SimpleTestCase

from core.services.test_governance.cases import POSITIVE, case


REPO_ROOT = Path(__file__).resolve().parents[3]
BUILD = REPO_ROOT / "scripts" / "ci" / "build_public_ci_snapshot.py"
VERIFY = REPO_ROOT / "scripts" / "ci" / "verify_public_ci_snapshot.py"
GITLEAKS_RANGE = REPO_ROOT / "scripts" / "ci" / "run_gitleaks_range.py"
TRACKED_SCAN = REPO_ROOT / "scripts" / "ci" / "scan_tracked_secrets.py"


def load_script(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BUILD_MODULE = load_script("nmas_build_public_ci", BUILD)
VERIFY_MODULE = load_script("nmas_verify_public_ci", VERIFY)
GITLEAKS_MODULE = load_script("nmas_run_gitleaks_range", GITLEAKS_RANGE)
SCAN_MODULE = load_script("nmas_scan_tracked_secrets", TRACKED_SCAN)
ZERO = "0" * 40
# Integration tests use the CI-pinned Gitleaks when it is available locally.
REAL_GITLEAKS = os.environ.get("NMAS_GITLEAKS_BIN") or shutil.which("gitleaks")


def fake_gitleaks(root: Path) -> Path:
    """A scanner stub that reports FAKE_GITLEAKS_COMMITS scanned commits and exits with FAKE_GITLEAKS_EXIT."""
    path = root / "fake-gitleaks"
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import os, sys\n"
        "count = os.environ.get('FAKE_GITLEAKS_COMMITS')\n"
        "if 'git' in sys.argv[1:] and count is not None:\n"
        "    print(f'1:00AM INF {count} commits scanned.', file=sys.stderr)\n"
        "sys.exit(int(os.environ.get('FAKE_GITLEAKS_EXIT', '0')))\n"
    )
    path.chmod(0o755)
    return path


class PublicCiSnapshotTests(SimpleTestCase):
    def fixture(self, root: Path) -> tuple[Path, str]:
        source = root / "source"
        source.mkdir()
        subprocess.run(["git", "init", "-b", "main", str(source)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(source), "config", "user.name", "Fixture"], check=True)
        subprocess.run(["git", "-C", str(source), "config", "user.email", "fixture@invalid.example"], check=True)
        (source / "scripts" / "ci").mkdir(parents=True)
        (source / "scripts" / "ci" / "scan_tracked_secrets.py").write_text("print('safe')\n")
        (source / "safe.py").write_text("print('safe')\n")
        (source / "address_report.csv").write_text("generated\n")
        (source / "logs").mkdir()
        (source / "logs" / "device.log").write_text("generated runtime evidence\n")
        subprocess.run(["git", "-C", str(source), "add", "--all"], check=True)
        subprocess.run(["git", "-C", str(source), "commit", "-m", "fixture"], check=True, capture_output=True)
        revision = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
        return source, revision

    def test_builder_creates_one_root_commit_and_exact_verified_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, revision = self.fixture(root)
            output = root / "public"
            built = subprocess.run([
                sys.executable, str(BUILD), "--source", str(source),
                "--revision", revision, "--output", str(output),
            ], text=True, capture_output=True)
            self.assertEqual(built.returncode, 0, built.stderr)
            data = json.loads((output / "PUBLIC_CI_SNAPSHOT.json").read_text())
            self.assertEqual(data["source_revision"], revision)
            self.assertEqual(len(data["excluded_tracked_files"]), 2)
            self.assertFalse((output / "address_report.csv").exists())
            self.assertFalse((output / "logs" / "device.log").exists())
            self.assertEqual(
                subprocess.check_output(["git", "-C", str(output), "rev-list", "--all", "--count"], text=True).strip(),
                "1",
            )
            verified = subprocess.run([
                sys.executable, str(VERIFY), "--root", str(output),
            ], text=True, capture_output=True)
            self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)

    def test_verifier_fails_closed_without_echoing_tampered_content(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, revision = self.fixture(root)
            output = root / "public"
            subprocess.run([
                sys.executable, str(BUILD), "--source", str(source),
                "--revision", revision, "--output", str(output),
            ], check=True, capture_output=True)
            sentinel = "TEST_ONLY_TAMPERED_CONTENT"
            (output / "safe.py").write_text(sentinel)
            failed = subprocess.run([
                sys.executable, str(VERIFY), "--root", str(output),
            ], text=True, capture_output=True)
            self.assertNotEqual(failed.returncode, 0)
            self.assertNotIn(sentinel, failed.stdout + failed.stderr)

    def test_initial_push_scans_root_commit_without_requiring_a_parent(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, revision = self.fixture(root)
            event = root / "push.json"
            event.write_text(json.dumps({"before": "0" * 40, "after": revision}))
            self.assertEqual(GITLEAKS_MODULE.event_range(event, source), revision)

    def test_existing_branch_push_scans_only_new_commit_range(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, before = self.fixture(root)
            (source / "safe.py").write_text("print('still safe')\n")
            subprocess.run(["git", "-C", str(source), "commit", "-am", "second"], check=True, capture_output=True)
            after = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
            event = root / "push.json"
            event.write_text(json.dumps({"before": before, "after": after}))
            self.assertEqual(GITLEAKS_MODULE.event_range(event, source), f"{before}..{after}")

    def test_forced_update_scans_the_full_ancestry_instead_of_an_empty_range(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, first = self.fixture(root)
            subprocess.run(["git", "-C", str(source), "commit", "--amend", "-qm", "rewritten"], check=True, capture_output=True)
            after = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
            event = root / "push.json"
            event.write_text(json.dumps({"before": first, "after": after}))
            self.assertEqual(GITLEAKS_MODULE.event_range(event, source), after)
            event.write_text(json.dumps({"before": "1" * 40, "after": after}))
            self.assertEqual(GITLEAKS_MODULE.event_range(event, source), after)
            self.assertEqual(GITLEAKS_MODULE.range_commit_count(source, after), 1)

    def test_unresolvable_range_fails_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, revision = self.fixture(root)
            for counter in (GITLEAKS_MODULE.range_commit_count, GITLEAKS_MODULE.scannable_commit_count):
                with self.assertRaises(SystemExit):
                    counter(source, f"{'1' * 40}..{revision}")

    def test_builder_primitives_fail_closed_and_build_from_tracked_blobs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, revision = self.fixture(root)
            self.assertEqual(BUILD_MODULE.run(source, "rev-parse", "HEAD", text=True).strip(), revision)
            with self.assertRaises(subprocess.CalledProcessError):
                BUILD_MODULE.run(root / "missing", "rev-parse", "HEAD")
            self.assertEqual(BUILD_MODULE.safe_path("safe.py").as_posix(), "safe.py")
            with self.assertRaises(RuntimeError):
                BUILD_MODULE.safe_path("../unsafe")
            self.assertTrue(BUILD_MODULE.is_excluded("logs/device.log"))
            with self.assertRaises(TypeError):
                BUILD_MODULE.is_excluded(None)
            self.assertEqual(len(BUILD_MODULE.digest(b"safe")), 64)
            with self.assertRaises(TypeError):
                BUILD_MODULE.digest(None)
            self.assertEqual(len(BUILD_MODULE.canonical_digest({"safe": True})), 64)
            with self.assertRaises(TypeError):
                BUILD_MODULE.canonical_digest({"unsafe"})
            self.assertTrue(BUILD_MODULE.entries(source, revision))
            (source / "unsafe-link").symlink_to("safe.py")
            subprocess.run(["git", "-C", str(source), "add", "unsafe-link"], check=True)
            subprocess.run(["git", "-C", str(source), "commit", "-m", "symlink"], check=True, capture_output=True)
            with self.assertRaises(RuntimeError):
                BUILD_MODULE.entries(source, "HEAD")
            copied = root / "copied"
            BUILD_MODULE.write_blob(copied, "safe/file.py", "100644", b"safe\n")
            self.assertEqual((copied / "safe" / "file.py").read_bytes(), b"safe\n")
            with self.assertRaises(RuntimeError):
                BUILD_MODULE.write_blob(copied, "../unsafe", "100644", b"unsafe")
            output = root / "snapshot"
            manifest = BUILD_MODULE.build(source, revision, output)
            self.assertEqual(manifest["source_revision"], revision)
            with self.assertRaises(RuntimeError):
                BUILD_MODULE.build(source, revision, output)

    def test_builder_initialization_and_cli_are_bounded(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, revision = self.fixture(root)
            output = root / "manual"
            output.mkdir()
            (output / "safe.py").write_text("print('safe')\n")
            manifest = {
                "source_tree_oid": subprocess.check_output(
                    ["git", "-C", str(source), "rev-parse", f"{revision}^{{tree}}"], text=True,
                ).strip(),
                "source_manifest_sha256": "0" * 64,
            }
            commit = BUILD_MODULE.initialize_git(output, source, revision, manifest)
            self.assertEqual(len(commit), 40)
            with self.assertRaises(subprocess.CalledProcessError):
                BUILD_MODULE.initialize_git(output, source, revision, manifest)
            cli_output = root / "cli"
            with mock.patch.object(sys, "argv", [
                "build_public_ci_snapshot.py", "--source", str(source),
                "--revision", revision, "--output", str(cli_output),
            ]):
                self.assertEqual(BUILD_MODULE.main(), 0)

    def test_builder_primitives_accept_safe_inputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, revision = self.fixture(root)
            self.assertEqual(BUILD_MODULE.run(source, "rev-parse", "HEAD", text=True).strip(), revision)
            self.assertEqual(BUILD_MODULE.safe_path("safe.py").as_posix(), "safe.py")
            self.assertTrue(BUILD_MODULE.is_excluded("logs/device.log"))
            self.assertEqual(len(BUILD_MODULE.digest(b"safe")), 64)
            self.assertEqual(len(BUILD_MODULE.canonical_digest({"safe": True})), 64)
            self.assertTrue(BUILD_MODULE.entries(source, revision))
            copied = root / "copied"
            BUILD_MODULE.write_blob(copied, "safe/file.py", "100644", b"safe\n")
            self.assertEqual((copied / "safe" / "file.py").read_bytes(), b"safe\n")

    def test_verifier_primitives_accept_exact_records_and_reject_tampering(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, revision = self.fixture(root)
            output = root / "snapshot"
            BUILD_MODULE.build(source, revision, output)
            data = json.loads((output / "PUBLIC_CI_SNAPSHOT.json").read_text())
            self.assertEqual(len(VERIFY_MODULE.digest(output / "safe.py")), 64)
            with self.assertRaises(OSError):
                VERIFY_MODULE.digest(output / "missing")
            self.assertEqual(len(VERIFY_MODULE.canonical_digest({"safe": True})), 64)
            with self.assertRaises(TypeError):
                VERIFY_MODULE.canonical_digest({"unsafe"})
            self.assertEqual(VERIFY_MODULE.safe_path(output, "safe.py"), output / "safe.py")
            with self.assertRaises(RuntimeError):
                VERIFY_MODULE.safe_path(output, "../unsafe")
            self.assertIn("safe.py", VERIFY_MODULE.tracked(output))
            with self.assertRaises(subprocess.CalledProcessError):
                VERIFY_MODULE.tracked(root / "missing")
            record = next(item for item in data["source_files"] if item["path"] == "safe.py")
            VERIFY_MODULE.verify_record(output, record)
            with self.assertRaises(RuntimeError):
                VERIFY_MODULE.verify_record(output, {**record, "sha256": "0" * 64})
            self.assertEqual(VERIFY_MODULE.verify(output, output / "PUBLIC_CI_SNAPSHOT.json")["source_revision"], revision)
            with mock.patch.object(sys, "argv", ["verify_public_ci_snapshot.py", "--root", str(output)]):
                self.assertEqual(VERIFY_MODULE.main(), 0)
            (output / "safe.py").write_text("tampered\n")
            with self.assertRaises(RuntimeError):
                VERIFY_MODULE.verify(output, output / "PUBLIC_CI_SNAPSHOT.json")

    def test_tracked_scanner_and_range_helpers_fail_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, revision = self.fixture(root)
            self.assertIn("safe.py", SCAN_MODULE.tracked_paths(source))
            with self.assertRaises(subprocess.CalledProcessError):
                SCAN_MODULE.tracked_paths(root / "missing")
            self.assertEqual(SCAN_MODULE.scan_text("safe.py", "print('safe')"), [])
            with self.assertRaises(AttributeError):
                SCAN_MODULE.scan_text("unsafe.py", None)
            findings, counts = SCAN_MODULE.scan(source)
            self.assertEqual((findings, counts["tracked"]), ([], 4))
            with self.assertRaises(subprocess.CalledProcessError):
                SCAN_MODULE.scan(root / "missing")
            with mock.patch.object(sys, "argv", ["scan_tracked_secrets.py", "--repo", str(source)]):
                self.assertEqual(SCAN_MODULE.main(), 0)
            self.assertEqual(GITLEAKS_MODULE.checked_sha(revision, "head"), revision)
            with self.assertRaises(SystemExit):
                GITLEAKS_MODULE.checked_sha("not-a-commit", "head")
            bad_event = root / "bad-event.json"
            bad_event.write_text(json.dumps({"before": "bad", "after": revision}))
            with self.assertRaises(SystemExit):
                GITLEAKS_MODULE.event_range(bad_event, source)
            # A scanner that exits 0 without reporting the expected commit count is not a passing scan.
            with mock.patch.object(sys, "argv", [
                "run_gitleaks_range.py", "--gitleaks", "/bin/true", "--repo", str(source),
            ]):
                self.assertEqual(GITLEAKS_MODULE.main(), 1)

    def test_tracked_scanner_and_range_helpers_accept_safe_inputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, revision = self.fixture(root)
            self.assertIn("safe.py", SCAN_MODULE.tracked_paths(source))
            self.assertEqual(SCAN_MODULE.scan_text("safe.py", "print('safe')"), [])
            findings, counts = SCAN_MODULE.scan(source)
            self.assertEqual((findings, counts["tracked"]), ([], 4))
            with mock.patch.object(sys, "argv", ["scan_tracked_secrets.py", "--repo", str(source)]):
                self.assertEqual(SCAN_MODULE.main(), 0)
            self.assertEqual(GITLEAKS_MODULE.checked_sha(revision, "head"), revision)
            scanner = fake_gitleaks(root)
            with mock.patch.dict(os.environ, {"FAKE_GITLEAKS_COMMITS": "1"}), mock.patch.object(sys, "argv", [
                "run_gitleaks_range.py", "--gitleaks", str(scanner), "--repo", str(source),
            ]):
                self.assertEqual(GITLEAKS_MODULE.main(), 0)

    @case(
        "CFG:.github/workflows/secret-scanning.yml:LOAD:POSITIVE",
        target=".github/workflows/secret-scanning.yml",
        polarity=POSITIVE,
        condition="the tracked secret-scanning workflow",
        expected="read-only permissions, pinned checkout, and local redacted scanners",
    )
    @case(
        "CFG:.pre-commit-config.yaml:LOAD:POSITIVE",
        target=".pre-commit-config.yaml",
        polarity=POSITIVE,
        condition="the tracked local secret-scanning hook configuration",
        expected="only fixed repository-local scanner commands are configured",
    )
    def test_security_workflow_and_local_hooks_are_least_privilege(self):
        workflow = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "secret-scanning.yml").read_text())
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        steps = workflow["jobs"]["scan"]["steps"]
        checkout = next(step for step in steps if str(step.get("uses", "")).startswith("actions/checkout@"))
        self.assertFalse(checkout["with"]["persist-credentials"])
        self.assertTrue(all("@" not in step.get("uses", "") or len(step["uses"].rsplit("@", 1)[1].split()[0]) == 40 for step in steps))
        hooks = yaml.safe_load((REPO_ROOT / ".pre-commit-config.yaml").read_text())
        entries = {hook["id"]: hook["entry"] for repo in hooks["repos"] for hook in repo["hooks"]}
        self.assertEqual(entries, {
            "nmas-new-commit-gitleaks": "python scripts/ci/run_gitleaks_range.py",
            "nmas-tracked-secret-scan": "python scripts/ci/scan_tracked_secrets.py",
        })


class GitleaksHistoryRangeTests(SimpleTestCase):
    """Every event either scans a verified nonempty history range or fails; a deletion is reported, never passed."""

    @staticmethod
    def git(repo: Path, *args: str) -> str:
        return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()

    def commit(self, repo: Path, message: str, files: dict[str, str | bytes | None] | None = None) -> str:
        for name, content in (files or {}).items():
            path = repo / name
            if content is None:
                subprocess.run(["git", "-C", str(repo), "rm", "-q", str(path.relative_to(repo))], check=True)
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content if isinstance(content, bytes) else content.encode())
        subprocess.run(["git", "-C", str(repo), "add", "--all"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-qm", message, "--allow-empty"], check=True)
        return self.git(repo, "rev-parse", "HEAD")

    def event(self, root: Path, payload: dict) -> Path:
        path = root / "event.json"
        path.write_text(json.dumps(payload))
        return path

    def run_main(self, source: Path, scanner: Path, event: Path | None = None, **env: str) -> tuple[int, str]:
        argv = ["run_gitleaks_range.py", "--gitleaks", str(scanner), "--repo", str(source)]
        if event is not None:
            argv += ["--event", str(event)]
        output = io.StringIO()
        with mock.patch.dict(os.environ, env), mock.patch.object(sys, "argv", argv), redirect_stdout(output):
            code = GITLEAKS_MODULE.main()
        return code, output.getvalue()

    def test_identical_and_empty_ranges_widen_to_a_verified_full_ancestry(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, first = PublicCiSnapshotTests.fixture(self, root)
            second = self.commit(source, "second", {"safe.py": "print('second')\n"})
            for payload in ({"before": second, "after": second},
                            {"pull_request": {"base": {"sha": second}, "head": {"sha": second}}},
                            {"pull_request": {"base": {"sha": second}, "head": {"sha": first}}}):
                head = payload.get("after") or payload["pull_request"]["head"]["sha"]
                self.assertEqual(GITLEAKS_MODULE.range_commit_count(source, f"{head}..{head}"), 0)
                selected = GITLEAKS_MODULE.event_range(self.event(root, payload), source)
                self.assertEqual(selected, head)
                self.assertGreater(GITLEAKS_MODULE.scannable_commit_count(source, selected), 0)

    def test_ranges_without_scannable_commits_widen_or_are_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, _ = PublicCiSnapshotTests.fixture(self, root)
            empty = self.commit(source, "empty")
            binary = self.commit(source, "binary", {"blob.bin": b"\x00\x01\x02"})
            deletion = self.commit(source, "deletion", {"safe.py": None})
            for after in (empty, binary, deletion):
                self.assertEqual(GITLEAKS_MODULE.scannable_commit_count(source, f"{after}^..{after}"), 0)
                event = self.event(root, {"before": self.git(source, "rev-parse", f"{after}^"), "after": after})
                self.assertEqual(GITLEAKS_MODULE.event_range(event, source), after)
            self.assertEqual(GITLEAKS_MODULE.scannable_commit_count(source, deletion), 1)
            barren = root / "barren"
            subprocess.run(["git", "init", "-q", "-b", "main", str(barren)], check=True)
            subprocess.run(["git", "-C", str(barren), "config", "user.name", "Fixture"], check=True)
            subprocess.run(["git", "-C", str(barren), "config", "user.email", "fixture@invalid.example"], check=True)
            only = self.commit(barren, "binary only", {"image.bin": b"\x00\xff"})
            with self.assertRaisesRegex(SystemExit, "refusing an empty history scan"):
                GITLEAKS_MODULE.event_range(self.event(root, {"before": ZERO, "after": only}), barren)
            with self.assertRaisesRegex(SystemExit, "refusing an empty history scan"):
                GITLEAKS_MODULE.event_range(None, barren)

    def test_invalid_or_missing_destination_commits_fail(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, revision = PublicCiSnapshotTests.fixture(self, root)
            absent = "1" * 40
            for payload, pattern in (
                ({"before": ZERO, "after": "not-a-sha"}, "Invalid push after"),
                ({"before": revision, "after": absent}, "not in this clone"),
                ({"pull_request": {"base": {"sha": revision}, "head": {"sha": absent}}}, "not in this clone"),
                ({"pull_request": {"base": {"sha": revision}, "head": {}}}, "Invalid pull-request head"),
                ({"pull_request": {"base": {}, "head": {"sha": revision}}}, "Invalid pull-request base"),
                ({"ref": "refs/heads/main", "inputs": {}}, "Invalid push after"),
            ):
                with self.subTest(payload=payload), mock.patch.dict(os.environ, {"GITHUB_SHA": ""}):
                    with self.assertRaisesRegex(SystemExit, pattern):
                        GITLEAKS_MODULE.event_range(self.event(root, payload), source)

    def test_missing_previous_commits_scan_the_full_ancestry(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, first = PublicCiSnapshotTests.fixture(self, root)
            second = self.commit(source, "second", {"safe.py": "print('second')\n"})
            absent = "1" * 40
            self.assertEqual(GITLEAKS_MODULE.event_range(self.event(root, {"before": absent, "after": second}), source), second)
            self.assertEqual(GITLEAKS_MODULE.event_range(
                self.event(root, {"pull_request": {"base": {"sha": absent}, "head": {"sha": second}}}), source), second)
            self.assertEqual(GITLEAKS_MODULE.event_range(
                self.event(root, {"pull_request": {"base": {"sha": first}, "head": {"sha": second}}}), source), f"{first}..{second}")
            with mock.patch.dict(os.environ, {"GITHUB_SHA": second}):
                dispatch = GITLEAKS_MODULE.event_range(self.event(root, {"ref": "refs/heads/main", "inputs": {}}), source)
            self.assertEqual(dispatch, second)
            self.assertEqual(GITLEAKS_MODULE.range_commit_count(source, dispatch), 2)

    def test_single_commit_repository_scans_its_root_commit(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, revision = PublicCiSnapshotTests.fixture(self, root)
            self.assertEqual(GITLEAKS_MODULE.event_range(None, source), revision)
            self.assertEqual(GITLEAKS_MODULE.event_range(self.event(root, {"before": ZERO, "after": revision}), source), revision)
            self.assertEqual(GITLEAKS_MODULE.scannable_commit_count(source, revision), 1)

    def test_branch_deletion_is_reported_as_no_history_scan(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, revision = PublicCiSnapshotTests.fixture(self, root)
            event = self.event(root, {"before": revision, "after": ZERO, "deleted": True})
            self.assertIsNone(GITLEAKS_MODULE.event_range(event, source))
            code, output = self.run_main(source, fake_gitleaks(root), event)
            self.assertEqual(code, 0)
            self.assertIn("history scan: NOT RUN", output)
            self.assertNotIn("commits scanned", output)
            code, _ = self.run_main(source, fake_gitleaks(root), event, FAKE_GITLEAKS_EXIT="1")
            self.assertEqual(code, 1)
            for payload in ({"before": revision, "after": revision, "deleted": True}, {"before": revision, "after": ZERO}):
                with self.subTest(payload=payload), self.assertRaisesRegex(SystemExit, "Inconsistent push event"):
                    GITLEAKS_MODULE.event_range(self.event(root, payload), source)

    def test_scanner_results_and_failures_propagate(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, _ = PublicCiSnapshotTests.fixture(self, root)
            scanner = fake_gitleaks(root)
            self.assertEqual(self.run_main(source, scanner, FAKE_GITLEAKS_COMMITS="1")[0], 0)
            for env, why in (({"FAKE_GITLEAKS_COMMITS": "1", "FAKE_GITLEAKS_EXIT": "1"}, "leaks found"),
                             ({"FAKE_GITLEAKS_COMMITS": "1", "FAKE_GITLEAKS_EXIT": "2"}, "scanner error"),
                             ({"FAKE_GITLEAKS_COMMITS": "0"}, "empty scan"),
                             ({"FAKE_GITLEAKS_COMMITS": "2"}, "count differs"),
                             ({}, "no count reported")):
                with self.subTest(why=why):
                    code, output = self.run_main(source, scanner, **env)
                    self.assertEqual(code, 1)
                    if "EXIT" not in str(env):
                        self.assertIn("history scan INVALID", output)
            with self.assertRaisesRegex(SystemExit, "could not be executed"):
                self.run_main(source, root / "missing-gitleaks")

    @unittest.skipUnless(REAL_GITLEAKS, "set NMAS_GITLEAKS_BIN to the CI-pinned Gitleaks to run the integration tests")
    def test_real_gitleaks_scans_the_selected_history_and_finds_a_removed_secret(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, first = PublicCiSnapshotTests.fixture(self, root)
            clean = self.commit(source, "clean", {"safe.py": "print('clean')\n"})
            scanner = Path(REAL_GITLEAKS)
            for payload in ({"before": clean, "after": clean}, {"before": first, "after": clean}, {"before": ZERO, "after": clean}):
                with self.subTest(payload=payload):
                    code, output = self.run_main(source, scanner, self.event(root, payload))
                    self.assertEqual(code, 0, output)
                    expected = GITLEAKS_MODULE.scannable_commit_count(source, GITLEAKS_MODULE.event_range(
                        self.event(root, payload), source))
                    self.assertGreater(expected, 0)
            # A token-shaped value generated at run time (never stored in the repository), committed then deleted:
            # only a history scan can see it, so a passing empty scan would hide it.
            token = "ghp_" + "".join("abcdefghijklmnopqrstuvwxyzABCDEFGHIJ0123456789"[(7 * i + 3) % 46] for i in range(36))
            leaked = self.commit(source, "leak", {"config/token.txt": f"github_token = {token}\n"})
            removed = self.commit(source, "remove", {"config/token.txt": None})
            for payload in ({"before": removed, "after": removed}, {"before": leaked, "after": removed},
                            {"before": "1" * 40, "after": removed}, {"before": clean, "after": removed}):
                with self.subTest(payload=payload):
                    code, output = self.run_main(source, scanner, self.event(root, payload))
                    selected = GITLEAKS_MODULE.event_range(self.event(root, payload), source)
                    reaches_leak = GITLEAKS_MODULE.is_ancestor(source, leaked, removed) and (
                        ".." not in selected or not GITLEAKS_MODULE.is_ancestor(source, leaked, selected.split("..")[0]))
                    self.assertEqual(code, 1 if reaches_leak else 0, output)
                    self.assertNotIn(token, output)


SNAPSHOT_GIT = ["-c", "user.name=NMAS Public CI Snapshot", "-c", "user.email=nmas-public-ci@invalid.example"]


class PublicCiLinearHistoryTests(SimpleTestCase):
    """The mirror is an append-only chain: one root, single-parent snapshots, no imported history."""

    @staticmethod
    def git(repo: Path, *args: str) -> str:
        return subprocess.check_output(["git", "-C", str(repo), *args], text=True, stderr=subprocess.DEVNULL).strip()

    def chain(self, root: Path) -> tuple[Path, Path, Path, str]:
        source, first = PublicCiSnapshotTests.fixture(self, root)
        published = root / "published"
        BUILD_MODULE.build(source, first, published)
        (source / "safe.py").write_text("print('safe, revised')\n")
        subprocess.run(["git", "-C", str(source), "commit", "-qam", "revise"], check=True)
        second = self.git(source, "rev-parse", "HEAD")
        return source, published, root / "appended", second

    def test_appended_snapshot_is_a_single_parent_commit_on_the_published_root(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, published, appended, second = self.chain(Path(temporary))
            published_head = self.git(published, "rev-parse", "HEAD")
            self.assertEqual(BUILD_MODULE.parent_snapshot(published, published_head), published_head)
            manifest = BUILD_MODULE.build(source, second, appended, published, published_head)
            self.assertEqual(self.git(appended, "rev-parse", "HEAD^"), published_head)
            self.assertEqual(self.git(appended, "rev-list", "--count", "--all"), "2")
            self.assertEqual(self.git(appended, "remote"), "")
            self.assertEqual((manifest["mirror_root_commit"], manifest["mirror_parent_commit"]),
                             (published_head, published_head))
            self.assertEqual(VERIFY_MODULE.verify_history(appended, published_head),
                             [published_head, manifest["mirror_commit"]])
            self.assertEqual(BUILD_MODULE.verify_history(appended, published_head), published_head)
            VERIFY_MODULE.verify_commit(appended, manifest["mirror_commit"], published_head)
            self.assertEqual(VERIFY_MODULE.git(appended, "rev-parse", "HEAD").strip(), manifest["mirror_commit"])
            workflow = (appended / ".github" / "workflows" / "public-ci-integrity.yml").read_text()
            self.assertIn(f"--history --expected-root {published_head}", workflow)
            self.assertEqual(VERIFY_MODULE.verify(appended, appended / "PUBLIC_CI_SNAPSHOT.json")["source_revision"], second)
            with mock.patch.object(sys, "argv", ["verify_public_ci_snapshot.py", "--root", str(appended),
                                                 "--history", "--expected-root", published_head]):
                self.assertEqual(VERIFY_MODULE.main(), 0)
            with mock.patch.object(sys, "argv", [
                "build_public_ci_snapshot.py", "--source", str(source), "--revision", second,
                "--output", str(Path(temporary) / "cli"), "--parent-mirror", str(published),
                "--parent-commit", published_head,
            ]):
                self.assertEqual(BUILD_MODULE.main(), 0)

    def test_builder_refuses_an_unapproved_or_unverified_parent(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, published, appended, second = self.chain(Path(temporary))
            published_head = self.git(published, "rev-parse", "HEAD")
            with self.assertRaisesRegex(RuntimeError, "full commit ID"):
                BUILD_MODULE.parent_snapshot(published, published_head[:12])
            with self.assertRaisesRegex(RuntimeError, "not the approved parent"):
                BUILD_MODULE.parent_snapshot(published, "0" * 40)
            with self.assertRaisesRegex(RuntimeError, "given together"):
                BUILD_MODULE.build(source, second, appended, published, None)
            with self.assertRaisesRegex(RuntimeError, "history verification failed"):
                BUILD_MODULE.verify_history(published, "0" * 40)
            manifest = {"source_tree_oid": "0" * 40, "source_manifest_sha256": "0" * 64,
                        "mirror_parent_commit": "0" * 40}
            target = Path(temporary) / "mismatch"
            target.mkdir()
            (target / "safe.py").write_text("print('safe')\n")
            with self.assertRaisesRegex(RuntimeError, "does not match the approved parent"):
                BUILD_MODULE.initialize_git(target, source, second, manifest, published)
            self.assertFalse(appended.exists())

    def test_history_verifier_rejects_imported_merged_foreign_or_mislabelled_commits(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, published, _appended, second = self.chain(Path(temporary))
            head = self.git(published, "rev-parse", "HEAD")
            with self.assertRaisesRegex(RuntimeError, "published root"):
                VERIFY_MODULE.verify_history(published, "0" * 40)
            with self.assertRaises(subprocess.CalledProcessError):
                VERIFY_MODULE.git(Path(temporary) / "missing", "rev-parse", "HEAD")

            # A commit outside the chain on another ref.
            subprocess.run(["git", "-C", str(published), "fetch", "-q", str(source), "main:refs/heads/imported"], check=True)
            with self.assertRaisesRegex(RuntimeError, "outside the linear snapshot chain"):
                VERIFY_MODULE.verify_history(published)
            # The same imported source history merged in: second root plus a merge commit.
            subprocess.run(["git", *SNAPSHOT_GIT, "-C", str(published), "merge", "-q", "--no-edit", "-s", "ours",
                            "--allow-unrelated-histories", "imported"], check=True, capture_output=True)
            with self.assertRaisesRegex(RuntimeError, "strictly linear"):
                VERIFY_MODULE.verify_history(published)
            subprocess.run(["git", "-C", str(published), "reset", "-q", "--hard", head], check=True)
            subprocess.run(["git", "-C", str(published), "branch", "-q", "-D", "imported"], check=True)
            self.assertEqual(len(VERIFY_MODULE.verify_history(published, head)), 1)

            # A commit by any identity other than the snapshot builder.
            (published / "safe.py").write_text("print('hand edit')\n")
            subprocess.run(["git", "-c", "user.name=Someone", "-c", "user.email=someone@invalid.example",
                            "-C", str(published), "commit", "-qam", "hand edit"], check=True)
            with self.assertRaisesRegex(RuntimeError, "snapshot builder identity"):
                VERIFY_MODULE.verify_history(published)
            subprocess.run(["git", "-C", str(published), "reset", "-q", "--hard", head], check=True)

            # Snapshot identity but trailers that disagree with the commit's own manifest.
            body = self.git(published, "show", "-s", "--format=%B", head).replace(
                f"Source-Commit: {self.git(source, 'rev-parse', 'HEAD^')}", f"Source-Commit: {second}")
            subprocess.run(["git", *SNAPSHOT_GIT, "-C", str(published), "commit", "-q", "--allow-empty", "-m", body], check=True)
            with self.assertRaisesRegex(RuntimeError, "Source-Commit does not match"):
                VERIFY_MODULE.verify_history(published)
            with mock.patch.object(sys, "argv", ["verify_public_ci_snapshot.py", "--root", str(published), "--history"]), \
                    mock.patch("builtins.print"):
                self.assertEqual(VERIFY_MODULE.main(), 1)
            subprocess.run(["git", "-C", str(published), "reset", "-q", "--hard", head], check=True)

            # Snapshot identity and trailers, but a path the manifest does not list.
            (published / "unreviewed.py").write_text("print('unreviewed')\n")
            subprocess.run(["git", "-C", str(published), "add", "unreviewed.py"], check=True)
            body = self.git(published, "show", "-s", "--format=%B", head)
            subprocess.run(["git", *SNAPSHOT_GIT, "-C", str(published), "commit", "-q", "-m", body], check=True)
            with self.assertRaisesRegex(RuntimeError, "path set does not match"):
                VERIFY_MODULE.verify_commit(published, self.git(published, "rev-parse", "HEAD"), head)


DEV_GIT = ["-c", "user.name=Developer", "-c", "user.email=developer@invalid.example"]


class DevelopmentHistoryTests(SimpleTestCase):
    """After the import boundary, main takes ordinary linear commits; the sanitized import stays verifiable."""

    @staticmethod
    def git(repo: Path, *args: str) -> str:
        return subprocess.check_output(["git", "-C", str(repo), *args], text=True, stderr=subprocess.DEVNULL).strip()

    def repository(self, root: Path) -> tuple[Path, str, str]:
        """A published snapshot (the root is the import boundary) plus one ordinary development commit."""
        source, revision = PublicCiSnapshotTests.fixture(self, root)
        repo = root / "repository"
        BUILD_MODULE.build(source, revision, repo)
        boundary = self.git(repo, "rev-parse", "HEAD")
        (repo / "feature.py").write_text("print('reviewed feature')\n")
        subprocess.run(["git", "-C", str(repo), "add", "feature.py"], check=True)
        subprocess.run(["git", *DEV_GIT, "-C", str(repo), "commit", "-qm", "feature"], check=True)
        return repo, boundary, self.git(repo, "rev-parse", "HEAD")

    def test_development_history_tree_and_roots_accept_linear_reviewed_commits(self):
        with tempfile.TemporaryDirectory() as temporary:
            repo, boundary, head = self.repository(Path(temporary))
            self.assertEqual(VERIFY_MODULE.checked_rev(boundary), boundary)
            self.assertEqual(VERIFY_MODULE.checked_rev("HEAD"), "HEAD")
            self.assertEqual(VERIFY_MODULE.linear_chain(repo, "HEAD"), [boundary, head])
            self.assertIn("feature.py", VERIFY_MODULE.tree_entries(repo, head))
            self.assertGreater(VERIFY_MODULE.verify_snapshot_blobs(repo, boundary), 0)
            manifest_blob = self.git(repo, "rev-parse", f"{boundary}:PUBLIC_CI_SNAPSHOT.json")
            VERIFY_MODULE.verify_development_commit(repo, head, manifest_blob, {"address_report.csv"})
            self.assertEqual(VERIFY_MODULE.verify_development_history(repo, boundary, boundary), ([boundary, head], 0))
            self.assertEqual(VERIFY_MODULE.verify_development_history(repo, boundary, boundary, boundary), ([boundary], 0))
            self.assertEqual(VERIFY_MODULE.verify_roots(repo, boundary), [boundary])
            self.assertEqual(VERIFY_MODULE.verify_roots(repo, boundary, [head]), [boundary])
            self.assertGreater(VERIFY_MODULE.verify_tree_policy(repo, boundary), 0)
            # A feature branch outside main is allowed when it descends from the published root.
            subprocess.run(["git", "-C", str(repo), "branch", "-q", "feature-branch", head], check=True)
            self.assertEqual(VERIFY_MODULE.verify_roots(repo, boundary), [boundary])
            for argv in (
                ["--history", "--expected-root", boundary, "--import-boundary", boundary],
                ["--history", "--expected-root", boundary, "--import-boundary", boundary, "--rev", boundary],
                ["--roots", "--expected-root", boundary, "--all-refs"],
                ["--roots", "--expected-root", boundary, "--rev", head],
                ["--tree-policy", "--import-boundary", boundary],
            ):
                with mock.patch.object(sys, "argv", ["verify_public_ci_snapshot.py", "--root", str(repo), *argv]), \
                        mock.patch("builtins.print"):
                    self.assertEqual(VERIFY_MODULE.main(), 0, argv)

    def test_development_verifiers_reject_merges_foreign_roots_and_import_tampering(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repo, boundary, head = self.repository(root)
            manifest_blob = self.git(repo, "rev-parse", f"{boundary}:PUBLIC_CI_SNAPSHOT.json")
            for bad in ("--all", "abc123", "", "HEAD~1"):
                with self.assertRaisesRegex(RuntimeError, "full 40-character"):
                    VERIFY_MODULE.checked_rev(bad)
            with self.assertRaisesRegex(RuntimeError, "full commit IDs"):
                VERIFY_MODULE.verify_development_history(repo, boundary, "HEAD")
            with self.assertRaisesRegex(RuntimeError, "published root"):
                VERIFY_MODULE.verify_development_history(repo, "0" * 40, boundary)
            with self.assertRaisesRegex(RuntimeError, "import boundary"):
                VERIFY_MODULE.verify_development_history(repo, boundary, "1" * 40)
            with self.assertRaisesRegex(RuntimeError, "published root must"):
                VERIFY_MODULE.verify_roots(repo, "HEAD")
            with self.assertRaisesRegex(RuntimeError, "No revision"):
                VERIFY_MODULE.verify_roots(repo, boundary, [])
            with self.assertRaisesRegex(RuntimeError, "must be a full commit ID"):
                VERIFY_MODULE.verify_tree_policy(repo, "HEAD")
            with self.assertRaises(subprocess.CalledProcessError):
                VERIFY_MODULE.tree_entries(repo, "0" * 40)

            # Imported legacy history: a second root on another ref, then merged into main.
            source = root / "source"
            subprocess.run(["git", "-C", str(repo), "fetch", "-q", str(source), "main:refs/heads/imported"], check=True)
            with self.assertRaisesRegex(RuntimeError, "root other than the published root"):
                VERIFY_MODULE.verify_roots(repo, boundary)
            with self.assertRaisesRegex(RuntimeError, "root other than the published root"):
                VERIFY_MODULE.verify_roots(repo, boundary, ["HEAD", self.git(repo, "rev-parse", "imported")])
            subprocess.run(["git", *DEV_GIT, "-C", str(repo), "merge", "-q", "--no-edit", "-s", "ours",
                            "--allow-unrelated-histories", "imported"], check=True, capture_output=True)
            with self.assertRaisesRegex(RuntimeError, "strictly linear"):
                VERIFY_MODULE.linear_chain(repo, "HEAD")
            with self.assertRaisesRegex(RuntimeError, "strictly linear"):
                VERIFY_MODULE.verify_development_history(repo, boundary, boundary)
            subprocess.run(["git", "-C", str(repo), "reset", "-q", "--hard", head], check=True)
            subprocess.run(["git", "-C", str(repo), "branch", "-q", "-D", "imported"], check=True)

            # A development commit that edits the immutable import manifest.
            manifest = repo / "PUBLIC_CI_SNAPSHOT.json"
            original = manifest.read_bytes()
            manifest.write_bytes(original + b"\n")
            with self.assertRaisesRegex(RuntimeError, "immutable import manifest"):
                VERIFY_MODULE.verify_tree_policy(repo, boundary)
            subprocess.run(["git", *DEV_GIT, "-C", str(repo), "commit", "-qam", "edit manifest"], check=True)
            with self.assertRaisesRegex(RuntimeError, "immutable import manifest"):
                VERIFY_MODULE.verify_development_history(repo, boundary, boundary)
            subprocess.run(["git", "-C", str(repo), "reset", "-q", "--hard", head], check=True)

            # A development commit that brings back an excluded legacy path.
            (repo / "address_report.csv").write_text("generated\n")
            with self.assertRaisesRegex(RuntimeError, "Excluded legacy path"):
                VERIFY_MODULE.verify_tree_policy(repo, boundary)
            subprocess.run(["git", "-C", str(repo), "add", "address_report.csv"], check=True)
            subprocess.run(["git", *DEV_GIT, "-C", str(repo), "commit", "-qm", "excluded"], check=True)
            with self.assertRaisesRegex(RuntimeError, "excluded from the sanitized import"):
                VERIFY_MODULE.verify_development_commit(repo, "HEAD", manifest_blob, {"address_report.csv"})
            subprocess.run(["git", "-C", str(repo), "reset", "-q", "--hard", head], check=True)

            # A symlink.
            (repo / "link").symlink_to("feature.py")
            subprocess.run(["git", "-C", str(repo), "add", "link"], check=True)
            with self.assertRaisesRegex(RuntimeError, "special mode"):
                VERIFY_MODULE.verify_tree_policy(repo, boundary)
            subprocess.run(["git", *DEV_GIT, "-C", str(repo), "commit", "-qm", "link"], check=True)
            with self.assertRaisesRegex(RuntimeError, "special mode"):
                VERIFY_MODULE.verify_development_commit(repo, "HEAD", manifest_blob, set())
            subprocess.run(["git", "-C", str(repo), "reset", "-q", "--hard", head], check=True)

            # A tree that does not descend from the import boundary.
            orphan = root / "orphan"
            subprocess.run(["git", "init", "-q", "-b", "main", str(orphan)], check=True)
            (orphan / "PUBLIC_CI_SNAPSHOT.json").write_bytes(original)
            subprocess.run(["git", "-C", str(orphan), "add", "--all"], check=True)
            subprocess.run(["git", *DEV_GIT, "-C", str(orphan), "commit", "-qm", "orphan"], check=True)
            with self.assertRaisesRegex(RuntimeError, "does not descend"):
                VERIFY_MODULE.verify_tree_policy(orphan, boundary)

            # A snapshot-identity commit whose blob disagrees with its own manifest.
            (repo / "safe.py").write_text("print('tampered snapshot')\n")
            body = self.git(repo, "show", "-s", "--format=%B", boundary)
            subprocess.run(["git", *SNAPSHOT_GIT, "-C", str(repo), "commit", "-qam", body], check=True)
            with self.assertRaisesRegex(RuntimeError, "snapshot digest mismatch"):
                VERIFY_MODULE.verify_snapshot_blobs(repo, self.git(repo, "rev-parse", "HEAD"))

            with mock.patch.object(sys, "argv", ["verify_public_ci_snapshot.py", "--root", str(repo), "--history",
                                                 "--expected-root", boundary, "--import-boundary", boundary,
                                                 "--rev", boundary, "--rev", head]), mock.patch("builtins.print"):
                self.assertEqual(VERIFY_MODULE.main(), 1)
            with mock.patch.object(sys, "argv", ["verify_public_ci_snapshot.py", "--root", str(repo), "--roots",
                                                 "--expected-root", boundary, "--rev", "--all"]), \
                    mock.patch("builtins.print"), mock.patch("sys.stderr"):
                with self.assertRaises(SystemExit):
                    VERIFY_MODULE.main()

    @case(
        "CFG:.github/workflows/repository-integrity.yml:LOAD:POSITIVE",
        target=".github/workflows/repository-integrity.yml",
        polarity=POSITIVE,
        condition="the tracked repository-integrity workflow",
        expected="read-only permissions, pinned actions, linear-history, root, tree-policy and tracked secret checks",
    )
    def test_repository_integrity_workflow_is_least_privilege_and_complete(self):
        text = (REPO_ROOT / ".github" / "workflows" / "repository-integrity.yml").read_text()
        workflow = yaml.safe_load(text)
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        self.assertEqual(set(workflow[True]), {"pull_request", "push", "workflow_dispatch"})
        self.assertNotRegex(text, r"\$\{\{\s*secrets\.")
        self.assertNotIn("pull_request_target", text)
        steps = workflow["jobs"]["integrity"]["steps"]
        checkout = next(step for step in steps if str(step.get("uses", "")).startswith("actions/checkout@"))
        self.assertFalse(checkout["with"]["persist-credentials"])
        self.assertEqual(checkout["with"]["fetch-depth"], 0)
        self.assertTrue(all("uses" not in step or len(step["uses"].split("@", 1)[1].split()[0]) == 40 for step in steps))
        commands = "\n".join(step.get("run", "") for step in steps)
        for wanted in ("--history --expected-root \"$PUBLISHED_ROOT\" --import-boundary \"$IMPORT_BOUNDARY\"",
                       "--roots --expected-root \"$PUBLISHED_ROOT\" --all-refs",
                       "--roots --expected-root \"$PUBLISHED_ROOT\" --rev \"$HEAD_SHA\"",
                       "--tree-policy --import-boundary \"$IMPORT_BOUNDARY\"",
                       "scripts/ci/scan_tracked_secrets.py"):
            self.assertIn(wanted, commands)
        self.assertNotIn("github.event", commands)                                    # event values reach the shell only via env
        self.assertEqual(workflow["env"], {
            "PUBLISHED_ROOT": "e0e85e6fa13fd75f4015bf356364f6914085649f",
            "IMPORT_BOUNDARY": "321db58dec7890cad99e7e795f1dbe595dc950fa",
        })
