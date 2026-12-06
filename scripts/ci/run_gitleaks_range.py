#!/usr/bin/env python3
"""Run a redacted Gitleaks scan over the current tree and the commits an event introduces.

History-scan policy (a successful history scan always scanned at least one commit):

  local (no event)      HEAD^..HEAD, or HEAD alone for a root commit
  push                  before..after; a new branch, a forced update or a ``before`` absent from the clone
                        scans the full ancestry of ``after``
  pull_request          base..head; a base absent from the clone scans the full ancestry of head
  workflow_dispatch     the full ancestry of GITHUB_SHA
  branch deletion       no history scan (it introduces no commits); reported as such, never as a pass

A selected range with no commit Gitleaks can scan (``after == before``, a head already merged into its base,
or only deletions, binaries and merges) is widened to the full ancestry of the destination commit; a destination
whose ancestry has none is refused. The number of commits Gitleaks reports scanning must equal the number
expected from ``git log``, so an empty or truncated scan fails instead of passing.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
from pathlib import Path


SHA_RE = re.compile(r"[0-9a-f]{40}")
ZERO_SHA = "0" * 40
SCANNED_RE = re.compile(r"\bINF (\d+) commits scanned\.")


def checked_sha(value: object, label: str) -> str:
    if not isinstance(value, str) or not SHA_RE.fullmatch(value):
        raise SystemExit(f"Invalid {label} commit identifier in the GitHub event.")
    return value


def git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)


def commit_exists(repo: Path, sha: str) -> bool:
    return git(repo, "cat-file", "-e", f"{sha}^{{commit}}").returncode == 0


def require_commit(repo: Path, sha: str, label: str) -> str:
    if not commit_exists(repo, sha):
        raise SystemExit(f"The {label} commit {sha} is not in this clone; refusing to scan a substitute.")
    return sha


def is_ancestor(repo: Path, ancestor: str, descendant: str) -> bool:
    return git(repo, "merge-base", "--is-ancestor", ancestor, descendant).returncode == 0


def range_commit_count(repo: Path, commit_range: str) -> int:
    """Number of commits in ``commit_range``; an unresolvable range is an error, never an empty scan."""
    proc = git(repo, "rev-list", "--count", commit_range)
    if proc.returncode:
        raise SystemExit(f"Commit range {commit_range} does not resolve in this clone; refusing to report a scan of it.")
    return int(proc.stdout.strip())


def scannable_commit_count(repo: Path, commit_range: str) -> int:
    """Commits Gitleaks reads in ``git log -p``: non-merges changing text lines of a file that is not deleted."""
    proc = git(repo, "log", "--no-merges", "--format=%x00%H", "--numstat", "--diff-filter=d", commit_range)
    if proc.returncode:
        raise SystemExit(f"Commit range {commit_range} does not resolve in this clone; refusing to report a scan of it.")
    count = 0
    for block in proc.stdout.split("\0")[1:]:
        # numstat: "<added>\t<deleted>\t<path>"; binary files report "-".
        stats = [line.split("\t") for line in block.splitlines()[1:] if line.strip()]
        if any(f[0].isdigit() and f[1].isdigit() and int(f[0]) + int(f[1]) > 0 for f in stats):
            count += 1
    return count


def widened(repo: Path, commit_range: str, destination: str) -> str:
    """``commit_range``, or the destination's full ancestry if the range has nothing for Gitleaks to scan."""
    if scannable_commit_count(repo, commit_range):
        return commit_range
    if commit_range != destination:
        print(f"gitleaks history range {commit_range} has no scannable commits; scanning the full ancestry of "
              f"{destination} instead", flush=True)
        if scannable_commit_count(repo, destination):
            return destination
    raise SystemExit(f"The ancestry of {destination} has no scannable commits; refusing an empty history scan.")


def event_range(event_path: Path | None, repo: Path) -> str | None:
    """The history range to scan, or None for a branch deletion (nothing introduced)."""
    if event_path is None:
        head = require_commit(repo, git(repo, "rev-parse", "HEAD").stdout.strip() or "HEAD", "local HEAD")
        return widened(repo, f"{head}^..{head}" if commit_exists(repo, f"{head}^") else head, head)
    event = json.loads(event_path.read_text(encoding="utf-8"))
    if isinstance(event.get("pull_request"), dict):
        pull = event["pull_request"]
        base = checked_sha((pull.get("base") or {}).get("sha"), "pull-request base")
        head = require_commit(repo, checked_sha((pull.get("head") or {}).get("sha"), "pull-request head"),
                              "pull-request head")
        if not commit_exists(repo, base):
            print(f"pull-request base {base} is not in this clone; scanning the full ancestry of {head}", flush=True)
            return widened(repo, head, head)
        return widened(repo, f"{base}..{head}", head)
    if event.get("deleted") is True or event.get("after") == ZERO_SHA:
        if not (event.get("deleted") is True and event.get("after") == ZERO_SHA):
            raise SystemExit("Inconsistent push event: 'deleted' and a zero 'after' must agree.")
        return None
    before = checked_sha(event.get("before", ZERO_SHA), "push before")
    after = require_commit(repo, checked_sha(event.get("after") or os.environ.get("GITHUB_SHA"), "push after"), "push after")
    # New branch, forced update, or a ``before`` this clone lacks: no "new commits" range exists, so scan
    # everything reachable from ``after`` rather than a range that could resolve to nothing.
    if before == ZERO_SHA or not commit_exists(repo, before) or not is_ancestor(repo, before, after):
        return widened(repo, after, after)
    return widened(repo, f"{before}..{after}", after)


def run_scanner(command: list[str], repo: Path) -> tuple[int, str]:
    """Run Gitleaks, relaying its redacted output; a scanner that cannot start is an error."""
    try:
        proc = subprocess.run(command, cwd=repo, capture_output=True, text=True)
    except OSError as exc:
        raise SystemExit(f"Gitleaks could not be executed: {exc}") from exc
    print(proc.stdout, end="", flush=True)
    print(proc.stderr, end="", flush=True)
    return proc.returncode, proc.stdout + proc.stderr


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--gitleaks", type=Path)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--event", type=Path)
    args = parser.parse_args()
    repo = args.repo.resolve()
    discovered = str(args.gitleaks) if args.gitleaks is not None else shutil.which("gitleaks")
    if not discovered:
        raise SystemExit("Gitleaks is required; install it or pass --gitleaks /absolute/path.")
    binary = Path(discovered).resolve()
    common = [str(binary), "--no-banner", "--redact=100", "--no-color"]
    # Use a relative target so exact reviewed fingerprints in
    # ``.gitleaksignore`` remain stable locally and in CI.
    current, _ = run_scanner([*common, "dir", ".", "--max-archive-depth=2"], repo)
    commit_range = event_range(args.event, repo)
    if commit_range is None:
        print("gitleaks history scan: NOT RUN (branch deletion introduces no commits); only the current tree was "
              "scanned, which is not a history validation", flush=True)
        return 1 if current else 0
    expected = scannable_commit_count(repo, commit_range)
    print(f"gitleaks history range {commit_range}: {range_commit_count(repo, commit_range)} commits, "
          f"{expected} scannable", flush=True)
    history, output = run_scanner([*common, "git", str(repo), f"--log-opts={commit_range}"], repo)
    counts = SCANNED_RE.findall(output)
    scanned = int(counts[-1]) if counts else None
    if scanned != expected:
        print(f"gitleaks history scan INVALID: Gitleaks reported {scanned} scanned commits, expected {expected}",
              flush=True)
        return 1
    return 1 if current or history else 0


if __name__ == "__main__":
    raise SystemExit(main())
