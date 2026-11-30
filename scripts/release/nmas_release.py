#!/usr/bin/env python3
"""Controlled NMAS release: runtime-aware build, staged import verification, deploy with sustained readiness and automatic rollback.

Production runs NMAS from more than one RUNTIME -- the web checkout (``nmas-web``, ``nmas-ts-*``) and ``/opt/nmas/current`` (the
diagnostic worker, the research broker) -- and the two are different source lineages.  CHG-031 installed the web lineage's
``ztp/discovery.py`` into ``/opt`` (which has no ``ztp/lease.py``): the worker crash-looped on ImportError, and a 5 s ``is-active``
check passed while it did.  This tool makes that class of failure impossible to repeat silently:

* **lineage** (``build``): a target deployed to several runtimes from ONE shared source is refused unless every runtime's current
  file is byte-identical (or absent everywhere).  Divergent runtimes must each name their own source (``sources: {runtime: path}``);
  the manifest records, per runtime and target, the pre-deploy hash and which source it receives.
* **imports** (``verify-imports``): each affected runtime is copied to a staging directory, scanned with ITS OWN interpreter (every
  ``core.services`` / ``core.management.commands`` module and ``core.urls``), the release overlaid, and scanned again.  Any import
  failure the release introduces refuses the deploy before a file is installed.
* **activation** (``deploy``): drift check against the build's pre-hashes, backups, install, optional migration, restart of only the
  services of runtimes whose ``activates`` targets changed, then SUSTAINED readiness: every service stays ``active`` with an unchanged
  main PID and restart counter for the whole settle window.  A runtime that fails is rolled back automatically (files restored,
  services restarted, readiness re-proven) and the deploy exits non-zero.
* ``rollback`` restores every target from the backups (removing paths that were absent) and restarts the affected services.

Spec (JSON)::

    {"change": "CHG-...", "runtimes": {"web": {"root": DIR, "python": PY, "settings": "config.settings", "owner": "student",
                                                "services": [...], "migrate": {"app": "core", "to": "0043", "back": "0042"}},
                                        "opt": {...}},
     "targets": [{"rel": "web/core/services/ztp/policy.py", "source": PATH, "runtimes": ["web", "opt"]},
                 {"rel": "web/core/services/ztp/discovery.py", "sources": {"web": PATH, "opt": PATH}},
                 {"rel": "web/core/services/commissioning/acceptance.py", "sources": {"opt": PATH}, "activates": false}]}

Paths in ``rel`` are relative to each runtime's root.  ``activates: false`` marks a target no running service imports (it is loaded
at the next restart): it does not by itself restart anything.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ABSENT = "ABSENT"
SCAN = r"""
import importlib, json, pkgutil, sys
import django
django.setup()
failures = {}
names = ["core.urls"]
for package in ("core.services", "core.management.commands"):
    try:
        module = importlib.import_module(package)
    except Exception as exc:
        failures[package] = f"{type(exc).__name__}: {exc}"[:300]
        continue
    names += [m.name for m in pkgutil.walk_packages(module.__path__, package + ".")]
for name in names:
    try:
        importlib.import_module(name)
    except Exception as exc:
        failures[name] = f"{type(exc).__name__}: {exc}"[:300]
print("NMAS_IMPORT_SCAN " + json.dumps(failures, sort_keys=True))
"""
STAGE_EXCLUDES = (".git", "db.sqlite3", "*.sqlite3", "staticfiles", "media", "node_modules", "runtime", "__pycache__", "*.pyc", ".venv")


class ReleaseError(Exception):
    def __init__(self, code: str, detail=None):
        super().__init__(code)
        self.code, self.detail = code, detail


def sha256_file(path) -> str:
    path = Path(path)
    if not path.is_file():
        return ABSENT
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _run(argv, *, check=True, **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(argv, check=check, capture_output=True, text=True, **kwargs)  # noqa: S603 - argv lists only


# ---------------------------------------------------------------------------------------------------------------------- lineage
def plan_targets(spec: dict, *, reader=sha256_file) -> list[dict]:
    """Expand the spec into one row per (runtime, target): {runtime, rel, dest, source, source_sha256, pre_sha256, shared, activates}."""
    runtimes = spec["runtimes"]
    rows = []
    for target in spec["targets"]:
        rel = target["rel"]
        if Path(rel).is_absolute() or ".." in Path(rel).parts:
            raise ReleaseError("TARGET_PATH_INVALID", rel)
        if "sources" in target:
            pairs, shared = dict(target["sources"]), False
        else:
            pairs, shared = {name: target["source"] for name in target.get("runtimes") or runtimes}, True
        for runtime, source in sorted(pairs.items()):
            if runtime not in runtimes:
                raise ReleaseError("RUNTIME_UNKNOWN", {"rel": rel, "runtime": runtime})
            dest = Path(runtimes[runtime]["root"]) / rel
            rows.append({"runtime": runtime, "rel": rel, "dest": str(dest), "source": str(source), "source_sha256": reader(source),
                         "pre_sha256": reader(dest), "shared": shared, "activates": bool(target.get("activates", True))})
    return rows


def lineage_problems(rows: list[dict]) -> list[dict]:
    """A SHARED source may only replace files that are identical in every runtime it reaches (or absent everywhere, or already
    the source itself).  Anything else would overwrite a runtime-specific implementation with another lineage's file."""
    problems = []
    for row in rows:
        if row["source_sha256"] == ABSENT:
            problems.append({"code": "SOURCE_MISSING", "rel": row["rel"], "runtime": row["runtime"], "source": row["source"]})
    by_rel: dict[str, list[dict]] = {}
    for row in rows:
        if row["shared"]:
            by_rel.setdefault(row["rel"], []).append(row)
    for rel, group in sorted(by_rel.items()):
        current = {r["runtime"]: r["pre_sha256"] for r in group if r["pre_sha256"] != r["source_sha256"]}
        if len(set(current.values())) > 1:
            problems.append({"code": "RUNTIME_LINEAGE_DIVERGENT", "rel": rel, "pre_sha256": current,
                             "remedy": "give each runtime its own source (\"sources\": {runtime: path}) ported onto its own file"})
    return problems


def build(spec: dict, out: Path, *, reader=sha256_file) -> dict:
    rows = plan_targets(spec, reader=reader)
    problems = lineage_problems(rows)
    if problems:
        raise ReleaseError("LINEAGE_REFUSED", problems)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=False)
    for row in rows:
        staged = out / "files" / row["runtime"] / row["rel"]
        staged.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(row["source"], staged)
        row["staged"] = str(staged.relative_to(out))
    manifest = {"schema": "nmas.release/1", "change": spec.get("change", ""), "runtimes": spec["runtimes"], "targets": rows,
                "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    sums = [f"{sha256_file(out / r['staged'])}  {r['staged']}" for r in rows]
    (out / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")
    return manifest


def load_release(release: Path) -> dict:
    release = Path(release)
    manifest = json.loads((release / "manifest.json").read_text(encoding="utf-8"))
    for row in manifest["targets"]:
        if sha256_file(release / row["staged"]) != row["source_sha256"]:
            raise ReleaseError("RELEASE_TAMPERED", row["staged"])
    return manifest


# ---------------------------------------------------------------------------------------------------------------------- imports
def _stage(root: Path, into: Path, *, runner=_run) -> None:
    excludes = [arg for pattern in STAGE_EXCLUDES for arg in ("--exclude", pattern)]
    runner(["sudo", "-n", "rsync", "-a", *excludes, f"{root}/", f"{into}/"])
    runner(["sudo", "-n", "chown", "-R", f"{os.getuid()}:{os.getgid()}", str(into)])


def import_scan(stage: Path, runtime: dict, *, runner=_run) -> dict:
    """{module: error} for every module of the staged runtime that fails to import under the runtime's own interpreter."""
    web = stage / "web"
    env = {"HOME": os.environ.get("HOME", "/tmp"), "PATH": "/usr/bin:/bin", "DJANGO_DEBUG": "1",
           "DJANGO_SETTINGS_MODULE": runtime.get("settings", "config.settings"), "PYTHONPATH": f"{web}:{stage}"}
    done = runner([runtime["python"], "-I", "-c", f"import sys; sys.path[:0] = {[str(web), str(stage)]!r}\n" + SCAN],
                  check=False, cwd=str(web), env=env, timeout=900)
    for line in (done.stdout or "").splitlines():
        if line.startswith("NMAS_IMPORT_SCAN "):
            return json.loads(line[len("NMAS_IMPORT_SCAN "):])
    raise ReleaseError("IMPORT_SCAN_FAILED", (done.stderr or done.stdout or "")[-2000:])


def verify_imports(release: Path, *, workdir: Path | None = None, runner=_run, stager=_stage) -> dict:
    """Per affected runtime: the import failures before and after overlaying the release; refuses any NEW failure."""
    manifest = load_release(release)
    report = {}
    for name in sorted({r["runtime"] for r in manifest["targets"]}):
        runtime = manifest["runtimes"][name]
        with tempfile.TemporaryDirectory(prefix=f"nmas-release-{name}-", dir=workdir) as tmp:
            stage = Path(tmp) / "root"
            stager(Path(runtime["root"]), stage, runner=runner)
            before = import_scan(stage, runtime, runner=runner)
            for row in manifest["targets"]:
                if row["runtime"] == name:
                    dest = stage / row["rel"]
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(Path(release) / row["staged"], dest)
            after = import_scan(stage, runtime, runner=runner)
        new = {module: error for module, error in after.items() if before.get(module) != error}
        report[name] = {"baseline_failures": before, "new_failures": new, "fixed": sorted(set(before) - set(after))}
    refused = {name: r["new_failures"] for name, r in report.items() if r["new_failures"]}
    if refused:
        raise ReleaseError("IMPORT_REGRESSION", {"new_failures": refused, "report": report})
    return report


# ---------------------------------------------------------------------------------------------------------------------- activation
def service_state(service: str, *, runner=_run) -> dict:
    done = runner(["systemctl", "show", service, "-p", "ActiveState", "-p", "MainPID", "-p", "NRestarts"], check=False)
    values = dict(line.split("=", 1) for line in (done.stdout or "").splitlines() if "=" in line)
    return {"active": values.get("ActiveState") == "active", "pid": values.get("MainPID", ""), "restarts": values.get("NRestarts", "")}


def readiness(services: list[str], *, settle: float, interval: float, runner=_run, clock=time.monotonic, sleep=time.sleep) -> tuple[bool, dict]:
    """Every service active for the WHOLE settle window with the main PID and restart counter it had at the first sample."""
    first = {s: service_state(s, runner=runner) for s in services}
    samples = 1
    deadline = clock() + settle
    while True:
        for service in services:
            now = service_state(service, runner=runner)
            if not (now["active"] and now["pid"] == first[service]["pid"] and now["restarts"] == first[service]["restarts"]
                    and first[service]["active"] and first[service]["pid"] not in ("", "0")):
                return False, {"service": service, "first": first[service], "now": now, "samples": samples}
        if clock() >= deadline:
            return True, {"services": first, "samples": samples, "settle_seconds": settle}
        sleep(interval)
        samples += 1


def _backup_name(row: dict) -> str:
    return f"{row['runtime']}__{row['rel'].replace('/', '__')}"


def _install(src: Path, dest: Path, owner: str, *, runner=_run) -> None:
    if owner == "root":
        runner(["sudo", "-n", "install", "-D", "-m", "0644", "-o", "root", "-g", "root", str(src), str(dest)])
    else:
        dest.parent.mkdir(parents=True, exist_ok=True)
        runner(["install", "-m", "0644", str(src), str(dest)])


def _remove(dest: Path, owner: str, *, runner=_run) -> None:
    runner(["sudo", "-n", "rm", "-f", str(dest)] if owner == "root" else ["rm", "-f", str(dest)])


def _restore_runtime(manifest: dict, name: str, backups: Path, *, runner=_run) -> list[str]:
    owner = manifest["runtimes"][name].get("owner", "student")
    restored = []
    for row in manifest["targets"]:
        if row["runtime"] != name:
            continue
        dest = Path(row["dest"])
        if row["pre_sha256"] == ABSENT:
            _remove(dest, owner, runner=runner)
        else:
            _install(backups / _backup_name(row), dest, owner, runner=runner)
        restored.append(row["dest"])
    return restored


def _restart(services: list[str], *, runner=_run) -> None:
    for service in services:
        runner(["sudo", "-n", "systemctl", "reset-failed", service], check=False)
        runner(["sudo", "-n", "systemctl", "restart", service])


def deploy(release: Path, backups: Path, *, settle=60.0, interval=5.0, runner=_run, reader=sha256_file, ready=readiness) -> dict:
    manifest = load_release(release)
    backups = Path(backups)
    drift = [{"dest": r["dest"], "want": r["pre_sha256"], "got": reader(r["dest"])} for r in manifest["targets"]
             if reader(r["dest"]) not in (r["pre_sha256"], r["source_sha256"])]
    if drift:
        raise ReleaseError("DRIFT", drift)
    backups.mkdir(parents=True, exist_ok=True)
    for row in manifest["targets"]:
        copy = backups / _backup_name(row)
        if row["pre_sha256"] != ABSENT and not copy.exists():
            runner(["sudo", "-n", "cp", "-p", row["dest"], str(copy)])
            runner(["sudo", "-n", "chown", f"{os.getuid()}:{os.getgid()}", str(copy)])
            if reader(copy) != row["pre_sha256"]:
                raise ReleaseError("BACKUP_UNVERIFIED", row["dest"])
    report = {"change": manifest.get("change", ""), "runtimes": {}}
    for name in sorted({r["runtime"] for r in manifest["targets"]}):
        runtime = manifest["runtimes"][name]
        rows = [r for r in manifest["targets"] if r["runtime"] == name]
        for row in rows:
            _install(Path(release) / row["staged"], Path(row["dest"]), runtime.get("owner", "student"), runner=runner)
        installed = {r["dest"]: reader(r["dest"]) == r["source_sha256"] for r in rows}
        entry = {"installed": installed, "restarted": [], "ready": None}
        report["runtimes"][name] = entry
        try:
            if not all(installed.values()):
                raise ReleaseError("INSTALL_UNVERIFIED", installed)
            migrate = runtime.get("migrate")
            if migrate:
                web = Path(runtime["root"]) / "web"
                done = runner([runtime["python"], "manage.py", "migrate", migrate["app"], migrate["to"], "--noinput"], check=False, cwd=str(web))
                entry["migrate"] = {"to": migrate["to"], "rc": done.returncode}
                if done.returncode:
                    raise ReleaseError("MIGRATION_FAILED", (done.stderr or "")[-1500:])
            services = list(runtime.get("services") or []) if any(r["activates"] for r in rows) else []
            if services:
                _restart(services, runner=runner)
                entry["restarted"] = services
                ok, detail = ready(services, settle=settle, interval=interval, runner=runner)
                entry["ready"] = detail
                if not ok:
                    raise ReleaseError("ACTIVATION_FAILED", detail)
        except ReleaseError as exc:
            entry["failure"] = {"code": exc.code, "detail": exc.detail}
            migrate = runtime.get("migrate")
            if migrate and "migrate" in entry and migrate.get("back"):
                runner([runtime["python"], "manage.py", "migrate", migrate["app"], migrate["back"], "--noinput"], check=False,
                       cwd=str(Path(runtime["root"]) / "web"))
            entry["rolled_back"] = _restore_runtime(manifest, name, backups, runner=runner)
            services = list(runtime.get("services") or [])
            if entry["restarted"] or exc.code == "ACTIVATION_FAILED":
                _restart(services, runner=runner)
                entry["ready_after_rollback"] = ready(services, settle=settle, interval=interval, runner=runner)
            report["outcome"] = "ROLLED_BACK"
            raise ReleaseError("DEPLOY_ROLLED_BACK", report) from exc
    report["outcome"] = "DEPLOYED"
    report["deployed_sha256"] = {r["dest"]: reader(r["dest"]) for r in manifest["targets"]}
    return report


def rollback(release: Path, backups: Path, *, settle=60.0, interval=5.0, runner=_run, ready=readiness) -> dict:
    manifest = load_release(release)
    report = {}
    for name in sorted({r["runtime"] for r in manifest["targets"]}):
        restored = _restore_runtime(manifest, name, Path(backups), runner=runner)
        migrate = manifest["runtimes"][name].get("migrate")
        if migrate and migrate.get("back"):
            runner([manifest["runtimes"][name]["python"], "manage.py", "migrate", migrate["app"], migrate["back"], "--noinput"],
                   cwd=str(Path(manifest["runtimes"][name]["root"]) / "web"))
        services = list(manifest["runtimes"][name].get("services") or [])
        _restart(services, runner=runner)
        report[name] = {"restored": restored, "ready": ready(services, settle=settle, interval=interval, runner=runner) if services else None}
    return report


# ---------------------------------------------------------------------------------------------------------------------- CLI
def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="action", required=True)
    b = sub.add_parser("build")
    b.add_argument("--spec", required=True)
    b.add_argument("--out", required=True)
    v = sub.add_parser("verify-imports")
    v.add_argument("--release", required=True)
    for name in ("deploy", "rollback"):
        p = sub.add_parser(name)
        p.add_argument("--release", required=True)
        p.add_argument("--backups", required=True)
        p.add_argument("--settle", type=float, default=60.0)
        p.add_argument("--interval", type=float, default=5.0)
    args = parser.parse_args(argv)
    try:
        if args.action == "build":
            result = build(json.loads(Path(args.spec).read_text(encoding="utf-8")), Path(args.out))
        elif args.action == "verify-imports":
            result = verify_imports(Path(args.release))
        elif args.action == "deploy":
            verify_imports(Path(args.release))
            result = deploy(Path(args.release), Path(args.backups), settle=args.settle, interval=args.interval)
        else:
            result = rollback(Path(args.release), Path(args.backups), settle=args.settle, interval=args.interval)
    except ReleaseError as exc:
        print(json.dumps({"refused": exc.code, "detail": exc.detail}, indent=2, sort_keys=True, default=str))
        return 4 if exc.code == "DEPLOY_ROLLED_BACK" else 3
    print(json.dumps(result, indent=2, sort_keys=True, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
