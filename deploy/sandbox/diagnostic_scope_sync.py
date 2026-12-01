#!/usr/bin/env python3
"""Keep the isolated diagnostic worker's host envelope equal to its registry-derived scope.

The worker's reach used to be three hand-maintained artefacts (namespace overlay targets, the unit's ``IPAddressAllow`` drop-in
and a restricted copy of the credential store).  This root-run tool derives all three from ``manage.py nmas_ts_diagnostic_scope``
(every device in the Troubleshooter's scope that has an approved, healthy, pinned SSH ManagementPath AND a least-privileged
``nmas-diag`` identity), so a newly admitted device gains reach and a removed one loses it on the next run:

  plan   (default) print what would change; writes nothing.
  apply  write the overlay policy, ``sync`` the namespace (prune + apply + validate), write the drop-in and the store copy,
         daemon-reload and restart the worker ONLY when its drop-in or store copy changed.

It never widens anything by itself: targets are exact /32 TCP/22 endpoints of approved paths, the store copy holds only the
eligible devices' ``nmas-diag`` entries (byte-for-byte from the production store), and the owner authorization in
``/etc/nmas/diagnostic-scope-authorization.json`` (root 0600: authorization_id, expires_at) bounds it in time: an expired
authorization is refused and nothing is changed.  Secret values are never printed.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import tempfile

SCOPE_SCHEMA = "nmas.diagnostic-scope/1"
OVERLAY_SCHEMA = "nmas.diagnostic-target-overlay/1"
AUTHORIZATION = Path("/etc/nmas/diagnostic-scope-authorization.json")
OVERLAY = Path("/etc/nmas/diagnostic-target-overlay.json")
OVERLAY_TOOL = Path("/usr/local/lib/nmas/diagnostic_target_overlay.py")
BASE_CONFIG = Path("/etc/nmas/diagnostic-namespace.env")
BASE_STATE = Path("/var/lib/nmas-ts-namespaces/diagnostic.json")
DROPIN = Path("/etc/systemd/system/nmas-troubleshooter-device-worker.service.d/zz-managed-scope.conf")
STORE_COPY = Path("/etc/nmas/troubleshooter-worker-store.managed.json")
WORKER_USER = "nmas-ts-diagnostic"
UNIT = "nmas-troubleshooter-device-worker.service"
WEB_ENV = Path("/etc/nmas/nmas-web.env")
DEPLOY = Path("/home/student/Scripts/clab_dualstack_lab-deploy")
PYTHON = Path("/home/student/Scripts/.venv/bin/python")
RUNUSER = Path("/usr/sbin/runuser")      # absolute: the render environment's PATH (/usr/bin:/bin) has no sbin
WEB_USER = "student"
REF = re.compile(r"^runtime://device-credentials/([a-z0-9][a-z0-9_.-]{0,95})$")
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/@-]{7,127}$")
MAX_OVERLAY = 16


class Refused(RuntimeError):
    pass


def _root_json(path: Path) -> dict:
    info = path.lstat()
    if path.is_symlink() or not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
        raise Refused(f"{path} must be a root-owned mode-0600 regular file")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise Refused(f"{path} must contain an object")
    return value


def authorization(now: datetime) -> dict:
    value = _root_json(AUTHORIZATION)
    if set(value) != {"authorization_id", "expires_at", "granted_by", "note"} or not ID_RE.fullmatch(str(value["authorization_id"])):
        raise Refused("authorization file is invalid")
    expires = datetime.fromisoformat(str(value["expires_at"]).replace("Z", "+00:00"))
    if expires.tzinfo is None or expires <= now:
        raise Refused("diagnostic scope authorization is expired")
    return value


def env_values(path: Path) -> dict[str, str]:
    out = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            out[key.strip()] = value.strip().strip('"')
    return out


def render_scope() -> dict:
    """``nmas_ts_diagnostic_scope`` as the web runtime user, with the web runtime's environment (read-only)."""
    env = {"PATH": "/usr/bin:/bin", "HOME": pwd.getpwnam(WEB_USER).pw_dir, **env_values(WEB_ENV)}
    done = subprocess.run([str(RUNUSER), "-u", WEB_USER, "--", str(PYTHON), str(DEPLOY / "web" / "manage.py"), "nmas_ts_diagnostic_scope"],
                          cwd=str(DEPLOY / "web"), env=env, capture_output=True, text=True, timeout=300, check=False)
    if done.returncode != 0:
        raise Refused(f"scope render failed rc={done.returncode}")
    return json.loads(done.stdout.strip().splitlines()[-1])


def check_scope(scope: dict) -> dict:
    if scope.get("schema") != SCOPE_SCHEMA or not isinstance(scope.get("devices"), list):
        raise Refused("scope document schema is invalid")
    targets = []
    for address in scope.get("targets") or []:
        ip = ipaddress.ip_address(str(address))
        if ip.version != 4 or ip.is_loopback or ip.is_multicast or ip.is_unspecified:
            raise Refused("scope target must be an exact unicast IPv4 address")
        targets.append(str(ip))
    keys = []
    for ref in scope.get("credential_refs") or []:
        found = REF.fullmatch(str(ref))
        if not found or "nmas-diag" not in found.group(1):
            raise Refused("scope may reference only nmas-diag identities")
        keys.append(found.group(1))
    return {"targets": sorted(set(targets), key=ipaddress.ip_address), "keys": sorted(set(keys))}


def base() -> dict:
    values = env_values(BASE_CONFIG)
    state = _root_json(BASE_STATE)
    if state.get("status") != "active" or state.get("activation_id") != values.get("ACTIVATION_ID"):
        raise Refused("base diagnostic namespace is not active")
    targets = {item.removeprefix("tcp:").rsplit(":", 1)[0] for item in values.get("TARGETS", "").split()}
    return {"activation_id": values["ACTIVATION_ID"], "config_digest": state["config_digest"], "targets": targets}


def overlay_policy(wanted: dict, base_info: dict, auth: dict) -> dict:
    extra = [a for a in wanted["targets"] if a not in base_info["targets"]]
    if not extra:
        raise Refused("scope has no target beyond the base namespace")   # the overlay tool needs >= 1 target
    if len(extra) > MAX_OVERLAY:
        raise Refused(f"scope exceeds {MAX_OVERLAY} overlay targets")
    return {"schema": OVERLAY_SCHEMA, "overlay_id": f"NMAS-DIAG-SCOPE-{hashlib.sha256(' '.join(extra).encode()).hexdigest()[:16]}",
            "base_activation_id": base_info["activation_id"], "base_config_digest": base_info["config_digest"],
            "authorization_id": auth["authorization_id"], "expires_at": auth["expires_at"],
            "targets": [{"address": a, "port": 22} for a in extra]}


def dropin_text(wanted: dict, auth: dict) -> str:
    lines = ["# GENERATED by deploy/sandbox/diagnostic_scope_sync.py from the registry (nmas_ts_diagnostic_scope); do not edit.",
             f"# Authorization {auth['authorization_id']} (expires {auth['expires_at']}).  Exactly the approved management endpoints",
             "# of every in-scope device with a least-privileged nmas-diag identity (tcp/22 enforced by the host and namespace nft",
             "# sets of nmas-diagnostic-target-overlay); no subnet, no other destination.  The worker sees only those identities.",
             "[Service]", "IPAddressAllow="]
    lines += [f"IPAddressAllow={a}/32" for a in wanted["targets"]]
    lines += ["BindReadOnlyPaths=",
              f"BindReadOnlyPaths={DEPLOY}/web/db.sqlite3:/opt/nmas/current/web/db.sqlite3",
              f"BindReadOnlyPaths={DEPLOY}/inventory.yml:/opt/nmas/current/inventory.yml",
              f"BindReadOnlyPaths={STORE_COPY}:/opt/nmas/current/monitoring/runtime/device-credentials/store.json",
              "", "[Unit]", "Requires=nmas-diagnostic-target-overlay.service", "After=nmas-diagnostic-target-overlay.service", ""]
    return "\n".join(lines)


def store_copy(keys: list[str]) -> bytes:
    source = json.loads((DEPLOY / "monitoring" / "runtime" / "device-credentials" / "store.json").read_text(encoding="utf-8"))
    secrets = source.get("secrets") or {}
    missing = [k for k in keys if k not in secrets]
    if missing:
        raise Refused(f"production store lacks {len(missing)} referenced identity entries")
    return (json.dumps({"schema_version": source.get("schema_version", 1), "secrets": {k: secrets[k] for k in keys}},
                       indent=2, sort_keys=True) + "\n").encode()


def _same(path: Path, data: bytes) -> bool:
    return path.is_file() and path.read_bytes() == data


def _write(path: Path, data: bytes, *, mode: int, owner: str = "root") -> None:
    entry = pwd.getpwnam(owner)
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        os.fchmod(fd, mode)
        os.fchown(fd, entry.pw_uid, entry.pw_gid)
        with os.fdopen(fd, "wb") as stream:
            fd = -1
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        name = ""
    finally:
        if fd >= 0:
            os.close(fd)
        if name:
            Path(name).unlink(missing_ok=True)


def run(apply: bool, scope: dict | None = None, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    auth = authorization(now)
    document = scope if scope is not None else render_scope()
    wanted = check_scope(document)
    base_info = base()
    policy = overlay_policy(wanted, base_info, auth)
    policy_bytes = (json.dumps(policy, indent=1) + "\n").encode()
    dropin = dropin_text(wanted, auth).encode()
    store = store_copy(wanted["keys"])
    current = json.loads(OVERLAY.read_text()) if OVERLAY.is_file() else {}
    report = {"targets": wanted["targets"], "identities": len(wanted["keys"]),
              "excluded": {r["device"]: r.get("reason") for r in document["devices"] if not r.get("eligible")},
              "overlay_changed": {k: v for k, v in current.items() if k != "expires_at"} != {k: v for k, v in policy.items() if k != "expires_at"},
              "authorization_changed": current.get("authorization_id") != policy["authorization_id"] or current.get("expires_at") != policy["expires_at"],
              "dropin_changed": not _same(DROPIN, dropin), "store_changed": not _same(STORE_COPY, store), "applied": False}
    if not apply:
        return report
    if not _same(OVERLAY, policy_bytes):
        _write(OVERLAY, policy_bytes, mode=0o600)
    done = subprocess.run([str(OVERLAY_TOOL), "sync", str(OVERLAY)], capture_output=True, text=True, timeout=120, check=False)
    if done.returncode != 0:
        raise Refused(f"overlay sync refused: {done.stderr.strip()[:200]}")
    report["overlay"] = json.loads(done.stdout.strip().splitlines()[-1])
    restart = report["dropin_changed"] or report["store_changed"]
    if report["store_changed"]:
        _write(STORE_COPY, store, mode=0o600, owner=WORKER_USER)
    if report["dropin_changed"]:
        _write(DROPIN, dropin, mode=0o644)
        subprocess.run(["systemctl", "daemon-reload"], check=True)
    if restart:
        subprocess.run(["systemctl", "restart", UNIT], check=True)
    report.update(applied=True, worker_restarted=restart,
                  worker_active=subprocess.run(["systemctl", "is-active", UNIT], capture_output=True, text=True).stdout.strip())
    return report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("action", choices=("plan", "apply"), nargs="?", default="plan")
    args = parser.parse_args(argv)
    print(json.dumps(run(args.action == "apply"), sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, json.JSONDecodeError, subprocess.CalledProcessError, Refused) as exc:
        print(json.dumps({"status": "refused", "reason": f"{type(exc).__name__}: {exc}"[:300]}), file=sys.stderr)
        raise SystemExit(2) from None
