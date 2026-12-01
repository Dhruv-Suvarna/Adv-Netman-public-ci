#!/usr/bin/env python3
"""Re-converge the NON-persistent host + R4 NMAS Management VRF state (idempotent; CHG-029 persistence, versioned runtime).

Verifies the host route and the R4 Linux VRF with ``management_vrf.py`` (the file next to this one), re-runs ``apply host`` /
``apply R4`` ONLY for the part that is missing, then re-verifies.  Never touches R6/R7 (their EOS configuration is saved to
startup).  Disabled while /etc/nmas/mgmt-vrf-ensure.disabled exists (create it before any Management VRF rollback).  Prints facts
only.  Installed by deploy/scripts/install_lab_runtime.sh under /opt/nmas-lab-runtime/releases/<commit>/ and run by
nmas-mgmt-vrf-ensure.timer; behaviour is identical to the CHG-029 change-directory script it replaces.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

TOOL = Path(__file__).resolve().with_name("management_vrf.py")
DISABLED = "/etc/nmas/mgmt-vrf-ensure.disabled"
R4_CONTAINER = "clab-srlceos01-R4"


def run(*args) -> tuple[int, str]:
    """(exit code, stdout) of ``management_vrf.py <args>``."""
    result = subprocess.run([sys.executable, str(TOOL), *args], capture_output=True, text=True, timeout=120, check=False)
    return result.returncode, result.stdout


def verify(target: str) -> tuple[bool, object]:
    """(converged, facts) of ``host`` or ``R4`` from ``management_vrf.py verify``."""
    code, out = run("verify", target)
    try:
        facts = json.loads(out)
    except ValueError:
        return False, {"rc": code, "parse": "failed"}
    if target == "host":
        ok = all(f.get("host_route") for f in facts if "host_route" in f)
    else:
        r4 = next((f for f in facts if f.get("device") == "R4"), {})
        ok = bool(r4) and all(r4.get(k) for k in ("subinterface", "return_route", "r7_route", "policy_rule")) \
            and r4.get("master") == "MGMT" and r4.get("main_table_has_mgmt_prefix") is False
    return ok, facts


def r4_ready() -> bool:
    """R4's eth4 exists (the container is up and wired); applying before that would fail."""
    result = subprocess.run(["docker", "exec", R4_CONTAINER, "ip", "link", "show", "eth4"], capture_output=True, timeout=30, check=False)
    return result.returncode == 0


def main() -> int:
    if os.path.exists(DISABLED):
        print("ensure: DISABLED flag present; no action")
        return 0
    status = {}
    for target in ("host", "R4"):
        ok, _ = verify(target)
        if ok:
            status[target] = "OK"
            continue
        if target == "R4" and not r4_ready():
            status[target] = "R4_ETH4_ABSENT_NOT_APPLIED"
            continue
        code, _ = run("apply", target)
        ok2, _ = verify(target)
        status[target] = "REAPPLIED_OK" if ok2 else f"REAPPLY_FAILED rc={code}"
    print("ensure:", json.dumps(status, sort_keys=True))
    return 0 if all(v in ("OK", "REAPPLIED_OK") for v in status.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
