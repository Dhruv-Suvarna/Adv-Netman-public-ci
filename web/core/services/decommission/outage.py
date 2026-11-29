"""The owner's approved outage authorization for a decommissioning (``APPROVED_OUTAGE`` readiness).

A decommissioning of a device that is the ONLY path of some production traffic cannot be lossless.  NMAS never infers that an
interruption is acceptable: it is acceptable only for the workloads an owner-approved live scope names, inside its window, up
to its ceiling, while every other declared flow stays lossless.  The scope is the ``nmas.lifecycle.live-scope/1`` document the
commissioning acceptance gates already validate (``commissioning.acceptance.scope_problems``); this module accepts it only as a
fixed, root-owned, non-writable file (the same trust model as ``identity.single_admin_exception``): only the host owner can
install it, NMAS cannot write it, and its digest is frozen into the readiness the second operator approves.

Refusals (``OUTAGE_*``) never fall back to anything: no authorization means the ordinary readiness verdicts.
"""

from __future__ import annotations

import hashlib
import json
import stat
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from django.conf import settings
from django.contrib.auth import get_user_model
from django.utils import timezone

from ..commissioning import acceptance
from ..devices.codes import blocker
from ..identity import policy

DEFAULT_PATH = "/etc/nmas/lifecycle-live-scope.json"
OPERATION = "DECOMMISSION"
MODE = "APPROVED_OUTAGE_WINDOW"


def scope_path() -> Path:
    return Path(str(getattr(settings, "NMAS_LIFECYCLE_LIVE_SCOPE_PATH", "") or DEFAULT_PATH))   # never taken from the environment


def relation(source: str, destination: str) -> str:
    """One workload name for both directions of a relation (``H5<->WebServer``)."""
    return f"{source}<->{destination}"


@dataclass(frozen=True)
class Authorization:
    device: str
    digest: str
    change: str
    prepared_by: str
    approved_by: str
    window_end: datetime
    max_outage_seconds: int
    outage_flows: tuple = field(default_factory=tuple)      # ({source, destination, protocol, family}, ...)
    lossless_flows: tuple = field(default_factory=tuple)

    @property
    def outage_workloads(self) -> tuple[str, ...]:
        return tuple(sorted({relation(f["source"], f["destination"]) for f in self.outage_flows}))

    @property
    def lossless_workloads(self) -> tuple[str, ...]:
        return tuple(sorted({relation(f["source"], f["destination"]) for f in self.lossless_flows}))

    def summary(self) -> dict:
        return {"device": self.device, "digest": self.digest, "change": self.change, "prepared_by": self.prepared_by,
                "approved_by": self.approved_by, "window_end": self.window_end.isoformat(), "max_outage_seconds": self.max_outage_seconds,
                "outage_workloads": list(self.outage_workloads), "lossless_workloads": list(self.lossless_workloads)}


def _flows(entries) -> tuple:
    out = []
    for entry in entries or []:
        if not isinstance(entry, dict) or not all(isinstance(entry.get(k), str) and entry.get(k) for k in ("source", "destination", "family")):
            raise ValueError("flow")
        out.append({"source": entry["source"], "destination": entry["destination"], "protocol": str(entry.get("protocol") or "ICMP"),
                    "family": entry["family"], "through": [str(t) for t in entry.get("through") or []]})
    return tuple(out)


def _approver_problems(name: str) -> list[dict]:
    user = get_user_model().objects.filter(username=name, is_active=True).first()
    if user is None or not policy.user_can(user, policy.Action.APPROVE):
        return [blocker("OUTAGE_APPROVER_UNAUTHORIZED", approver=name)]
    return []


def read(path: Path | None = None) -> tuple[dict | None, list[dict]]:
    """The installed scope document, or the reason it is not trustworthy (missing = no authorization, not an error)."""
    path = path or scope_path()
    try:
        if path.is_symlink():
            return None, [blocker("OUTAGE_SCOPE_INSECURE", reason="symlink")]
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return None, [blocker("OUTAGE_SCOPE_INSECURE", reason="must be a regular root-owned file without group/other write")]
        return json.loads(path.read_text(encoding="utf-8")), []
    except FileNotFoundError:
        return None, [blocker("OUTAGE_SCOPE_ABSENT")]
    except (OSError, ValueError):
        return None, [blocker("OUTAGE_SCOPE_INVALID", reason="unreadable or not JSON")]


def authorize(device_name: str, *, requested_by: str, document: dict | None = None, now=None) -> tuple[Authorization | None, list[dict]]:
    """Validate the installed (or given) scope for decommissioning ``device_name`` requested by ``requested_by``."""
    now = now or timezone.now()
    if document is None:
        document, problems = read()
        if document is None:
            return None, problems
    problems = [blocker("OUTAGE_SCOPE_INVALID", cause=p["code"]) for p in acceptance.scope_problems(document, now=now)]
    continuity = document.get("traffic_continuity") or {}
    if continuity.get("mode") != MODE:
        problems.append(blocker("OUTAGE_SCOPE_INVALID", cause="NOT_AN_OUTAGE_WINDOW"))
    entry = next((d for d in document.get("devices") or [] if isinstance(d, dict) and d.get("name") == device_name), None)
    if entry is None or OPERATION not in (entry.get("operations") or []):
        problems.append(blocker("OUTAGE_DEVICE_NOT_IN_SCOPE", device=device_name, operation=OPERATION))
    approved, prepared = str(document.get("approved_by") or ""), str(document.get("prepared_by") or "")
    if approved and approved == requested_by:
        problems.append(blocker("OUTAGE_SELF_APPROVAL", actor=requested_by))
    if approved:
        problems += _approver_problems(approved)
    try:
        outage_flows, lossless_flows = _flows(continuity.get("outage_flows")), _flows(continuity.get("lossless_flows"))
    except ValueError:
        outage_flows, lossless_flows = (), ()
        problems.append(blocker("OUTAGE_SCOPE_INVALID", cause="FLOW_MALFORMED"))
    if not outage_flows:
        problems.append(blocker("OUTAGE_SCOPE_INVALID", cause="NO_OUTAGE_FLOWS"))
    overlap = {relation(f["source"], f["destination"]) for f in outage_flows} & {relation(f["source"], f["destination"]) for f in lossless_flows}
    if overlap:
        problems.append(blocker("OUTAGE_SCOPE_INVALID", cause="FLOW_BOTH_OUTAGE_AND_LOSSLESS", workloads=sorted(overlap)))
    if problems:
        return None, problems
    window_end = datetime.fromisoformat(document["window"]["end"])
    digest = hashlib.sha256(json.dumps(document, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return Authorization(device_name, digest, str(document.get("change") or ""), prepared, approved, window_end,
                         int(continuity["max_outage_seconds"]), outage_flows, lossless_flows), []
