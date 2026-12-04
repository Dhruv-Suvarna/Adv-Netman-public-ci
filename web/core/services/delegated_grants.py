"""Owner-delegated, approve-once change grants.

An authenticated, MFA-verified website account holding APPROVE issues a grant that lets ONE configured automation
executor (``settings.NMAS_DELEGATED_EXECUTORS``) run ONE operation on named devices, limited to exact configuration lines,
inside a validity window and a use budget.  The executor acts *on the owner's behalf*: every admitted or refused use is
recorded against the grant and in the audit trail as "<executor> on behalf of <owner> under DGRANT-n".

What a grant never does:

* it is not an approval by anyone other than its owner, and never stands in for an independent approval step
  (identity verification, management-path approval, observation authorization) -- those keep their own SoD checks;
* it is not transferable: the executor is fixed at issue and must present itself on every use;
* it never widens the reviewed change: requested lines must be a subset of the grant's exact lines, which themselves must
  be allowlisted, secret-free lines of the operation;
* it is never edited or deleted -- the only later change is one revocation.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timedelta

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import transaction
from django.utils import timezone

from core import models
from core.services.identity.policy import Action, user_can

MAX_VALIDITY = timedelta(hours=24)
MAX_USES = 20
DEFAULT_EXECUTORS = ("nmas-agent",)


@dataclass(frozen=True)
class OperationScope:
    devices: tuple[str, ...]
    apply_steps: tuple[str, ...]          # steps that change a device: each admitted one consumes a use
    follow_steps: tuple[str, ...]         # steps that complete an apply made under the same grant on the same device
    line_prefixes: tuple[str, ...]


def _scopes() -> dict[str, OperationScope]:
    from core.services.credentials import r1_pilot as eos
    return {
        "ceos-mfa-reconcile": OperationScope(devices=tuple(eos.MANAGED_CEOS_MFA_DEVICES), apply_steps=("reconcile",),
                                             follow_steps=("reconcile-confirm",), line_prefixes=tuple(eos.RECONCILE_PREFIXES)),
    }


class GrantRefused(Exception):
    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {detail}" if detail else code)


def executors() -> tuple[str, ...]:
    return tuple(getattr(settings, "NMAS_DELEGATED_EXECUTORS", DEFAULT_EXECUTORS))


def parse_ref(ref) -> int:
    text = str(ref).strip()
    if text.upper().startswith("DGRANT-"):
        text = text[7:]
    if not text.isdigit():
        raise GrantRefused("GRANT_UNKNOWN", f"not a grant reference: {ref!r}")
    return int(text)


def scope_digest(*, owner, executor, operation, devices, permitted_lines, verification, reason, not_before, expires_at,
                 max_uses) -> str:
    body = {"owner": owner, "executor": executor, "operation": operation, "devices": sorted(devices),
            "permitted_lines": list(permitted_lines), "verification": verification, "reason": reason,
            "not_before": not_before.isoformat(), "expires_at": expires_at.isoformat(), "max_uses": int(max_uses)}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _digest_of(grant: models.DelegatedChangeGrant) -> str:
    return scope_digest(owner=grant.owner, executor=grant.executor, operation=grant.operation, devices=grant.devices,
                        permitted_lines=grant.permitted_lines, verification=grant.verification, reason=grant.reason,
                        not_before=grant.not_before, expires_at=grant.expires_at, max_uses=grant.max_uses)


def _audit(grant, *, actor: str, outcome: str, summary: str, **metadata):
    return models.AuditEvent.objects.create(
        event_type=models.AuditEventType.DELEGATED_GRANT_CHANGED, object_type="DelegatedChangeGrant",
        object_id=grant.grant_id if grant is not None else "", actor=actor[:150], summary=summary[:255], outcome=outcome[:16],
        metadata={"grant": grant.grant_id if grant is not None else None, **metadata})


def state(grant: models.DelegatedChangeGrant, *, now: datetime | None = None) -> str:
    now = now or timezone.now()
    if grant.revoked_at is not None:
        return "REVOKED"
    if now < grant.not_before:
        return "NOT_YET_VALID"
    if now >= grant.expires_at:
        return "EXPIRED"
    if used_count(grant) >= grant.max_uses:
        return "EXHAUSTED"
    return "ACTIVE"


def used_count(grant) -> int:
    return grant.uses.filter(admitted=True, step__in=_scopes()[grant.operation].apply_steps).count()


# ------------------------------------------------------------------------------------------------------------ issue
def issue(owner_user, *, executor: str, operation: str, devices, permitted_lines, verification: str, reason: str,
          not_before: datetime | None = None, expires_at: datetime, max_uses: int, now: datetime | None = None):
    now = now or timezone.now()
    owner = getattr(owner_user, "get_username", lambda: "")()
    if not owner or not getattr(owner_user, "is_authenticated", False) or not getattr(owner_user, "is_active", False):
        raise GrantRefused("OWNER_NOT_AUTHENTICATED")
    if not user_can(owner_user, Action.APPROVE):
        raise GrantRefused("OWNER_NOT_AUTHORIZED", "issuing a delegated grant requires APPROVE")
    if owner in executors():
        raise GrantRefused("OWNER_IS_EXECUTOR", "an automation principal cannot delegate to itself")
    if executor not in executors():
        raise GrantRefused("EXECUTOR_NOT_CONFIGURED", f"{executor!r} is not a configured automation executor")
    executor_user = get_user_model().objects.filter(username=executor, is_active=True).first()
    if executor_user is None:
        raise GrantRefused("EXECUTOR_NOT_CONFIGURED", f"no active NMAS account {executor!r}")
    if user_can(executor_user, Action.APPROVE) or executor_user.is_superuser:
        raise GrantRefused("EXECUTOR_CAN_APPROVE", "an executor that can approve would collapse separation of duties")
    scope = _scopes().get(operation)
    if scope is None:
        raise GrantRefused("OPERATION_UNSUPPORTED", operation)
    devices = sorted({str(d).strip() for d in devices if str(d).strip()})
    if not devices or not set(devices) <= set(scope.devices):
        raise GrantRefused("DEVICES_OUT_OF_SCOPE", f"allowed: {', '.join(scope.devices)}")
    lines = [str(line).rstrip() for line in permitted_lines if str(line).strip()]
    if not lines or len(set(lines)) != len(lines):
        raise GrantRefused("LINES_REQUIRED", "list each exact permitted line once")
    bad = [line for line in lines if not line.startswith(scope.line_prefixes) or "<provider:" in line or "\n" in line]
    if bad:
        raise GrantRefused("LINES_OUT_OF_SCOPE", f"not allowlisted for {operation}: {bad[0]!r}")
    if verification not in models.DELEGATED_GRANT_VERIFICATION:
        raise GrantRefused("VERIFICATION_INVALID", verification)
    reason = (reason or "").strip()
    if not reason:
        raise GrantRefused("REASON_REQUIRED")
    not_before = not_before or now
    if expires_at <= not_before or expires_at <= now or expires_at - not_before > MAX_VALIDITY:
        raise GrantRefused("WINDOW_INVALID", f"the window must end in the future and last at most {MAX_VALIDITY}")
    if not 1 <= int(max_uses) <= MAX_USES:
        raise GrantRefused("USES_INVALID", f"1..{MAX_USES}")
    digest = scope_digest(owner=owner, executor=executor, operation=operation, devices=devices, permitted_lines=lines,
                          verification=verification, reason=reason[:200], not_before=not_before, expires_at=expires_at,
                          max_uses=max_uses)
    with transaction.atomic():
        grant = models.DelegatedChangeGrant(owner=owner, executor=executor, operation=operation, devices=devices,
                                            permitted_lines=lines, verification=verification, reason=reason[:200],
                                            not_before=not_before, expires_at=expires_at, max_uses=int(max_uses),
                                            scope_digest=digest)
        grant.save()
        _audit(grant, actor=owner, outcome="issued", summary=f"{grant.grant_id} issued by {owner} to {executor}: "
               f"{operation} on {', '.join(devices)}", operation=operation, devices=devices, permitted_lines=lines,
               verification=verification, executor=executor, not_before=not_before.isoformat(),
               expires_at=expires_at.isoformat(), max_uses=int(max_uses), scope_digest=digest)
    return grant


# ----------------------------------------------------------------------------------------------------------- revoke
def revoke(ref, actor_user, *, reason: str, now: datetime | None = None):
    actor = getattr(actor_user, "get_username", lambda: "")()
    with transaction.atomic():
        grant = models.DelegatedChangeGrant.objects.select_for_update().filter(pk=parse_ref(ref)).first()
        if grant is None:
            raise GrantRefused("GRANT_UNKNOWN")
        if not actor or not (actor == grant.owner or user_can(actor_user, Action.APPROVE)
                             or user_can(actor_user, Action.SECURITY_ADMIN)):
            raise GrantRefused("NOT_AUTHORIZED", "only the owner, an approver or a security admin may revoke")
        if grant.revoked_at is not None:
            raise GrantRefused("GRANT_REVOKED", "already revoked")
        grant.revoked_at, grant.revoked_by = now or timezone.now(), actor
        grant.revoke_reason = (reason or "").strip()[:200] or "revoked"
        grant.save()
        _audit(grant, actor=actor, outcome="revoked", summary=f"{grant.grant_id} revoked by {actor}", reason=grant.revoke_reason)
    return grant


# -------------------------------------------------------------------------------------------------------- authorize
def authorize(ref, *, executor: str, operation: str, device: str, step: str, lines=(), now: datetime | None = None):
    """Admit one step of the executor's work under the grant, or raise GrantRefused.  Both outcomes are recorded."""
    now = now or timezone.now()
    lines = [str(line).rstrip() for line in lines]
    with transaction.atomic():
        grant = models.DelegatedChangeGrant.objects.select_for_update().filter(pk=parse_ref(ref)).first()
        if grant is None:
            raise GrantRefused("GRANT_UNKNOWN", str(ref))
        codes = _refusals(grant, executor=executor, operation=operation, device=device, step=step, lines=lines, now=now)
        models.DelegatedChangeGrantUse(grant=grant, device=device[:64], step=step[:32], executor=executor[:150],
                                       admitted=not codes, codes=codes, lines=lines).save()
        verb = "admitted" if not codes else "refused"
        _audit(grant, actor=f"{executor} on behalf of {grant.owner}", outcome=verb,
               summary=f"{grant.grant_id} {step} on {device} {verb}{': ' + ', '.join(codes) if codes else ''}",
               executor=executor, owner=grant.owner, device=device, step=step, lines=lines, codes=codes,
               delegated_automation=True)
    if codes:
        raise GrantRefused(codes[0], ", ".join(codes))
    return grant


def _refusals(grant, *, executor, operation, device, step, lines, now) -> list[str]:
    codes = []
    if _digest_of(grant) != grant.scope_digest:
        return ["GRANT_SCOPE_TAMPERED"]
    if grant.revoked_at is not None:
        codes.append("GRANT_REVOKED")
    if now < grant.not_before:
        codes.append("GRANT_NOT_YET_VALID")
    if now >= grant.expires_at:
        codes.append("GRANT_EXPIRED")
    if executor != grant.executor:
        codes.append("GRANT_EXECUTOR_MISMATCH")
    if operation != grant.operation:
        codes.append("GRANT_OPERATION_OUT_OF_SCOPE")
    if device not in grant.devices:
        codes.append("GRANT_DEVICE_OUT_OF_SCOPE")
    if not set(lines) <= set(grant.permitted_lines):
        codes.append("GRANT_LINES_OUT_OF_SCOPE")
    scope = _scopes().get(grant.operation)
    if scope is None or step not in scope.apply_steps + scope.follow_steps:
        codes.append("GRANT_STEP_OUT_OF_SCOPE")
    elif step in scope.apply_steps and used_count(grant) >= grant.max_uses:
        codes.append("GRANT_USES_EXHAUSTED")
    elif step in scope.follow_steps and not grant.uses.filter(admitted=True, device=device, step__in=scope.apply_steps).exists():
        codes.append("GRANT_NO_APPLY_UNDER_GRANT")
    return codes


def summary(grant, *, now: datetime | None = None) -> dict:
    return {"grant": grant.grant_id, "state": state(grant, now=now), "owner": grant.owner, "executor": grant.executor,
            "operation": grant.operation, "devices": grant.devices, "permitted_lines": grant.permitted_lines,
            "verification": grant.verification, "not_before": grant.not_before.isoformat(),
            "expires_at": grant.expires_at.isoformat(), "max_uses": grant.max_uses, "used": used_count(grant),
            "scope_digest": grant.scope_digest}
