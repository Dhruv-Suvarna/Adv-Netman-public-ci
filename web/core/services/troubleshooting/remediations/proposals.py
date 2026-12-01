"""NMAS proposes remediation from its registered scripts: no model or agent authors the operation.

``propose_scripted`` creates the governed plan for one script + scope (idempotent per case/script/scope).  ``propose_for_diagnosis``
turns a deterministic root cause (runbook finding) into scripted proposals.  What happens next is ``recovery``'s: a standing policy
runs it unattended (``recover``); otherwise NMAS derives and shows the exact delta (``prepare_scripted``), a human approves it, and
NMAS executes it (``execute_approved``).
"""

from __future__ import annotations

import json
from datetime import datetime

from .... import models
from .. import governance as gov
from .. import repository as repo
from . import SCRIPTS, coverage_for
from .base import RemediationScript

ACTOR_PREFIX = "nmas-script:"
OPEN_PLAN_STATES = ("PROPOSED", "RISK_ASSESSED", "DRY_RUN_PASS", "APPROVED", "PREAUTHORIZED", "PRECHECK_PASS", "EXECUTING", "VERIFYING", "SOAKING")


def propose_scripted(case, script: RemediationScript, scope: dict, *, evidence_ids: list[str], now: datetime | None = None,
                     ports: gov.Ports | None = None) -> models.TsRemediationPlan:
    """The plan for ``script`` on ``scope`` in ``case``, proposed by NMAS (``nmas-script:<id>``, a system actor).  An open plan for the
    same script and scope is returned unchanged.  Raises ``governance.GovernanceRefused`` when governance refuses the proposal."""
    if SCRIPTS.get(script.id) is not script:
        raise gov.GovernanceRefused("SCRIPT_NOT_REGISTERED", f"{script.id} is not the registered script of that id")
    op = script.operation(scope)
    existing = open_plan_for(case, script, op)
    if existing is not None:
        return existing
    actor = repo.Actor(f"{ACTOR_PREFIX}{script.id}", "system", tenant=case.tenant, devices=frozenset({scope["device"]}))
    plan = gov.propose(actor, case, operations=[op], causal_evidence_ids=list(evidence_ids),
                       rollback_plan={"steps": list(script.rollback_steps)}, addressed_fault=script.addressed_fault(scope),
                       expected_dataplane_effect=f"{script.title} on {scope['device']} {scope.get('interface', '')}".strip(),
                       script={"id": script.id, "version": script.version, "scope": dict(scope)}, ports=ports, now=now)
    repo.audit(actor, case, "SCRIPTED_REMEDIATION_PROPOSED", decision=f"{script.id} v{script.version}", result=plan.status, risk=plan.risk,
               operation=plan.record_id, evidence_ids=plan.evidence_ids, now=now,
               rationale=json.dumps({"scope": scope, "operation": op, "authored_by": "registered NMAS script (no model)"})[:900])
    return plan


def open_plan_for(case, script: RemediationScript, op: dict) -> models.TsRemediationPlan | None:
    """The case's open plan already bound to ``script`` for exactly ``op``, else None (one scripted plan per fault)."""
    for plan in models.TsRemediationPlan.objects.filter(case=case, status__in=OPEN_PLAN_STATES).order_by("id"):
        bound = (plan.approval or {}).get("script") or {}
        if bound.get("id") == script.id and (plan.operations or [None])[0] == op:
            return plan
    return None


def propose_for_diagnosis(case, diagnosis: dict, results: dict, *, now: datetime | None = None) -> dict:
    """Scripted proposals for the deterministic root cause in ``diagnosis`` (engine ``diagnose()`` output; ``results`` are the
    engine's test results by id).  -> {"finding", "coverage", "plans", "refused"}; nothing is proposed for a Manual finding."""
    rc = diagnosis.get("root_cause") or {}
    out: dict = {"finding": rc.get("finding", ""), "coverage": "", "plans": [], "refused": []}
    if diagnosis.get("outcome") != "ROOT_CAUSE_IDENTIFIED_REMEDIATION_PENDING" or not rc.get("finding"):
        return out
    entry = coverage_for(rc["finding"])
    if entry is None:
        out["coverage"] = "UNDOCUMENTED"
        return out
    if not isinstance(entry, RemediationScript):
        out["coverage"] = f"MANUAL:{entry.kind}"
        return out
    out["coverage"] = entry.id
    result = results.get(rc.get("test"))
    for scope in entry.targets(getattr(result, "observed", None) or {}):
        try:
            plan = propose_scripted(case, entry, scope, evidence_ids=list(rc.get("evidence") or getattr(result, "evidence_ids", [])), now=now)
            out["plans"].append(plan.record_id)
        except (gov.GovernanceRefused, repo.AccessDenied, ValueError) as exc:
            out["refused"].append({"scope": scope, "code": getattr(exc, "code", type(exc).__name__), "detail": str(exc)[:300]})
    return out
