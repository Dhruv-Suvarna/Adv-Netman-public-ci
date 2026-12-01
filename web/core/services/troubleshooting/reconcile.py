"""Engineer reconciliation of an escalated route-source (``RSRC``) monitoring case against fresh live evidence.

Intake never auto-closes ``RSRC`` cases: a learned route-count collapse can only be cleared by an engineer.  This module is
that engineer's step, held to the same evidence bar intake applies to link cases (``Intake._close_cleared``):

- the case is open, was opened by monitoring, carries ``RSRC:<device>:<af>:<source>``, and was not ``AUTO_REMEDIATE``;
- no AI handoff is OPEN, no remediation plan is in flight, no execution lock is held on the device, no maintenance is active;
- two fresh read-only route-summary reads, ``confirm_seconds`` apart, both show the source back at or above the baseline count
  recorded in the case's own deterministic classification;
- when route intent is bound on the running intake, a fresh route-intent pass is HEALTHY for every expectation on the device;
- every protected flow is measured at 0 % loss.

Age is never a reason to close.  When every check passes, the case closes ``UNRESOLVED`` with ``cleared_externally=true`` and
``nmas_performed_repair=false``.  It is never ``RESOLVED_VERIFIED``, because NMAS did not repair it.  Any failed check retains the
case.  A still-present or unreadable condition is escalated to the engineer by email, with coded reasons.  A dry run writes nothing.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from ... import models
from . import faults
from . import intake
from . import notify
from . import repository as repo

ACTOR_NAME = "nmas-engineer-reconcile"
SCHEMA = "nmas.troubleshooting.case-reconciliation/1"


@dataclass
class ReconcileDeps:
    route_sources: Callable[[str, Any], dict | None] = intake.read_route_sources
    route_intent: Callable[[], dict | None] | None = None        # -> route_intent_pass record, or None when unbound
    flows: Callable[[], list[dict]] = intake._protected_flows     # pylint: disable=protected-access
    measure: Callable[[list[dict]], dict] = intake._measure_flows  # pylint: disable=protected-access
    maintenance: Callable[[list[str]], str] = intake.maintenance_reason
    notify: Callable[[str, str], Any] = notify.send
    sleep: Callable[[float], None] = time.sleep
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)
    confirm_seconds: float = 30.0


@dataclass
class Verdict:
    case_id: str
    outcome: str = "RETAIN"                  # CLOSE_CLEARED_EXTERNALLY | RETAIN | ESCALATE | REFUSED
    reasons: list[str] = field(default_factory=list)
    checks: dict = field(default_factory=dict)
    applied: bool = False
    closed_state: str = ""

    def as_dict(self) -> dict:
        return {"schema": SCHEMA, "case": self.case_id, "outcome": self.outcome, "reasons": self.reasons,
                "checks": self.checks, "applied": self.applied, "closed_state": self.closed_state}


def default_route_intent_check() -> dict | None:
    """One fresh route-intent pass bound exactly as the running intake unit is (``None`` when the unit binds no intent)."""
    binding = intake.unit_route_intent_binding()
    if not binding.get("bound"):
        return None
    cfg = intake.IntakeConfig.from_settings()
    cfg.route_intent_path = binding["intent_file"]
    cfg.topology_revision = binding["topology_revision"]
    try:
        cfg.route_intent_max_age_seconds = int(binding.get("max_age_seconds") or cfg.route_intent_max_age_seconds)
    except ValueError:
        pass
    engine = intake.Intake(cfg=cfg)
    _incidents, records = engine._intent_route_incidents(datetime.now(timezone.utc))   # pylint: disable=protected-access
    return records[0] if records else {"state": "ERROR", "error_code": "NO_ROUTE_INTENT_RECORD"}


def _baseline(case: models.TsCase) -> tuple[int | None, str]:
    ev = case.evidence_refs.filter(source_type="deterministic_classification").order_by("created_at").first()
    if ev is None or ev.raw_blob is None:
        return None, "BASELINE_EVIDENCE_MISSING"
    try:
        doc = json.loads(ev.raw_blob.content)
        return int(doc["classification"]["evidence"]["baseline_count"]), ev.evidence_id
    except (ValueError, KeyError, TypeError):
        return None, "BASELINE_EVIDENCE_UNPARSEABLE"


def reconcile(case_id: str, *, apply: bool = False, cause_case: str = "", note: str = "",
              deps: ReconcileDeps | None = None) -> Verdict:
    deps = deps or ReconcileDeps(route_intent=default_route_intent_check)
    v = Verdict(case_id)
    case = models.TsCase.objects.filter(case_id=case_id).first()
    if case is None:
        v.outcome, v.reasons = "REFUSED", ["CASE_NOT_FOUND"]
        return v
    if case.state in models.TS_TERMINAL_CASE_STATES:
        v.outcome, v.reasons = "REFUSED", [f"CASE_ALREADY_TERMINAL {case.state}"]
        return v
    parts = (case.trigger_ref or "").split(":")
    if case.trigger_source != intake.TRIGGER_SOURCE or len(parts) != 4 or parts[0] != "RSRC":
        v.outcome, v.reasons = "REFUSED", [f"UNSUPPORTED_CASE {case.trigger_source}/{case.trigger_ref or '-'} (RSRC monitoring cases only)"]
        return v
    _, device, af, source = parts
    decision = models.TsAuditEvent.objects.filter(case=case, action="REMEDIATION_DECISION").order_by("seq").first()
    if decision is None or decision.result == faults.AUTO_REMEDIATE:
        v.outcome, v.reasons = "REFUSED", ["NOT_AN_ESCALATED_CASE (policy recovery owns AUTO cases)"]
        return v

    blockers = []
    if models.TsAIHandoff.objects.filter(case=case, status="OPEN").exists():
        blockers.append("AI_HANDOFF_OPEN")
    if models.TsRemediationPlan.objects.filter(case=case, status__in=intake.IN_FLIGHT_PLAN_STATES).exists():
        blockers.append("REMEDIATION_PLAN_IN_FLIGHT")
    if models.ExecutionDeviceLock.objects.filter(device=device).exists():
        blockers.append("DEVICE_EXECUTION_LOCK_HELD")
    maintenance = deps.maintenance([device])
    if maintenance:
        blockers.append(f"MAINTENANCE_ACTIVE ({maintenance})")
    cause = None
    if cause_case:
        cause = models.TsCase.objects.filter(case_id=cause_case).first()
        if cause is None:
            blockers.append("CAUSE_CASE_NOT_FOUND")
        elif cause.state not in models.TS_TERMINAL_CASE_STATES:
            blockers.append(f"CAUSE_CASE_STILL_OPEN {cause.state}")
    v.checks["blockers"] = blockers

    baseline, baseline_ref = _baseline(case)
    v.checks["baseline"] = {"count": baseline, "evidence": baseline_ref, "kind": "LEARNED_BASELINE recorded at case open"}
    cfg = intake.IntakeConfig.from_settings()
    reads = []
    for i in range(2):
        if i:
            deps.sleep(deps.confirm_seconds)
        doc = deps.route_sources(device, cfg)
        count = ((doc or {}).get(af) or {}).get(source) if doc else None
        reads.append({"at": deps.now().isoformat(), "count": count, "readable": count is not None})
    v.checks["route_source_reads"] = reads
    restored = baseline is not None and all(r["count"] is not None and r["count"] >= baseline for r in reads)
    unreadable = any(not r["readable"] for r in reads) or baseline is None

    intent = deps.route_intent() if deps.route_intent else None
    if intent is None:
        v.checks["route_intent"] = {"state": "NOT_BOUND"}
        intent_ok = True
    else:
        device_items = [i for i in intent.get("items") or [] if i.get("device") == device]
        v.checks["route_intent"] = {"state": intent.get("state"), "pass_id": intent.get("pass_id"),
                                    "error_code": intent.get("error_code"), "routes": intent.get("routes"),
                                    "device_items": device_items}
        intent_ok = intent.get("state") == "HEALTHY" and not device_items

    flows = deps.flows() or []
    measured = deps.measure(flows) if flows else {}
    flows_ok = bool(measured) and all(m.get("loss_pct") == 0.0 for m in measured.values())
    v.checks["protected_flows"] = {k: {"loss_pct": m.get("loss_pct")} for k, m in measured.items()}

    if blockers:
        v.outcome, v.reasons = "RETAIN", blockers
    elif unreadable:
        v.outcome, v.reasons = "ESCALATE", ["INSUFFICIENT_EVIDENCE: route source unreadable or baseline missing"]
    elif not restored:
        v.outcome, v.reasons = "ESCALATE", [f"CONDITION_PRESENT: {device} {af} {source} below baseline {baseline}"]
    elif not intent_ok:
        v.outcome, v.reasons = "ESCALATE", [f"ROUTE_INTENT_NOT_HEALTHY: {v.checks['route_intent']['state']}"]
    elif not flows_ok:
        v.outcome, v.reasons = "ESCALATE", ["PROTECTED_FLOWS_NOT_VERIFIED"]
    else:
        v.outcome = "CLOSE_CLEARED_EXTERNALLY"
        v.reasons = [f"{device} {af} {source} restored to >= baseline {baseline} on two reads {deps.confirm_seconds:.0f}s apart",
                     "route intent healthy" if intent is not None else "route intent not bound",
                     "protected flows 0% loss"]
    if not apply:
        return v

    now = deps.now()
    actor = repo.Actor(ACTOR_NAME, "user", tenant=case.tenant, devices=frozenset(repo._case_devices(case)))  # pylint: disable=protected-access
    evidence_doc = {"schema": SCHEMA, "case": case.case_id, "fingerprint": case.trigger_ref, "checks": v.checks,
                    "outcome": v.outcome, "reasons": v.reasons, "cause_case": cause_case or None, "note": note[:500]}
    ev = repo.store_evidence(actor, case, source_type="engineer_reconciliation", device=device,
                             command_or_api="read-only route summary x2; route-intent pass; protected-flow probes",
                             adapter=ACTOR_NAME, parser="reconcile", parser_version="1", collected_at=now,
                             raw=json.dumps(evidence_doc, sort_keys=True, default=str))
    if v.outcome == "CLOSE_CLEARED_EXTERNALLY":
        disposition = {"outcome": "SAFE_NON_REMEDIATION", "remediation_decision": decision.result,
                       "fault_category": (case.service_intent or {}).get("fault_category", ""),
                       "cleared_externally": True, "nmas_performed_repair": False, "verified_at": now.isoformat(),
                       "closed_by": "engineer reconciliation (nmas_ts_reconcile_case)",
                       "route_source": {"device": device, "af": af, "source": source, "baseline": baseline,
                                        "observed": [r["count"] for r in reads]},
                       "route_intent": v.checks["route_intent"].get("state"),
                       "route_intent_pass_id": v.checks["route_intent"].get("pass_id"),
                       "protected_flows": v.checks["protected_flows"], "protected_flows_baseline_ok": True,
                       "cause_case": cause_case or None,
                       "root_cause_status": "EXTERNAL_CAUSE_CORRELATED" if cause is not None else "UNDETERMINED",
                       "note": note[:500], "evidence_ids": [ev.evidence_id]}
        repo.audit(actor, case, "FAULT_CLEARED_VERIFIED", decision=v.reasons[0][:200], result="VERIFIED",
                   rationale=json.dumps(disposition, default=str)[:3000], evidence_ids=[ev.evidence_id], now=now)
        repo.close_case(actor, case, "UNRESOLVED", disposition=disposition, now=now)
        v.closed_state = "UNRESOLVED"
        deps.notify(f"[NMAS] {case.case_id}: route-source fault cleared externally (no NMAS change)",
                    f"{case.trigger_ref} is back at or above its baseline; route intent and protected flows verified.\n"
                    f"Closed UNRESOLVED with cleared_externally=true by engineer reconciliation. Cause case: {cause_case or 'none'}.\n")
    else:
        repo.audit(actor, case, "ENGINEER_RECONCILIATION", decision=f"{v.outcome}: {'; '.join(v.reasons)}"[:200],
                   result=v.outcome, rationale=json.dumps(evidence_doc, default=str)[:3000], evidence_ids=[ev.evidence_id], now=now)
        if v.outcome == "ESCALATE":
            deps.notify(f"[NMAS] {case.case_id}: reconciliation escalated ({v.reasons[0][:80]})",
                        f"{case.trigger_ref} was re-verified and is NOT cleared: {'; '.join(v.reasons)}.\nThe case stays open for an engineer.\n")
    v.applied = True
    return v


# ------------------------------------------------------------------------------------------------ stalled operator/AI cases
STALE_SCHEMA = "nmas.troubleshooting.stale-case-reconciliation/1"
STALE_STATES = ("OPEN", "TESTING", "AI_INVESTIGATING")             # never REMEDIATING / VERIFYING: those carry live work
EXPIRABLE_PLAN_STATES = ("PROPOSED", "RISK_ASSESSED", "DRY_RUN_PASS")            # never authorized: expired with the case
LIVE_PLAN_STATES = ("APPROVED", "PREAUTHORIZED", "PRECHECK_PASS", "EXECUTING", "VERIFYING", "SOAKING", "INTERRUPTED")
NOT_MUTATED = ("BLOCKED", "FAILED_NO_MUTATION")


@dataclass
class StaleDeps:
    """Read-only live I/O of a stale-case reconciliation (tests inject fakes)."""
    recovery: Any = None                                            # recovery.RecoveryDeps: snapshot + intent readers
    flows: Callable[[], list[dict]] = intake._protected_flows       # pylint: disable=protected-access
    measure: Callable[[list[dict]], dict] = intake._measure_flows   # pylint: disable=protected-access
    maintenance: Callable[[list[str]], str] = intake.maintenance_reason
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)


def _repair_of(case: models.TsCase) -> tuple[dict | None, str]:
    """(operation, change id) of the verified repair in a RESOLVED_VERIFIED case, from its APPLIED/SUCCEEDED execution."""
    for ex in models.TsActionExecution.objects.filter(case=case, status__in=("APPLIED", "SUCCEEDED")).order_by("-executed_at"):
        intent = ex.command_or_intent or {}
        if isinstance(intent.get("operation"), dict):
            return intent["operation"], str(intent.get("change_id") or "")
    return None, ""


def _fresh_state(op: dict, rdeps) -> dict:
    """Re-read the repaired target now (read-only snapshot) and judge it with the registered script that repairs that kind."""
    from . import recovery, remediations  # noqa: PLC0415 - recovery imports this package's siblings

    script = remediations.script_for_operation(op)
    if script is None:
        return {"readable": False, "reason": f"NO_REGISTERED_SCRIPT for {op.get('kind')}"}
    scope = {"device": op.get("device"), "interface": op.get("interface")}
    snapshot, error = rdeps.snapshot(scope["device"], ACTOR_NAME)
    if snapshot is None:
        return {"readable": False, "reason": f"SNAPSHOT_UNAVAILABLE {error or ''}".strip()}
    pre = script.observe(snapshot, scope)
    intended, observed = recovery.script_states(script, rdeps, scope, pre)
    observed = observed or {"up": "admin_up", "down": "admin_down"}.get(str(pre.get("admin")))
    return {"readable": True, "script": script.id, "intended": intended, "observed": observed, "fixed": script.fixed(snapshot, scope),
            "snapshot_id": str(snapshot.snapshot_id), "captured_at": getattr(snapshot, "captured_at", None)}


def reconcile_stale(case_id: str, *, actor_name: str, note: str, superseded_by: str = "", apply: bool = False,
                    deps: StaleDeps | None = None) -> Verdict:
    """Reconcile a stalled operator/AI case (OPEN, TESTING or AI_INVESTIGATING with no live work), never because of its age.

    ``superseded_by`` names a later RESOLVED_VERIFIED case whose verified repair targets a device in this case's scope: the case
    closes ``UNRESOLVED`` (``SUPERSEDED_BY_VERIFIED_REPAIR``; this case performed no repair) only when a FRESH read-only snapshot
    shows that target in its intended state and every protected flow measures 0 % loss.  Without ``superseded_by`` the case may
    close only when it never asserted a fault (no plan, no SUPPORTED hypothesis): ``UNRESOLVED`` ``INCONCLUSIVE_CLOSED``, or
    ``EXTERNALLY_BLOCKED`` ``HANDOFF_NEVER_RETURNED`` from OPEN.  Its open plans are EXPIRED and open AI handoffs ESCALATED; the
    engineer's ``note`` is required.  A dry run writes nothing."""
    from . import ai  # noqa: PLC0415
    from . import governance as gov  # noqa: PLC0415
    from . import recovery  # noqa: PLC0415

    deps = deps or StaleDeps()
    rdeps = deps.recovery or recovery.RecoveryDeps()
    v = Verdict(case_id)
    case = models.TsCase.objects.filter(case_id=case_id).first()
    if case is None or case.state in models.TS_TERMINAL_CASE_STATES or case.state not in STALE_STATES:
        v.outcome, v.reasons = "REFUSED", ["CASE_NOT_FOUND" if case is None else f"CASE_STATE_NOT_RECONCILABLE {case.state}"]
        return v
    if not actor_name or not note.strip():
        v.outcome, v.reasons = "REFUSED", ["ENGINEER_AND_NOTE_REQUIRED"]
        return v
    devices = sorted(repo._case_devices(case))  # pylint: disable=protected-access
    plans = list(models.TsRemediationPlan.objects.filter(case=case).order_by("id"))
    handoffs = list(models.TsAIHandoff.objects.filter(case=case, status="OPEN").order_by("id"))
    blockers = [f"PLAN_IN_FLIGHT {p.record_id} {p.status}" for p in plans if p.status in LIVE_PLAN_STATES]
    blockers += [f"DEVICE_EXECUTION_LOCK_HELD {d}" for d in devices if models.ExecutionDeviceLock.objects.filter(device=d).exists()]
    maintenance = deps.maintenance(devices) if devices else ""
    if maintenance:
        blockers.append(f"MAINTENANCE_ACTIVE ({maintenance})")
    v.checks = {"state": case.state, "devices": devices, "blockers": blockers,
                "expire_plans": [p.record_id for p in plans if p.status in EXPIRABLE_PLAN_STATES],
                "close_handoffs": [h.record_id for h in handoffs]}
    close_state, disposition = "", {}
    if blockers:
        v.outcome, v.reasons = "RETAIN", blockers
    elif superseded_by:
        later = models.TsCase.objects.filter(case_id=superseded_by).first()
        op, change_id = _repair_of(later) if later is not None else (None, "")
        problem = ("SUPERSEDING_CASE_NOT_FOUND" if later is None else
                   f"SUPERSEDING_CASE_NOT_VERIFIED {later.state}" if later.state != "RESOLVED_VERIFIED" else
                   "SUPERSEDING_CASE_OPENED_EARLIER" if later.opened_at <= case.opened_at else
                   "SUPERSEDING_CASE_HAS_NO_VERIFIED_REPAIR" if op is None else
                   f"REPAIR_OUTSIDE_CASE_SCOPE {op.get('device')}" if op.get("device") not in devices else "")
        if problem:
            v.outcome, v.reasons = "REFUSED", [problem]
            return v
        fresh = _fresh_state(op, rdeps)
        flows = deps.flows() or []
        measured = deps.measure(flows) if flows else {}
        flows_ok = bool(measured) and all(m.get("loss_pct") == 0.0 for m in measured.values())
        v.checks.update(superseded_by=superseded_by, repair={"operation": op, "change": change_id}, fresh=fresh,
                        protected_flows={k: {"loss_pct": m.get("loss_pct")} for k, m in measured.items()})
        if not fresh.get("readable"):
            v.outcome, v.reasons = "ESCALATE", [f"INSUFFICIENT_EVIDENCE: {fresh.get('reason')}"]
        elif not fresh["fixed"] or fresh["intended"] is None or fresh["observed"] != fresh["intended"]:
            v.outcome, v.reasons = "ESCALATE", [f"CONDITION_PRESENT: {op.get('device')} {op.get('interface')} observed "
                                                f"{fresh['observed']} intended {fresh['intended']}"]
        elif not flows_ok:
            v.outcome, v.reasons = "ESCALATE", ["PROTECTED_FLOWS_NOT_VERIFIED"]
        else:
            v.outcome = "CLOSE_SUPERSEDED"
            v.reasons = [f"{op.get('device')} {op.get('interface')} {fresh['observed']} (intended) on a fresh snapshot; repaired by "
                         f"{change_id} in {superseded_by}", "protected flows 0% loss"]
            close_state = "UNRESOLVED" if case.state != "OPEN" else "EXTERNALLY_BLOCKED"
            disposition = {"outcome": "SUPERSEDED_BY_VERIFIED_REPAIR", "superseded_by": superseded_by, "repair_change": change_id,
                           "repair_operation": op, "nmas_performed_repair": False, "cleared_externally": True,
                           "fresh_snapshot": fresh.get("snapshot_id"), "protected_flows": v.checks["protected_flows"]}
    else:
        asserted = [p.record_id for p in plans] + list(models.TsHypothesis.objects.filter(case=case, state__in=("SUPPORTED", "CONFIRMED"))
                                                       .values_list("record_id", flat=True))
        if asserted:
            v.outcome, v.reasons = "RETAIN", [f"FAULT_ASSERTED {', '.join(asserted)} (name the superseding repair case)"]
        else:
            v.outcome = "CLOSE_INCONCLUSIVE"
            v.reasons = ["no fault was asserted (no plan, no supported hypothesis); closed on the engineer's note"]
            close_state = "EXTERNALLY_BLOCKED" if case.state == "OPEN" else "UNRESOLVED"
            disposition = {"outcome": "HANDOFF_NEVER_RETURNED" if case.state == "OPEN" else "INCONCLUSIVE_CLOSED",
                           "nmas_performed_repair": False, "fault_asserted": False}
    if not apply or not close_state:
        if apply:
            v.applied = True
            _note(case, actor_name, v, note, deps.now())
        return v

    now = deps.now()
    actor = repo.Actor(actor_name, "user", tenant=case.tenant, devices=frozenset(devices))
    ev = _note(case, actor_name, v, note, now)
    for plan in plans:
        if plan.status in EXPIRABLE_PLAN_STATES:
            gov._set_status(actor, plan, "EXPIRED", f"case reconciled {v.outcome}: {v.reasons[0]}"[:250], now=now)  # pylint: disable=protected-access
    disposition.update(closed_by=f"engineer reconciliation by {actor_name} (nmas_ts_reconcile_case --stale)", note=note[:500],
                       evidence_ids=[ev.evidence_id], verified_at=now.isoformat(), age_was_not_a_reason=True)
    repo.close_case(actor, case, close_state, disposition=disposition, now=now)
    for handoff in handoffs:
        ai.close_handoff(actor, handoff.record_id, status="ESCALATED", reason=f"case reconciled {v.outcome} ({close_state})", now=now)
    v.applied, v.closed_state = True, close_state
    return v


def _note(case, actor_name: str, v: Verdict, note: str, now):
    actor = repo.Actor(actor_name, "user", tenant=case.tenant, devices=frozenset(repo._case_devices(case)))  # pylint: disable=protected-access
    doc = {"schema": STALE_SCHEMA, "case": case.case_id, "outcome": v.outcome, "reasons": v.reasons, "checks": v.checks, "note": note[:500]}
    ev = repo.store_evidence(actor, case, source_type="engineer_reconciliation", device=(v.checks.get("devices") or [""])[0],
                             command_or_api="stale-case reconciliation (read-only snapshot; protected-flow probes)", adapter=ACTOR_NAME,
                             parser="reconcile", parser_version="1", collected_at=now, raw=json.dumps(doc, sort_keys=True, default=str))
    repo.audit(actor, case, "ENGINEER_RECONCILIATION", decision=f"{v.outcome}: {'; '.join(v.reasons)}"[:200], result=v.outcome,
               rationale=json.dumps(doc, default=str)[:3000], evidence_ids=[ev.evidence_id], now=now)
    return ev


# ----------------------------------------------------------------------------------------- execution outcome amendment
AMEND_SCHEMA = "nmas.troubleshooting.execution-amendment/1"


def amend_not_applied(plan_id: str, *, actor_name: str, note: str, apply: bool = False, now: datetime | None = None) -> dict:
    """Record, as an append-only amendment, that an ABORTED_UNRESTORED plan in fact changed nothing: its Change Engine run ended
    BLOCKED / FAILED_NO_MUTATION and left no Configlet execution result.  The plan, the execution and the run stay as recorded;
    the corrected interpretation is an audit event plus an evidence document on the case.  A dry run writes nothing."""
    now = now or datetime.now(timezone.utc)
    out: dict = {"schema": AMEND_SCHEMA, "plan": plan_id, "applied": False}
    plan = models.TsRemediationPlan.objects.filter(record_id=plan_id).select_related("case").first()
    if plan is None or plan.status != "ABORTED_UNRESTORED":
        return {**out, "outcome": "REFUSED", "reasons": ["PLAN_NOT_FOUND" if plan is None else f"PLAN_STATUS {plan.status}"]}
    if not actor_name or not note.strip():
        return {**out, "outcome": "REFUSED", "reasons": ["ENGINEER_AND_NOTE_REQUIRED"]}
    if models.TsAuditEvent.objects.filter(case=plan.case, action="EXECUTION_OUTCOME_AMENDED", operation=plan.record_id).exists():
        return {**out, "outcome": "ALREADY_AMENDED", "reasons": []}
    executions = list(models.TsActionExecution.objects.filter(plan=plan))
    findings = []
    for ex in executions:
        change_id = str((ex.command_or_intent or {}).get("change_id") or "")
        change = models.Change.objects.filter(change_id=change_id).first()
        runs = list(change.execution_runs.all()) if change else []
        results = sum(r.results.count() for r in runs)
        findings.append({"execution": ex.record_id, "recorded_status": ex.status, "change": change_id,
                         "runs": [{"run": str(r.run_id), "outcome": r.outcome, "blockers": (r.summary or {}).get("blockers")} for r in runs],
                         "configlet_results": results, "observed_effect": ex.observed_effect})
    proven = bool(findings) and all(f["runs"] and all(r["outcome"] in NOT_MUTATED for r in f["runs"]) and f["configlet_results"] == 0
                                    for f in findings)
    out.update(findings=findings, outcome="AMEND_NOT_APPLIED" if proven else "REFUSED",
               reasons=["every Change Engine run ended before any device write and left no Configlet result"] if proven
               else ["NOT_PROVEN: a run mutated or is missing"],
               corrected_interpretation="NOT_APPLIED (no device write; nothing to restore)" if proven else None)
    if not (apply and proven):
        return out
    actor = repo.Actor(actor_name, "user", tenant=plan.case.tenant, devices=frozenset(repo._case_devices(plan.case)))  # pylint: disable=protected-access
    doc = {**out, "note": note[:500], "original_status": plan.status, "amended_at": now.isoformat()}
    ev = repo.store_evidence(actor, plan.case, source_type="engineer_reconciliation", device=(plan.operations or [{}])[0].get("device", ""),
                             command_or_api="Change Engine run + Configlet results (database read)", adapter=ACTOR_NAME,
                             parser="reconcile", parser_version="1", collected_at=now, raw=json.dumps(doc, sort_keys=True, default=str))
    repo.audit(actor, plan.case, "EXECUTION_OUTCOME_AMENDED", decision=f"{plan.record_id}: ABORTED_UNRESTORED read as NOT_APPLIED",
               result="AMENDED", risk=plan.risk, operation=plan.record_id, rationale=json.dumps(doc, default=str)[:3000],
               evidence_ids=[ev.evidence_id], now=now)
    out["applied"] = True
    return out
