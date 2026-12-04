"""Owner-delegated change grants (core.services.delegated_grants): list, issue, detail, revoke.

Issuing and revoking are APPROVE decisions taken by the authenticated, MFA-verified website user (the middleware enforces
both before a view runs); the service re-checks the permission and refuses an executor that could approve.  Pages read the
NMAS database only; nothing here contacts a device."""

from __future__ import annotations

from datetime import timedelta

from django.http import Http404
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from . import models
from .services.credentials import r1_pilot as eos
from .services import delegated_grants as grants
from .services.identity import policy

TONE = {"ACTIVE": "success", "NOT_YET_VALID": "info", "EXPIRED": "neutral", "EXHAUSTED": "neutral", "REVOKED": "danger"}


def _grant_or_404(pk):
    grant = models.DelegatedChangeGrant.objects.filter(pk=pk).first()
    if grant is None:
        raise Http404("No such grant.")
    return grant


@require_GET
def grant_list(request):
    now = timezone.now()
    rows = [{"grant": g, "state": grants.state(g, now=now), "tone": TONE.get(grants.state(g, now=now), "neutral"),
             "used": grants.used_count(g)} for g in models.DelegatedChangeGrant.objects.all()[:200]]
    return render(request, "core/grants/list.html", {"page_title": "Delegated change grants", "page_key": "automation",
                                                     "rows": rows, "actions": policy.user_actions(request.user)})


def _defaults() -> dict:
    return {"executor": (grants.executors() or ("",))[0], "operation": "ceos-mfa-reconcile",
            "devices": list(eos.FLEET_ROLLOUT_DEVICES), "lines": "aaa authorization exec default local group NMAS-HUMAN-MFA none",
            "verification": "HUMAN", "reason": "", "hours": "4", "max_uses": str(len(eos.FLEET_ROLLOUT_DEVICES))}


@require_http_methods(["GET", "POST"])
def grant_issue(request):
    values, error = _defaults(), None
    if request.method == "POST":
        values = {"executor": request.POST.get("executor", "").strip(), "operation": request.POST.get("operation", "").strip(),
                  "devices": request.POST.getlist("devices"), "lines": request.POST.get("lines", ""),
                  "verification": request.POST.get("verification", "").strip(), "reason": request.POST.get("reason", "").strip(),
                  "hours": request.POST.get("hours", "").strip(), "max_uses": request.POST.get("max_uses", "").strip()}
        if request.POST.get("confirm") != "on":
            error = "Tick the confirmation: you are approving this exact scope once, for the executor to run on your behalf."
        else:
            try:
                hours, uses = float(values["hours"]), int(values["max_uses"])
                now = timezone.now()
                grant = grants.issue(request.user, executor=values["executor"], operation=values["operation"],
                                     devices=values["devices"], permitted_lines=values["lines"].splitlines(),
                                     verification=values["verification"], reason=values["reason"],
                                     not_before=now, expires_at=now + timedelta(hours=hours), max_uses=uses, now=now)
                return redirect("core:grant_detail", pk=grant.pk)
            except ValueError:
                error = "Hours and uses must be numbers."
            except grants.GrantRefused as refused:
                error = f"Refused: {refused}"
    return render(request, "core/grants/issue.html", {
        "page_title": "Issue a delegated grant", "page_key": "automation", "values": values, "error": error,
        "executors": grants.executors(), "operations": models.DELEGATED_GRANT_OPERATIONS,
        "devices": eos.MANAGED_CEOS_MFA_DEVICES, "max_hours": int(grants.MAX_VALIDITY.total_seconds() // 3600),
        "max_uses": grants.MAX_USES, "actions": policy.user_actions(request.user)})


@require_GET
def grant_detail(request, pk):
    grant = _grant_or_404(pk)
    events = models.AuditEvent.objects.filter(event_type=models.AuditEventType.DELEGATED_GRANT_CHANGED,
                                              object_id=grant.grant_id).order_by("created_at", "pk")
    state = grants.state(grant)
    return render(request, "core/grants/detail.html", {
        "page_title": grant.grant_id, "page_key": "automation", "grant": grant, "state": state,
        "tone": TONE.get(state, "neutral"), "uses": grant.uses.all(), "used": grants.used_count(grant), "events": events,
        "notice": request.GET.get("notice", ""), "actions": policy.user_actions(request.user)})


@require_POST
def grant_revoke(request, pk):
    grant = _grant_or_404(pk)
    try:
        grants.revoke(grant.grant_id, request.user, reason=request.POST.get("reason", ""))
    except grants.GrantRefused as refused:
        return redirect(f"{reverse('core:grant_detail', args=[grant.pk])}?notice={refused.code}")
    return redirect(f"{reverse('core:grant_detail', args=[grant.pk])}?notice=REVOKED")
