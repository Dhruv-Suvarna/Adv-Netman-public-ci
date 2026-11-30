"""Recoverability of a device's (re)onboarding chain -- read-only.

    Isolation -> Bootstrap -> Service credential -> Management VRF channel -> ManagementPath -> Commissioning -> Admission

``chain(name)`` reports, for the device's live registration and its lineage, every stage's state, the rollback route that exists
RIGHT NOW, and the next action.  ``rollback_route`` is the rule the operator and the runbook apply before every disruptive step:
progression is refused when no independent route back exists.

The independent recovery channel of a factory-reset device is its bootstrap path, which owes nothing to the device's own
configuration: DHCP via the trusted relay on the upstream (giaddr = the relay port's production address, leased from the
SEPARATE bootstrap subnet: ``BootstrapNetwork.relay_link_prefixes``) to the isolated NMAS service, and NMAS's SSH to the leased
address.  It needs only the upstream to be managed (an approved HEALTHY path) and the bootstrap network to be valid.
"""

from __future__ import annotations

import ipaddress

from ... import models
from . import transport

S = models.DeviceLifecycleState


def _lineage(device) -> list:
    return list(transport.lineage(device))


def _live(name: str):
    return models.ManagedDevice.objects.filter(name=name).exclude(lifecycle_state__in=tuple(models.DEVICE_LIFECYCLE_TERMINAL)).first()


def _latest(name: str):
    return models.ManagedDevice.objects.filter(name=name).order_by("-pk").first()


def bootstrap_channel(network, upstream: str) -> dict:
    """Is the bootstrap network a valid, separate recovery channel for a device behind ``upstream``?"""
    from ..management import paths
    from ..ztp import policy as ztp_policy

    if network is None:
        return {"ok": False, "reason": "no bootstrap network"}
    problems = [p["code"] + ":" + str((p.get("details") or {}).get("reason", "")) for p in ztp_policy.stored_network_problems(network)]
    relay = ztp_policy.relay_for(network, upstream)
    subnet = ipaddress.IPv4Network(network.ipv4_prefix)
    links = [ipaddress.IPv4Network(p) for p in network.relay_link_prefixes or ()]
    giaddr_ok = bool(relay) and (ipaddress.IPv4Address(relay) in subnet or any(ipaddress.IPv4Address(relay) in link for link in links))
    healthy = models.ManagementPath.objects.filter(device__name=upstream, approval_state=paths.Approval.APPROVED,
                                                   health_state=models.ManagementPathHealth.HEALTHY).exists()
    return {"ok": not problems and giaddr_ok and healthy, "network": network.name, "subnet": network.ipv4_prefix,
            "relay": relay, "relay_links": list(network.relay_link_prefixes or ()), "separate_from_production": bool(links) or not relay,
            "upstream_managed": healthy, "problems": problems}


def rollback_route(device) -> dict:
    """The route back that exists now for ``device`` (or its latest registration)."""
    path = transport.management_path(device) if device is not None else None
    session = models.ZtpSession.objects.filter(device=device).order_by("-id").first() if device is not None else None
    baseline = models.DeviceConfigSnapshot.objects.filter(device__in=_lineage(device)).order_by("-id").first() if device is not None else None
    attachment = (device.attachments.filter(approval_state=models.AttachmentApproval.APPROVED).order_by("-id").first()
                  if device is not None else None)
    channel = bootstrap_channel(session.network if session else None, attachment.upstream_device if attachment else "") \
        if session or attachment else {"ok": False, "reason": "no bootstrap session or attachment"}
    routes = []
    if path is not None:
        routes.append(f"management path {path.path_id} (HEALTHY, {path.vrf or path.path_type})")
    if channel.get("ok"):
        routes.append(f"bootstrap channel {channel['network']} via {channel['relay']} (factory-reset recovery)")
    if baseline is not None:
        routes.append(f"configuration snapshot {baseline.pk} ({baseline.purpose}) of {baseline.device.device_id}")
    return {"routes": routes, "management_path": path.path_id if path else "", "bootstrap_channel": channel,
            "snapshot": baseline.pk if baseline else None, "recoverable": bool(routes)}


def chain(name: str) -> dict:
    device = _live(name) or _latest(name)
    if device is None:
        return {"device": name, "found": False}
    session = models.ZtpSession.objects.filter(device=device).order_by("-id").first()
    policy = models.IsolationPolicy.objects.filter(device=device).order_by("-id").first()
    bcred = transport.credential_transition(device)
    channel = models.ManagementChannel.objects.filter(device=device).order_by("-id").first()
    commissioning = models.CommissioningRecord.objects.filter(device=device).order_by("-id").first()
    path = transport.management_path(device, bcred)
    stages = [
        {"stage": "LINEAGE", "ok": True, "detail": " <- ".join(f"{d.device_id}:{d.origin}:{d.lifecycle_state}" for d in _lineage(device))},
        {"stage": "ISOLATION", "ok": getattr(policy, "state", "") in (models.IsolationState.VERIFIED, "RELEASED"),
         "detail": f"{getattr(policy, 'policy_id', '-')} {getattr(policy, 'state', '-')}"},
        {"stage": "BOOTSTRAP", "ok": getattr(session, "stage", "") == models.ZtpSessionStage.BOOTSTRAPPED,
         "detail": f"{getattr(session, 'session_id', '-')} {getattr(session, 'stage', '-')} {getattr(session, 'reserved_address', '')}"},
        {"stage": "IDENTITY", "ok": device.identity_state == models.IdentityVerificationState.VERIFIED, "detail": device.identity_state},
        {"stage": "SERVICE_CREDENTIAL", "ok": bcred is not None and bcred.device_id == device.pk,
         "detail": f"{getattr(bcred, 'transition_id', '-')} (of {getattr(getattr(bcred, 'device', None), 'device_id', '-')})"},
        {"stage": "MANAGEMENT_VRF", "ok": getattr(channel, "state", "") == models.ManagementChannelState.COMPLETE,
         "detail": f"{getattr(channel, 'channel_id', '-')} {getattr(channel, 'state', '-')}"},
        {"stage": "MANAGEMENT_PATH", "ok": path is not None, "detail": getattr(path, "path_id", "no HEALTHY path on the service credential")},
        {"stage": "COMMISSIONING", "ok": getattr(commissioning, "state", "") in ("CONFIGURED", "ADMITTED"),
         "detail": f"{getattr(commissioning, 'record_id', '-')} {getattr(commissioning, 'state', '-')}"},
        {"stage": "ADMISSION", "ok": device.admission_state == models.ProductionAdmissionState.ADMITTED and device.lifecycle_state == S.IN_SERVICE,
         "detail": f"{device.lifecycle_state} {device.admission_state}"},
    ]
    pending = next((s["stage"] for s in stages if not s["ok"]), "")
    return {"device": name, "found": True, "record": device.device_id, "origin": device.origin, "lifecycle": device.lifecycle_state,
            "transport_via": transport.endpoint(device)["via"] if bcred is not None and not transport.problems(device) else "",
            "stages": stages, "next": pending or "NONE", "rollback": rollback_route(device)}
