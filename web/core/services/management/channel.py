"""Governed management-channel bring-up of a freshly (re)bootstrapped device  (``MCH-000001``).

Why it exists.  A natively bootstrapped device is reached on the address its ZTP session leased on its uplink.  Commissioning
then gives that uplink its PRODUCTION address -- which removes the only address NMAS reaches the device on.  The channel is the
alternate, management-only path that must be operational BEFORE that happens (``commissioning.service`` refuses a candidate that
re-addresses the transport interface while no other HEALTHY path exists): an 802.1Q child of the same uplink in the management
VRF, exactly as the upstream already carries it (R4 ``eth4.251`` / R6 ``Ethernet2.251`` in VRF ``MGMT``).  It is independent of
every production address, and of the bootstrap address too.

Order (each step is recorded; nothing is confirmed on a word):

    PLANNED  --approve (a different operator, digest-bound)-->  APPROVED
    APPROVED         preconditions re-checked (identity VERIFIED, service credential transitioned, attachment approved AND
                     verified, the upstream holds an approved HEALTHY path over the NMAS attachment, no other open channel)
                     -> device-side lines in a ``configure session`` committed with ``commit timer``: unless NMAS confirms, EOS
                     restores the previous configuration by itself  -> PENDING_CONFIRM   (a refused line: session aborted -> FAILED)
    PENDING_CONFIRM  the ROUTED_VRF ManagementPath is registered by the planner and approved by the approver (the channel's own
                     two operators), and probed by the selector until HEALTHY (all six layers, pinned host key, OVER the channel)
                     -> HEALTHY: ``configure session <s> commit`` over the CHANNEL, then running -> startup, re-probe  -> COMPLETE
                     -> otherwise: ``configure session <s> abort`` over the bootstrap session, the lines proven absent, the path
                        revoked  -> ROLLED_BACK.  If neither session answers, the device's commit timer restores the previous
                        configuration by itself; ``reconcile`` proves it later -> ROLLED_BACK (or stays UNCERTAIN).

Implemented for Arista EOS (the platform of every natively onboarded device); the configuration it renders is byte-for-byte the
management VRF the live R6 / R7 run.  No secret, key or password is ever rendered, stored or returned.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import time
from dataclasses import dataclass, field

from django.db import IntegrityError, transaction
from django.utils import timezone

from ... import models
from ..devices import codes, events
from . import paths

S = models.ManagementChannelState
L = models.DeviceLifecycleState
Outcome = models.DeviceLifecycleEventOutcome
COMMIT_TIMER = "00:10:00"
ACL = "NMAS-MGMT-VRF"
PRE_SERVICE = (L.BOOTSTRAPPED, L.ISOLATED, L.READY_FOR_COMMISSIONING, L.COMMISSIONING)
HEALTHY_ROUNDS, ROUND_WAIT = 6, 5.0
MAX_STEPS = 40


@dataclass
class Result:
    ok: bool
    action: str
    blockers: list = field(default_factory=list)
    channel: object | None = None

    @property
    def codes(self) -> list[str]:
        return codes.codes(self.blockers)


# --------------------------------------------------------------------------------------------------------------- rendering
def render_lines(*, vrf: str, parent_interface: str, vlan: int, address: str, gateway: str, nmas_sources, channel_id: str,
                 transit=()) -> list[str]:
    """The device-side configuration (EOS running-config form): VRF, the tagged child of the uplink, VRF routing, the /32
    return route(s) to NMAS's source(s) via the upstream side, and SSH in the VRF restricted to NMAS's source(s).

    ``transit``: [{"parent", "address"}] -- the management-VRF children this device carries for its DOWNSTREAM devices (R6's
    Ethernet2.251 for R7), restored in the same timed, approved session so a re-bootstrapped transit device brings its
    downstream's management path back with its own."""
    lines = [f"vrf instance {vrf}", "   description NMAS management VRF",
             f"interface {parent_interface}.{int(vlan)}", f"   description NMAS management channel {channel_id}",
             f"   encapsulation dot1q vlan {int(vlan)}", f"   vrf {vrf}", f"   ip address {address}"]
    for child in transit:   # a factory-default parent is a switchport; a routed subinterface needs a routed parent
        lines += [f"interface {child['parent']}", "   no switchport", f"interface {child['parent']}.{int(vlan)}", f"   description NMAS management transit {channel_id}",
                  f"   encapsulation dot1q vlan {int(vlan)}", f"   vrf {vrf}", f"   ip address {child['address']}"]
    lines += [f"ip routing vrf {vrf}", f"ip access-list {ACL}"]
    sources = [str(ipaddress.IPv4Address(s)) for s in nmas_sources]
    lines += [f"   {10 * (i + 1)} permit tcp host {s} any eq ssh" for i, s in enumerate(sources)]
    lines += [f"ip route vrf {vrf} {s}/32 {gateway}" for s in sources]
    lines += ["management ssh", f"   ip access-group {ACL} vrf {vrf} in", f"   vrf {vrf}", "      no shutdown"]
    return lines


def lines_present(running: str, channel) -> bool:
    """Is the channel's child interface, in its VRF with its address, in this running configuration?"""
    block = _block(running, f"interface {channel.parent_interface}.{channel.vlan}")
    return block is not None and f"vrf {channel.vrf}" in block and f"ip address {channel.address}" in block


def _block(text: str, header: str):
    found, inside = [], False
    for raw in (text or "").splitlines():
        if not raw.startswith(" "):
            if inside:
                return found
            inside = raw.strip() == header
            continue
        if inside:
            found.append(raw.strip())
    return found if inside else None


# --------------------------------------------------------------------------------------------------------------- planning
def _digest(**fields) -> str:
    return hashlib.sha256(json.dumps(fields, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def open_channel(device):
    return models.ManagementChannel.objects.filter(device=device, state__in=tuple(models.MANAGEMENT_CHANNEL_OPEN)).first()


def precondition_problems(device, attachment, nmas_attachment) -> list[dict]:
    """Every reason the channel cannot be brought up now ([] when it can)."""
    from ..commissioning import transport

    found = []
    if device.platform != models.Platform.ARISTA_CEOS:
        found.append(codes.blocker("MCH_PRECONDITION", reason="platform not implemented"))
    if device.lifecycle_state not in PRE_SERVICE:
        found.append(codes.blocker("MCH_PRECONDITION", reason=f"lifecycle {device.lifecycle_state}"))
    if device.identity_state != models.IdentityVerificationState.VERIFIED:
        found.append(codes.blocker("MCH_PRECONDITION", reason="identity not verified"))
    reasons = transport.problems(device, purpose="READ")
    if reasons:
        found.append(codes.blocker("MCH_PRECONDITION", reason=f"no service-credential transport: {','.join(reasons)}"))
    if attachment is None or attachment.device_id != device.pk or attachment.approval_state != models.AttachmentApproval.APPROVED:
        found.append(codes.blocker("MCH_PRECONDITION", reason="no approved attachment of this device"))
    elif attachment.verification_state != models.AttachmentVerification.VERIFIED:
        found.append(codes.blocker("MCH_PRECONDITION", reason="attachment not trust-verified"))
    if nmas_attachment is None or nmas_attachment.approval_state != models.ManagementApproval.APPROVED:
        found.append(codes.blocker("MCH_PRECONDITION", reason="NMAS attachment not approved"))
    elif attachment is not None and paths._healthy_path(attachment.upstream_device, nmas_attachment) is None:  # pylint: disable=protected-access
        found.append(codes.blocker("MCH_PRECONDITION", reason=f"upstream {attachment.upstream_device} has no HEALTHY path (no rollback route)"))
    return found


def _address_problems(vrf, vlan, address, gateway, nmas_sources) -> list[dict]:
    bad = []
    if not models.MGMT_VRF_NAME_RE.fullmatch(str(vrf or "")) or str(vrf).lower() in ("default", "global"):
        bad.append("vrf")
    if not str(vlan).isdigit() or not 2 <= int(vlan) <= 4094 or int(vlan) == 200:
        bad.append("vlan")
    try:
        iface = ipaddress.IPv4Interface(str(address))
        gw = ipaddress.IPv4Address(str(gateway))
        if iface.network.prefixlen < 24 or iface.network.prefixlen > 31 or gw not in iface.network or gw == iface.ip:
            bad.append("address/gateway")
        sources = [ipaddress.IPv4Address(str(s)) for s in nmas_sources]
        if not sources or any(s in iface.network for s in sources):
            bad.append("nmas_sources")
    except ValueError:
        bad.append("address/gateway/nmas_sources")
    return [codes.blocker("MCH_PRECONDITION", reason=f"invalid {', '.join(bad)}")] if bad else []


def _transit_problems(transit, attachment, address) -> tuple[list[dict], list[dict]]:
    """-> (normalized transit children, problems).  At most four; each a distinct routed parent other than the uplink, with its
    own IPv4 /24-/31 network disjoint from the channel's and from every other transit child."""
    clean, bad, nets = [], [], []
    try:
        nets.append(ipaddress.IPv4Interface(str(address)).network)
    except ValueError:
        pass
    items = list(transit or ())
    if len(items) > 4:
        bad.append("more than four transit children")
    for child in items[:4]:
        parent = str((child or {}).get("parent") or "").strip()
        try:
            iface = ipaddress.IPv4Interface(str((child or {}).get("address") or ""))
        except ValueError:
            bad.append(f"transit {parent or '?'}: address")
            continue
        if not models.INTERFACE_RE.fullmatch(parent) or "." in parent or (attachment is not None and parent == attachment.local_interface) \
                or parent in [c["parent"] for c in clean]:
            bad.append(f"transit {parent or '?'}: parent")
        elif not 24 <= iface.network.prefixlen <= 31 or any(iface.network.overlaps(n) for n in nets):
            bad.append(f"transit {parent}: network")
        else:
            nets.append(iface.network)
            clean.append({"parent": parent, "address": str(iface)})
    return clean, ([codes.blocker("MCH_PRECONDITION", reason="; ".join(bad))] if bad else [])


def plan(device, *, attachment_id, nmas_attachment_id, vrf: str, vlan: int, address: str, gateway: str, nmas_sources,
         actor: str, reason: str = "", transit=()) -> Result:
    from ..commissioning import transport

    action = "MCH_PLAN"
    attachment = models.DeviceAttachment.objects.filter(pk=attachment_id).first()
    nmas_attachment = models.NmasManagementAttachment.objects.filter(pk=nmas_attachment_id).first()
    transit, transit_problems = _transit_problems(transit, attachment, address)
    blockers = _address_problems(vrf, vlan, address, gateway, nmas_sources) + transit_problems + \
        precondition_problems(device, attachment, nmas_attachment)
    if open_channel(device) is not None:
        blockers.append(codes.blocker("MCH_OPEN_EXISTS"))
    if blockers:
        return _refuse(device, action, blockers, actor=actor)
    transition = transport.credential_transition(device)
    sources = sorted(str(ipaddress.IPv4Address(str(s))) for s in nmas_sources)
    address = str(ipaddress.IPv4Interface(str(address)))
    fields = {"device": device.device_id, "transition": transition.transition_id, "attachment": attachment.pk,
              "nmas_attachment": nmas_attachment.attachment_id, "via": attachment.upstream_device, "vrf": vrf,
              "parent": attachment.local_interface, "vlan": int(vlan), "address": address, "gateway": str(gateway), "sources": sources,
              "host_key": device.verified_host_key, "transit": transit}
    try:
        with transaction.atomic():
            row = models.ManagementChannel(
                device=device, transition=transition, attachment=attachment, nmas_attachment=nmas_attachment,
                via_device=attachment.upstream_device, vrf=vrf, parent_interface=attachment.local_interface, vlan=int(vlan),
                address=address, gateway=str(gateway), nmas_sources=sources, binding_digest="0" * 64, requested_by=actor[:150],
                reason=str(reason or "")[:200])
            row.save()
            row.lines = render_lines(vrf=vrf, parent_interface=row.parent_interface, vlan=row.vlan, address=address, gateway=row.gateway,
                                     nmas_sources=sources, channel_id=row.channel_id, transit=transit)
            fields["lines"] = row.lines
            row.binding_digest = _digest(**fields)
            type(row).objects.filter(pk=row.pk).update(lines=row.lines, binding_digest=row.binding_digest)
            events.record(device, action, Outcome.RECORDED, actor=actor, from_state=device.lifecycle_state, to_state=device.lifecycle_state,
                          evidence={"channel": row.channel_id, "digest": row.binding_digest, "vrf": vrf, "vlan": row.vlan,
                                    "address": address, "via": row.via_device, "transit": transit})
    except IntegrityError:
        return _refuse(device, action, [codes.blocker("MCH_OPEN_EXISTS")], actor=actor)
    return Result(True, action, channel=models.ManagementChannel.objects.get(pk=row.pk))


def approve(channel, *, actor: str, confirmation: str) -> Result:
    action = "MCH_APPROVE"
    blockers = []
    if channel.state != S.PLANNED:
        blockers.append(codes.blocker("MCH_STATE_INVALID", state=channel.state))
    if actor == channel.requested_by:
        blockers.append(codes.blocker("MCH_SELF_APPROVAL"))
    if confirmation != channel.binding_digest:
        blockers.append(codes.blocker("MCH_CONFIRMATION_MISMATCH"))
    if blockers:
        return _refuse(channel.device, action, blockers, actor=actor, channel=channel)
    with transaction.atomic():
        locked = models.ManagementChannel.objects.select_for_update().get(pk=channel.pk)
        if locked.state != S.PLANNED:
            return _refuse(channel.device, action, [codes.blocker("MCH_STATE_INVALID", state=locked.state)], actor=actor, channel=channel)
        locked.state, locked.approved_by, locked.approved_at, locked.version = S.APPROVED, actor[:150], timezone.now(), locked.version + 1
        locked.save(update_fields=["state", "approved_by", "approved_at", "version", "updated_at"])
        events.record(locked.device, action, Outcome.RECORDED, actor=actor, from_state=locked.device.lifecycle_state,
                      to_state=locked.device.lifecycle_state, evidence={"channel": locked.channel_id, "digest": locked.binding_digest})
    return Result(True, action, channel=locked)


def cancel(channel, *, actor: str, reason: str) -> Result:
    if channel.state not in (S.PLANNED, S.APPROVED):
        return _refuse(channel.device, "MCH_CANCEL", [codes.blocker("MCH_STATE_INVALID", state=channel.state)], actor=actor, channel=channel)
    return _step(channel, "cancel", True, actor=actor, state=S.CANCELLED, facts={"reason": str(reason)[:200]})


# --------------------------------------------------------------------------------------------------------------- execution
def _default_session(device_name: str, address: str = ""):
    """A privileged session to the device over its pinned service-credential transport (optionally at ``address``)."""
    from ..commissioning import transport
    from ..execution.codes import device_timeout_seconds

    target = transport.live_target(device_name, purpose="READ")
    if target is None:
        raise ConnectionError("NO_TRANSPORT")
    if address:
        target = {**target, "address": address}
    conn = transport.connect_pinned(target, target["auth_candidates"][0], device_timeout_seconds())
    if not conn.check_enable_mode():
        conn.enable()
    return conn


def _send(conn, lines: list[str]) -> list[str]:
    """Send lines one by one; -> the CLI error lines (``%``).  Nothing the device prints is stored beyond them."""
    errors = []
    for line in lines:
        out = conn.send_command_timing(line, strip_prompt=False, strip_command=False, read_timeout=30)
        errors += [x.strip() for x in str(out).splitlines() if x.strip().startswith("%")]
    return errors


def _running(conn) -> str:
    return str(conn.send_command("show running-config", read_timeout=60))


def _close(conn) -> None:
    try:
        conn.disconnect()
    except Exception:  # pylint: disable=broad-exception-caught  # noqa: BLE001 - closing a dead session is not an outcome
        pass


def _session_name(channel) -> str:
    return f"nmas-mch{channel.pk:06d}-{int(time.time())}"


def execute(channel, *, actor: str, connect=_default_session, evaluate=None, sleep=time.sleep) -> Result:
    """Run an APPROVED channel to COMPLETE or a proven ROLLED_BACK (resumes a PENDING_CONFIRM one)."""
    from . import selector

    evaluate = evaluate or (lambda device: selector.evaluate(device, actor=f"nmas-mch ({actor})"[:150]))
    channel = models.ManagementChannel.objects.get(pk=channel.pk)
    device = channel.device
    if channel.state == S.APPROVED:
        problems = precondition_problems(device, channel.attachment, channel.nmas_attachment)
        if problems:
            return _step(channel, "preconditions", False, actor=actor, state=S.FAILED, code="MCH_PRECONDITION",
                         facts={"reasons": codes.codes(problems), "details": [p.get("details") for p in problems]})
        name = _session_name(channel)
        try:
            conn = connect(device.name)
        except Exception as exc:  # pylint: disable=broad-exception-caught  # noqa: BLE001 - nothing was sent
            return _step(channel, "apply", False, actor=actor, state=S.FAILED, code="MCH_APPLY_FAILED", facts={"connect": type(exc).__name__})
        try:
            errors = _send(conn, [f"configure session {name}", *channel.lines])
            if errors:
                _send(conn, ["abort"])
                return _step(channel, "apply", False, actor=actor, state=S.FAILED, code="MCH_APPLY_FAILED",
                             facts={"session": name, "errors": errors[:5]})
            errors = _send(conn, [f"commit timer {COMMIT_TIMER}"])
            if errors:
                _send(conn, [f"configure session {name} abort"])
                return _step(channel, "apply", False, actor=actor, state=S.FAILED, code="MCH_APPLY_FAILED",
                             facts={"session": name, "errors": errors[:5]})
            present = lines_present(_running(conn), channel)
        finally:
            _close(conn)
        models.ManagementChannel.objects.filter(pk=channel.pk).update(session_name=name)
        channel.refresh_from_db()
        result = _step(channel, "apply", present, actor=actor, state=S.PENDING_CONFIRM if present else S.UNCERTAIN,
                       code="" if present else "MCH_APPLY_FAILED", facts={"session": name, "commit_timer": COMMIT_TIMER,
                                                                         "lines": len(channel.lines), "present": present})
        if not present:
            return result
        channel = result.channel
    if channel.state != S.PENDING_CONFIRM:
        return _refuse(device, "MCH_EXECUTE", [codes.blocker("MCH_STATE_INVALID", state=channel.state)], actor=actor, channel=channel)
    path, path_codes = _register_path(channel)
    channel = _step(channel, "path", path is not None, actor=actor, code="" if path else "MCH_PATH_UNHEALTHY",
                    facts={"path": path.path_id if path else "", "codes": path_codes}).channel
    healthy, rounds = False, []
    if path is not None:
        for _ in range(HEALTHY_ROUNDS):
            evaluate(device)
            path.refresh_from_db()
            rounds.append({"health": path.health_state, "layer": path.last_layer_passed, "code": path.last_failure_code})
            if path.health_state == models.ManagementPathHealth.HEALTHY:
                healthy = True
                break
            sleep(ROUND_WAIT)
    channel = _step(channel, "probe", healthy, actor=actor, code="" if healthy else "MCH_PATH_UNHEALTHY", facts={"rounds": rounds}).channel
    if healthy:
        return _confirm(channel, path, actor=actor, connect=connect, evaluate=evaluate)
    return _roll_back(channel, path, actor=actor, connect=connect)


def _register_path(channel):
    """The ROUTED_VRF path of the channel: registered by the planner, approved by the approver (its own two operators)."""
    device = channel.device
    existing = models.ManagementPath.objects.filter(paths.LIVE_PATH, device=device, path_type=models.ManagementPathType.ROUTED_VRF,
                                                    endpoint_address=channel.address.split("/")[0], vrf=channel.vrf).first()
    if existing is None:
        registered = paths.register_path(
            device, path_type=models.ManagementPathType.ROUTED_VRF, endpoint_address=channel.address.split("/")[0],
            nmas_attachment_id=channel.nmas_attachment_id, credential_source=models.ManagementCredentialSource.DEVICE_CREDENTIAL,
            device_credential_id=channel.transition.replacement_credential_id, attachment_id=channel.attachment_id,
            via_device=channel.via_device, vrf=channel.vrf, expected_host_key=device.verified_host_key, actor=channel.requested_by,
            reason=f"management channel {channel.channel_id}")
        if not registered.ok:
            return None, registered.codes
        existing = registered.path
    if existing.approval_state == models.ManagementApproval.PENDING:
        approved = paths.approve_path(existing, actor=channel.approved_by)
        if not approved.ok:
            return None, approved.codes
        existing = approved.path
    models.ManagementChannel.objects.filter(pk=channel.pk).update(path=existing)
    return existing, []


def _confirm(channel, path, *, actor, connect, evaluate) -> Result:
    """Confirm the timed commit OVER THE CHANNEL itself (proving the new path carries a write session), save, re-probe."""
    try:
        conn = connect(channel.device.name, channel.address.split("/")[0])
    except Exception as exc:  # pylint: disable=broad-exception-caught  # noqa: BLE001 - not confirmed: the timer will restore the device; roll back explicitly
        _step(channel, "confirm", False, actor=actor, code="MCH_PATH_UNHEALTHY", facts={"connect": type(exc).__name__})
        return _roll_back(models.ManagementChannel.objects.get(pk=channel.pk), path, actor=actor, connect=connect)
    try:
        errors = _send(conn, [f"configure session {channel.session_name} commit"])
        present = lines_present(_running(conn), channel)
        saved = not _send(conn, ["copy running-config startup-config"]) if not errors and present else False
    finally:
        _close(conn)
    if errors or not present or not saved:
        return _step(channel, "confirm", False, actor=actor, state=S.UNCERTAIN, code="MCH_APPLY_FAILED",
                     facts={"errors": errors[:5], "present": present, "saved": saved})
    evaluate(channel.device)
    path.refresh_from_db()
    return _step(channel, "confirm", True, actor=actor, state=S.COMPLETE, facts={"path": path.path_id, "health": path.health_state,
                                                                                  "saved": True})


def _roll_back(channel, path, *, actor, connect) -> Result:
    """Abort the timed commit over the bootstrap transport and PROVE the child is gone; revoke the channel's path."""
    proven, detail = False, {}
    try:
        conn = connect(channel.device.name)
        try:
            detail["errors"] = _send(conn, [f"configure session {channel.session_name} abort"])[:5]
            proven = not lines_present(_running(conn), channel)
        finally:
            _close(conn)
    except Exception as exc:  # pylint: disable=broad-exception-caught  # noqa: BLE001 - the device's own commit timer still restores it; reconcile proves that later
        detail["connect"] = type(exc).__name__
    if path is not None and path.approval_state != models.ManagementApproval.REVOKED:
        revoked = paths.revoke_path(path, actor=channel.approved_by or actor, reason=f"{channel.channel_id} not confirmed",
                                    acknowledge_active=True)
        detail["path_revoked"] = revoked.ok
    return _step(channel, "rollback", proven, actor=actor, state=S.ROLLED_BACK if proven else S.UNCERTAIN,
                 code="MCH_PATH_UNHEALTHY", facts=detail)


def reconcile(channel, *, actor: str, connect=_default_session) -> Result:
    """UNCERTAIN / PENDING_CONFIRM: read the device.  The child absent -> ROLLED_BACK; present with a HEALTHY confirmed path ->
    COMPLETE; anything else stays UNCERTAIN."""
    channel = models.ManagementChannel.objects.get(pk=channel.pk)
    if channel.state not in (S.UNCERTAIN, S.PENDING_CONFIRM):
        return _refuse(channel.device, "MCH_RECONCILE", [codes.blocker("MCH_STATE_INVALID", state=channel.state)], actor=actor, channel=channel)
    try:
        conn = connect(channel.device.name)
        try:
            running = _running(conn)
            pending = channel.session_name and channel.session_name in str(conn.send_command("show configuration sessions"))
        finally:
            _close(conn)
    except Exception as exc:  # pylint: disable=broad-exception-caught  # noqa: BLE001
        return _step(channel, "reconcile", False, actor=actor, state=S.UNCERTAIN, code="MCH_PATH_UNHEALTHY", facts={"connect": type(exc).__name__})
    present = lines_present(running, channel)
    path = channel.path
    if not present:
        if path is not None and path.approval_state != models.ManagementApproval.REVOKED:
            paths.revoke_path(path, actor=channel.approved_by or actor, reason=f"{channel.channel_id} rolled back", acknowledge_active=True)
        return _step(channel, "reconcile", True, actor=actor, state=S.ROLLED_BACK, facts={"present": False})
    if path is not None and path.health_state == models.ManagementPathHealth.HEALTHY and not pending:
        return _step(channel, "reconcile", True, actor=actor, state=S.COMPLETE, facts={"present": True, "path": path.path_id})
    return _step(channel, "reconcile", False, actor=actor, state=S.UNCERTAIN, code="MCH_PATH_UNHEALTHY",
                 facts={"present": True, "pending_session": bool(pending)})


# --------------------------------------------------------------------------------------------------------------- records
def _refuse(device, action, blockers, *, actor, channel=None) -> Result:
    events.record(device, action, Outcome.REFUSED, actor=actor, from_state=device.lifecycle_state, to_state=device.lifecycle_state,
                  blockers=blockers, evidence={"channel": channel.channel_id if channel else ""})
    return Result(False, action, blockers, channel)


def _step(channel, step: str, ok: bool, *, actor: str, state: str | None = None, code: str = "", facts: dict | None = None) -> Result:
    with transaction.atomic():
        locked = models.ManagementChannel.objects.select_for_update().get(pk=channel.pk)
        locked.steps = [*(locked.steps or []), {"step": step, "ok": bool(ok), "code": code, "at": timezone.now().isoformat(),
                                                "facts": dict(facts or {})}][-MAX_STEPS:]
        if state:
            locked.state = state
        if not ok and code:
            locked.failure = {"step": step, "code": code}
        if state == S.COMPLETE:
            locked.completed_at = timezone.now()
        locked.executed_by = actor[:150]
        locked.version += 1
        locked.save(update_fields=["steps", "state", "failure", "completed_at", "executed_by", "version", "updated_at"])
        device = locked.device
        events.record(device, f"MCH_{step.upper()}"[:40], Outcome.RECORDED if ok else Outcome.REFUSED, actor=actor,
                      actor_kind=events.AUTOMATION, from_state=device.lifecycle_state, to_state=device.lifecycle_state,
                      blockers=[codes.blocker(code)] if code and not ok else [],
                      evidence={"channel": locked.channel_id, "step": step, "ok": bool(ok), "state": locked.state, "facts": dict(facts or {})})
    return Result(bool(ok), f"MCH_{step.upper()}", [codes.blocker(code)] if code and not ok else [], locked)


def status(channel) -> dict:
    return {"channel": channel.channel_id, "device": channel.device.name, "state": channel.state, "vrf": channel.vrf,
            "child": f"{channel.parent_interface}.{channel.vlan}", "address": channel.address, "via": channel.via_device,
            "path": channel.path.path_id if channel.path_id else "", "digest": channel.binding_digest, "requested_by": channel.requested_by,
            "approved_by": channel.approved_by, "steps": [{k: s.get(k) for k in ("step", "ok", "code", "at")} for s in channel.steps or []]}

