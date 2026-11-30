"""Bootstrap networks and the provider-neutral DHCP bootstrap policy.

A bootstrap network is refused unless it is an isolated IPv4 subnet that is not VLAN 200, does not overlap the protected
management / lab / production prefixes (or any address the tracked inventory declares), has a gateway and a pool inside the
subnet, a separate service link, relays that sit on the subnet and name trusted managed upstreams, and an isolated provider
directory.  The DHCP policy contains ONLY open ZTP sessions whose Phase 2 authorization is approved (or consumed but still
inside its window): revocation or expiry removes the device at the next application.
"""

from __future__ import annotations

import ipaddress

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from ... import models
from ..devices import attachments as attachment_service
from ..devices import events, resolver
from ..devices.codes import blocker
from ..isolation import service as isolation_service
from . import adapters, dhcp
from .dhcp.base import ProviderError, safe_root

Outcome = models.DeviceLifecycleEventOutcome
# Never a bootstrap subnet: the static management network (VLAN 200), Containerlab's management bridge, Docker defaults.
PROTECTED_PREFIXES = ("192.168.200.0/24", "172.20.20.0/24", "172.17.0.0/16", "127.0.0.0/8", "169.254.0.0/16")
MANAGEMENT_VLAN = attachment_service.MANAGEMENT_VLAN
DHCP_ELIGIBLE_AUTH = (models.BootstrapAuthorizationState.APPROVED, models.BootstrapAuthorizationState.CONSUMED)


def authorization_problems(auth, *, now=None) -> list[dict]:
    """[] while ``auth`` may still carry an open bootstrap: a DHCP-eligible state AND inside its ``valid_from``/``valid_until``
    window -- the same rule as the DHCP reservations (``eligible_sessions``).  The state alone is not enough: the expiry sweep
    (``authorization.expire_due``) runs on demand, so a grant past its window can still read APPROVED / CONSUMED."""
    now = now or timezone.now()
    if auth is None:
        return [blocker("AUTHORIZATION_NOT_FOUND")]
    if auth.state not in DHCP_ELIGIBLE_AUTH:
        return [blocker("EXPIRED" if auth.state == models.BootstrapAuthorizationState.EXPIRED else "AUTHORIZATION_STATE_INVALID",
                        state=auth.state)]
    if now >= auth.valid_until:
        return [blocker("EXPIRED", valid_until=auth.valid_until.isoformat())]
    if now < auth.valid_from:
        return [blocker("NOT_YET_VALID", valid_from=auth.valid_from.isoformat())]
    return []


def protected_prefixes() -> list:
    extra = getattr(settings, "NMAS_ZTP_PROTECTED_PREFIXES", ()) or ()
    return [ipaddress.ip_network(p) for p in (*PROTECTED_PREFIXES, *extra)]


def _inventory_addresses() -> list:
    found = []
    try:
        for target in resolver.resolve_all(with_lifecycle=False).targets.values():
            for candidate in target.management_candidates:
                try:
                    found.append(ipaddress.ip_address(candidate.address))
                except ValueError:
                    continue
    except Exception:  # pylint: disable=broad-exception-caught  # noqa: BLE001 - an unreadable inventory must not make an unsafe network look safe
        return [None]
    return found


def network_problems(*, name, ipv4_prefix, gateway, pool_start, pool_end, service_prefix, service_address, vlan=None,
                     trusted_relays=(), config_root="", http_port=8080, tftp_port=69, check_upstreams=True,
                     relay_link_prefixes=(), management_vlan=None, management_vrf="") -> list[dict]:
    """Every reason the definition is unsafe or inconsistent ([] when it is a valid isolated bootstrap network)."""
    def bad(reason, **details):
        return blocker("BOOTSTRAP_NETWORK_INVALID", reason=reason, **details)

    problems = []
    try:
        subnet = ipaddress.IPv4Network(str(ipv4_prefix), strict=True)
        service = ipaddress.IPv4Network(str(service_prefix), strict=True)
        gw, start, end, svc = (ipaddress.IPv4Address(str(v)) for v in (gateway, pool_start, pool_end, service_address))
    except ValueError:
        return [bad("addresses must be valid IPv4 prefixes / addresses")]
    if vlan not in (None, "") and (not str(vlan).isdigit() or not 1 <= int(vlan) <= 4094):
        problems.append(bad("VLAN out of range"))
    if str(vlan) == str(MANAGEMENT_VLAN):
        problems.append(blocker("VLAN200_PURPOSE_FORBIDDEN"))
    if subnet.prefixlen < 16 or subnet.prefixlen > 29:
        problems.append(bad("the bootstrap subnet must be /16 to /29"))
    for protected in protected_prefixes():
        if protected.version == 4 and (subnet.overlaps(protected) or service.overlaps(protected)):
            problems.append(bad("overlaps a protected management / lab prefix", prefix=str(protected)))
    if subnet.overlaps(service):
        problems.append(bad("the service link must be separate from the bootstrap subnet"))
    links, link_problems = relay_links_of(relay_link_prefixes, subnet=subnet, service=service)
    problems += [bad(reason) for reason in link_problems]
    problems += [bad(reason) for reason in management_child_problems(management_vlan, management_vrf)]
    for address in _inventory_addresses():
        if address is None:
            problems.append(bad("the tracked inventory could not be read to prove the subnet is unused"))
        elif address.version == 4 and (address in subnet or address in service):
            problems.append(bad("an inventory device address lies inside the subnet"))
    hosts = (subnet.network_address, subnet.broadcast_address)
    if gw not in subnet or gw in hosts:
        problems.append(bad("the gateway must be a host address of the subnet"))
    if start not in subnet or end not in subnet or start > end or start in hosts or end in hosts:
        problems.append(bad("the pool must be an ordered host range inside the subnet"))
    elif start <= gw <= end:
        problems.append(bad("the gateway must not be inside the pool"))
    if svc not in service or svc in (service.network_address, service.broadcast_address):
        problems.append(bad("the service address must be a host of the service link"))
    for port in (http_port, tftp_port):
        if not str(port).isdigit() or not 1 <= int(port) <= 65535:
            problems.append(bad("ports must be 1-65535"))
    if not isinstance(trusted_relays, (list, tuple)) or not trusted_relays:
        problems.append(bad("at least one trusted relay is required: DHCP alone never provides attachment evidence"))
    else:
        seen = set()
        for relay in trusted_relays:
            if not isinstance(relay, dict) or set(relay) != {"relay_address", "upstream_device"}:
                problems.append(bad("each relay names exactly relay_address and upstream_device"))
                continue
            try:
                relay_ip = ipaddress.IPv4Address(str(relay["relay_address"]))
            except ValueError:
                problems.append(bad("a relay address is invalid"))
                continue
            if relay_ip in seen or not (relay_ip in subnet or any(relay_ip in link for link in links)):
                problems.append(bad("relay addresses are distinct hosts of the bootstrap subnet or of a declared relay link"))
            elif relay_ip not in subnet and any(relay_ip in (link.network_address, link.broadcast_address) for link in links):
                problems.append(bad("a relay link address must be a host address"))
            seen.add(relay_ip)
            if check_upstreams:
                problems += attachment_service.upstream_problems(str(name), str(relay["upstream_device"]))
    for link in links:
        if not any(ipaddress.IPv4Address(str(r.get("relay_address"))) in link for r in trusted_relays or ()
                   if isinstance(r, dict) and _is_ipv4(r.get("relay_address"))):
            problems.append(bad("every declared relay link carries a listed trusted relay", link=str(link)))
    try:
        safe_root(config_root)
    except ProviderError as exc:
        problems.append(blocker(exc.code))
    return problems


MAX_RELAY_LINKS = 4


def _is_ipv4(value) -> bool:
    try:
        ipaddress.IPv4Address(str(value))
    except ValueError:
        return False
    return True


def relay_links_of(prefixes, *, subnet=None, service=None) -> tuple[list, list[str]]:
    """-> (IPv4Network list, reasons).  A relay link is the relay port's OWN (production) subnet that its giaddr comes from: it
    is grouped with the bootstrap subnet by the provider and is NEVER leased from, so it must be disjoint from the bootstrap
    subnet, the service link and every protected prefix."""
    links, reasons = [], []
    if prefixes in (None, ""):
        return links, reasons
    if not isinstance(prefixes, (list, tuple)) or len(prefixes) > MAX_RELAY_LINKS:
        return [], [f"relay_link_prefixes is a list of at most {MAX_RELAY_LINKS} IPv4 prefixes"]
    for text in prefixes:
        try:
            link = ipaddress.IPv4Network(str(text), strict=True)
        except ValueError:
            reasons.append("a relay link prefix is not a valid IPv4 prefix")
            continue
        if link.prefixlen > 30 or link.prefixlen < 16:
            reasons.append("a relay link prefix must be /16 to /30")
        if subnet is not None and link.overlaps(subnet):
            reasons.append("a relay link must be separate from the bootstrap subnet (bootstrap addressing never re-uses production)")
        if service is not None and link.overlaps(service):
            reasons.append("a relay link must be separate from the service link")
        if any(link.overlaps(p) for p in protected_prefixes() if p.version == 4):
            reasons.append("a relay link overlaps a protected management / lab prefix")
        if link in links:
            reasons.append("relay link prefixes are distinct")
        links.append(link)
    return links, reasons


def management_child_problems(vlan, vrf) -> list[str]:
    """The upstream's management-VRF child on the relay port is declared by BOTH its VLAN and its VRF, or by neither."""
    if vlan in (None, "") and not vrf:
        return []
    if vlan in (None, "") or not vrf:
        return ["a management child names both management_vlan and management_vrf"]
    if not str(vlan).isdigit() or not 2 <= int(vlan) <= 4094 or int(vlan) == MANAGEMENT_VLAN:
        return ["management_vlan must be 2-4094 and never VLAN 200"]
    if not models.MGMT_VRF_NAME_RE.fullmatch(str(vrf)) or str(vrf).lower() in ("default", "global"):
        return ["management_vrf must be a named, non-default VRF"]
    return []


def create_network(*, actor: str, **fields) -> tuple[object | None, list[dict]]:
    """Record a bootstrap network (NMAS database only; nothing is applied to any DHCP service here)."""
    name, _ = (str(fields.get("name") or "").strip(), None)
    try:
        models.DEVICE_NAME_VALIDATOR(name)
    except ValidationError:
        return None, [blocker("NAME_INVALID")]
    if fields.get("provider", "ISC_DHCP") not in models.DhcpProviderKind.values:
        return None, [blocker("DHCP_PROVIDER_UNSUPPORTED")]
    problems = network_problems(name=name, **{k: fields.get(k) for k in (
        "ipv4_prefix", "gateway", "pool_start", "pool_end", "service_prefix", "service_address", "vlan", "trusted_relays", "config_root",
        "relay_link_prefixes", "management_vlan", "management_vrf")},
        http_port=fields.get("http_port", 8080), tftp_port=fields.get("tftp_port", 69))
    if models.BootstrapNetwork.objects.filter(name=name).exists():
        problems.append(blocker("NAME_COLLISION", holders=["BOOTSTRAP_NETWORK"]))
    if problems:
        events.audit("BOOTSTRAP_NETWORK_CREATE", Outcome.REFUSED, actor=actor, object_id=name[:64] or "(invalid)",
                     summary=f"bootstrap network {name} refused", metadata={"codes": [p["code"] for p in problems]})
        return None, problems
    vlan = fields.get("vlan")
    row = models.BootstrapNetwork.objects.create(
        name=name, provider=fields.get("provider", "ISC_DHCP"), ipv4_prefix=str(ipaddress.IPv4Network(fields["ipv4_prefix"])),
        gateway=fields["gateway"], pool_start=fields["pool_start"], pool_end=fields["pool_end"],
        vlan=int(vlan) if str(vlan or "").isdigit() else None, service_address=fields["service_address"],
        service_prefix=str(ipaddress.IPv4Network(fields["service_prefix"])), http_port=int(fields.get("http_port", 8080)),
        tftp_port=int(fields.get("tftp_port", 69)), trusted_relays=list(fields["trusted_relays"]), config_root=fields["config_root"],
        lease_file=str(fields.get("lease_file") or ""), netbox_prefix_id=fields.get("netbox_prefix_id"), created_by=actor[:150],
        relay_link_prefixes=[str(ipaddress.IPv4Network(p)) for p in fields.get("relay_link_prefixes") or ()],
        management_vlan=int(fields["management_vlan"]) if str(fields.get("management_vlan") or "").isdigit() else None,
        management_vrf=str(fields.get("management_vrf") or ""))
    events.audit("BOOTSTRAP_NETWORK_CREATE", Outcome.RECORDED, actor=actor, object_id=row.name, summary=f"bootstrap network {row.name} recorded",
                 metadata={"prefix": row.ipv4_prefix, "provider": row.provider, "relays": len(row.trusted_relays),
                           "relay_links": row.relay_link_prefixes, "management_child": [row.management_vlan, row.management_vrf]})
    return row, []


def retire_network(network, *, actor: str, reason: str = "") -> tuple[object | None, list[dict]]:
    """Retire a bootstrap network (NMAS database only): it is no longer selectable for new sessions or DHCP application
    (``stored_network_problems``).  Networks are never edited in place -- a corrected definition is a new network -- so this
    is how a superseded definition leaves service.  Refused while any of its ZTP sessions is open (their binding, lease and
    artifacts depend on it).  -> (network, blockers)."""
    if network is None or network.state != models.BootstrapNetworkState.ACTIVE:
        return None, [blocker("BOOTSTRAP_NETWORK_NOT_FOUND")]
    with transaction.atomic():
        locked = models.BootstrapNetwork.objects.select_for_update().get(pk=network.pk)
        sessions = sorted(s.session_id for s in models.ZtpSession.objects.filter(network=locked) if s.is_open)
        if locked.state != models.BootstrapNetworkState.ACTIVE or sessions:
            problems = [blocker("BOOTSTRAP_NETWORK_IN_USE", sessions=sessions)] if sessions else [blocker("BOOTSTRAP_NETWORK_NOT_FOUND")]
            events.audit("BOOTSTRAP_NETWORK_RETIRE", Outcome.REFUSED, actor=actor, object_id=locked.name,
                         summary=f"bootstrap network {locked.name} not retired", metadata={"codes": [p["code"] for p in problems]})
            return None, problems
        locked.state = models.BootstrapNetworkState.RETIRED
        locked.save(update_fields=["state", "updated_at"])
        events.audit("BOOTSTRAP_NETWORK_RETIRE", Outcome.RECORDED, actor=actor, object_id=locked.name,
                     summary=f"bootstrap network {locked.name} retired", metadata={"reason": str(reason)[:500], "prefix": locked.ipv4_prefix})
    return locked, []


def stored_network_problems(network) -> list[dict]:
    if network is None or network.state != models.BootstrapNetworkState.ACTIVE:
        return [blocker("BOOTSTRAP_NETWORK_NOT_FOUND")]
    return network_problems(name=network.name, ipv4_prefix=network.ipv4_prefix, gateway=network.gateway, pool_start=network.pool_start,
                            pool_end=network.pool_end, service_prefix=network.service_prefix, service_address=network.service_address,
                            vlan=network.vlan, trusted_relays=network.trusted_relays, config_root=network.config_root,
                            http_port=network.http_port, tftp_port=network.tftp_port, check_upstreams=False,
                            relay_link_prefixes=network.relay_link_prefixes, management_vlan=network.management_vlan,
                            management_vrf=network.management_vrf)


def relay_for(network, upstream_device: str) -> str:
    """The trusted relay address the network lists for ``upstream_device`` ('' when the upstream relays nothing here)."""
    return next((str(r["relay_address"]) for r in network.trusted_relays or () if r.get("upstream_device") == upstream_device), "")


def relay_map(network) -> dict:
    return {str(r["relay_address"]): str(r["upstream_device"]) for r in network.trusted_relays or ()}


def allocate_address(network) -> str:
    """The first pool address no open session of the network holds ('' when exhausted)."""
    taken = set(models.ZtpSession.objects.filter(network=network, stage__in=tuple(models.ZTP_SESSION_OPEN))
                .values_list("reserved_address", flat=True))
    gateway = ipaddress.IPv4Address(network.gateway)
    relays = {ipaddress.IPv4Address(r) for r in relay_map(network)}
    address = ipaddress.IPv4Address(network.pool_start)
    while address <= ipaddress.IPv4Address(network.pool_end):
        if str(address) not in taken and address != gateway and address not in relays:
            return str(address)
        address += 1
    return ""


def artifact_url(network, artifact) -> str:
    path = f"/ztp/v1/{artifact.artifact_id}/{artifact.filename}"
    if artifact.transport == adapters.base.TFTP:
        return f"tftp://{network.service_address}{path}"
    port = "" if network.http_port == 80 else f":{network.http_port}"
    return f"http://{network.service_address}{port}{path}"


def eligible_sessions(network, *, now=None):
    now = now or timezone.now()
    return (models.ZtpSession.objects.select_related("device", "authorization", "authorization__attachment")
            .filter(network=network, stage__in=tuple(models.ZTP_SESSION_OPEN), authorization__state__in=DHCP_ELIGIBLE_AUTH,
                    authorization__valid_from__lte=now, authorization__valid_until__gt=now)
            .exclude(device__lifecycle_state__in=tuple(models.DEVICE_LIFECYCLE_TERMINAL)).order_by("id"))


def build_policy(network, *, now=None) -> dhcp.BootstrapPolicy:
    reservations = []
    for session in eligible_sessions(network, now=now):
        artifact = session.artifacts.filter(state=models.BootstrapArtifactState.ACTIVE).first()
        adapter = adapters.get(session.adapter)
        attachment = session.authorization.attachment
        relay = relay_for(network, attachment.upstream_device)
        if artifact is None or adapter is None or not relay or not isolation_service.enforced(attachment):
            continue                    # Phase 5: no DHCP answer for a port whose isolation is not (or no longer) in force
        params = adapter.select_discovery_parameters(artifact_url(network, artifact), session.transport, network.service_address)
        reservations.append(dhcp.Reservation(session.session_id, session.device.name, session.reserved_address, relay,
                                             attachment.upstream_interface, params.vendor_class_prefix, tuple(params.options)))
    return dhcp.BootstrapPolicy(network.name, network.ipv4_prefix, network.gateway, network.service_prefix, tuple(reservations),
                                relay_links=tuple(network.relay_link_prefixes or ()))


def _record_application(network, provider, result, *, actor, sessions, code=""):
    with transaction.atomic():
        row = models.DhcpProviderApplication.objects.create(
            network=network, provider=network.provider, state=result.state, config_sha256=result.config_sha256,
            previous_sha256=result.previous_sha256, config_text=result.config_text, sessions=sessions,
            validation=result.validation, read_back=result.read_back, code=code or result.code, actor=actor[:150])
        events.audit("DHCP_POLICY_" + result.state, Outcome.RECORDED if result.ok else Outcome.REFUSED, actor=actor,
                     object_id=network.name, summary=f"bootstrap DHCP policy {result.state.lower()} on {network.name}",
                     metadata={"application": row.pk, "sha256": result.config_sha256, "sessions": sessions, "provider": network.provider})
        for session in models.ZtpSession.objects.filter(pk__in=[int(s[4:]) for s in sessions]).select_related("device"):
            events.record(session.device, "ZTP_DHCP_POLICY", Outcome.RECORDED if result.ok else Outcome.REFUSED, actor=actor,
                          actor_kind=events.AUTOMATION, from_state=session.device.lifecycle_state, to_state=session.device.lifecycle_state,
                          bootstrap_authorization=session.authorization, evidence={
                              "session": session.session_id, "network": network.name, "state": result.state,
                              "config_sha256": result.config_sha256, "reserved_address": session.reserved_address,
                              "dhcp_is_not_identity": True, "production_admission": False})
    return row


def validate_policy(network, *, actor: str, runner=None):
    """Render and validate with the provider's own parser; apply nothing.  -> (application row, blockers)."""
    problems = stored_network_problems(network)
    if problems:
        return None, problems
    provider = dhcp.for_network(network, runner=runner)
    policy = build_policy(network)
    try:
        text = provider.render(policy)
        validation = provider.validate(text)
    except ProviderError as exc:
        return None, [blocker(exc.code, detail=exc.detail[:200])]
    result = dhcp.ApplyResult(validation["ok"], "VALIDATED" if validation["ok"] else "FAILED", text, dhcp.base.sha256_text(text),
                              validation=validation, code="" if validation["ok"] else "DHCP_PROVIDER_ERROR")
    row = _record_application(network, provider, result, actor=actor, sessions=[r.session_id for r in policy.reservations])
    return row, [] if result.ok else [blocker("DHCP_PROVIDER_ERROR")]


def apply_policy(network, *, actor: str, runner=None):
    """Validate, atomically apply to the isolated provider, read back.  -> (application row, blockers)."""
    problems = stored_network_problems(network)
    if problems:
        return None, problems
    provider = dhcp.for_network(network, runner=runner)
    if not provider.operational:
        return None, [blocker("DHCP_PROVIDER_UNSUPPORTED", provider=network.provider)]
    policy = build_policy(network)
    try:
        result = provider.apply(policy)
    except ProviderError as exc:
        return None, [blocker(exc.code, detail=exc.detail[:200])]
    row = _record_application(network, provider, result, actor=actor, sessions=[r.session_id for r in policy.reservations])
    return row, [] if result.ok else [blocker(result.code or "DHCP_PROVIDER_ERROR")]


def rollback_policy(network, *, actor: str, runner=None):
    provider = dhcp.for_network(network, runner=runner)
    try:
        result = provider.rollback()
    except ProviderError as exc:
        return None, [blocker(exc.code, detail=exc.detail[:200])]
    row = _record_application(network, provider, result, actor=actor, sessions=[])
    return row, [] if result.ok else [blocker(result.code or "DHCP_PROVIDER_ERROR")]


def policy_current(network) -> bool:
    """Whether the last APPLIED policy carries exactly the sessions that are eligible now (False = re-apply needed)."""
    last = network.applications.filter(state__in=("APPLIED", "ROLLED_BACK")).order_by("-id").first()
    wanted = sorted(s.session_id for s in eligible_sessions(network) if s.artifacts.filter(state="ACTIVE").exists())
    return last is not None and last.state == "APPLIED" and sorted(last.sessions) == wanted
