"""The isolation intent of one bootstrap port, derived from the upstream's own running configuration.  Pure: text in, intent out.

The intent names every element separately so each is verified on its own:

    L2               the port is a dedicated routed port (no switchport, no subinterface, no port-channel member)
    IPV4 / IPV6      what the device may send (ingress) and what may be forwarded to it (egress)
    CONTROL_PLANE    routing processes that would form an adjacency on the port are made passive
    MANAGEMENT_PLANE the upstream's own SSH service refuses the bootstrap side; other enabled services block the policy

Anything the builder cannot prove safe becomes a blocker with a stable code; nothing is guessed.  Operations already present
on the upstream are never "adopted": a fresh policy plans only into a port that holds none of NMAS's statements.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json

from ..config_workbench.structure import config_paths
from . import eos

SCHEMA = 1


def digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def _problem(code: str, detail: str = "") -> dict:
    return {"code": code, "detail": str(detail)[:200]}


def management_child(config_text: str, subinterfaces: list[str], network, names: dict, nmas_sources=()) -> tuple[dict, list[str]]:
    """-> (the MANAGEMENT_CHILD element or {}, undeclared subinterfaces).  Exactly one subinterface may be declared: the one with
    the network's ``management_vlan`` in its ``management_vrf``, with NMAS's IPv4 sources to scope it to NMAS SSH."""
    vlan, vrf = getattr(network, "management_vlan", None), getattr(network, "management_vrf", "")
    sources = sorted(str(s) for s in nmas_sources if ipaddress.ip_address(str(s)).version == 4)
    declared, undeclared = [], []
    for name in subinterfaces:
        facts = eos.subinterface_facts(config_text, name)
        (declared if vlan and vrf and facts["vlan"] == int(vlan) and facts["vrf"] == vrf and sources else undeclared).append(name)
    if len(declared) != 1:
        return {}, undeclared + declared
    ingress, egress = eos.child_entries(sources)
    # the VRF's only other member is where the device's traffic leaves the VRF (its ingress filter is attached there, outbound)
    exits = [name for name in eos.vrf_members(config_text, vrf) if name != declared[0]]
    exit_ = exits[0] if len(exits) == 1 and not eos.subinterface_facts(config_text, exits[0])["out_acl"] else ""
    child = {"interface": declared[0], "vrf": vrf, "vlan": int(vlan), "acl": names["child4"], "entries": ingress,
             "out_acl": names["child4out"], "out_entries": egress, "exit": exit_, "vrf_members": [declared[0], *exits]}
    parent = exit_.split(".", 1)[0] if "." in exit_ else ""
    if parent:      # the exit is a subinterface: its parent's egress ACL is what cEOS enforces for it
        busy = eos.subinterface_facts(config_text, parent)["out_acl"]
        child.update({"exit_parent": "" if busy else parent, "exit_acl": names["child4exit"],
                      "exit_entries": eos.exit_parent_entries(sources, eos.subinterface_facts(config_text, declared[0])["ipv4"])})
        if busy:
            child["exit"] = ""          # the parent already filters egress: refused (ISOLATION_PORT_SHARED), never replaced
    return child, undeclared


def build(*, device_id: str, upstream: str, interface: str, network, config_text: str, nmas_sources=()) -> tuple[dict, list, list, dict]:
    """-> (intent, apply operations, problems, facts).  ``network`` is the device's BootstrapNetwork; ``nmas_sources`` are the
    addresses NMAS manages the upstream from (the management ACL must never refuse them)."""
    problems: list[dict] = []
    port = eos.interface_facts(config_text, interface)
    facts = {"port": {k: port[k] for k in ("exists", "routed", "ipv4", "ipv6", "access_groups", "helpers", "vrf", "channel_group",
                                           "shutdown", "subinterfaces")}}
    if not port["exists"]:
        return {}, [], [_problem("ISOLATION_PORT_NOT_FOUND", interface)], facts
    if not port["routed"]:
        problems.append(_problem("ISOLATION_PORT_NOT_ROUTED", "only a dedicated routed port is enforced (no switchport)"))
    names = eos.acl_names(device_id)
    child, undeclared = management_child(config_text, port["subinterfaces"], network, names, nmas_sources)
    if port["channel_group"] or undeclared:
        problems.append(_problem("ISOLATION_PORT_SHARED", "port-channel member or undeclared subinterfaces present"))
    if child and not child["exit"]:
        problems.append(_problem("ISOLATION_PORT_SHARED", f"management VRF {child['vrf']} must have exactly one other member without "
                                                          f"an egress ACL (found {child['vrf_members'][1:]})"))
    if not port["ipv4"]:
        problems.append(_problem("ISOLATION_PORT_NO_ADDRESS", interface))

    prefix = str(ipaddress.ip_network(network.ipv4_prefix, strict=False))
    # a bootstrap gateway may be a SECONDARY when the primary is a declared relay link (relay_link_prefixes: the relay's giaddr)
    links = {str(ipaddress.ip_network(p)) for p in getattr(network, "relay_link_prefixes", None) or ()}
    primary_on_link = any(str(ipaddress.ip_interface(a).network) in links for a in port["ipv4"])
    held = port["ipv4"] + (port.get("ipv4_secondary", []) if primary_on_link else [])
    on_port = {str(ipaddress.ip_interface(a).network) for a in held}
    gateways = {str(ipaddress.ip_interface(a).ip) for a in held}
    if prefix not in on_port or network.gateway not in gateways:
        problems.append(_problem("ISOLATION_BOOTSTRAP_NETWORK_MISMATCH", f"{interface} is not {network.gateway} on {prefix}"))
    if network.service_address not in port["helpers"]:
        problems.append(_problem("ISOLATION_BOOTSTRAP_NETWORK_MISMATCH", f"{interface} does not relay DHCP to {network.service_address}"))

    foreign = {k: v for k, v in port["access_groups"].items() if not v.startswith(eos.ACL_PREFIX)}
    if foreign:
        problems.append(_problem("ISOLATION_FOREIGN_ACL", f"{interface} already filters with {sorted(foreign.values())}"))

    routing = eos.routing_facts(config_text, interface)
    facts["routing"] = routing
    for item in routing["unsupported"]:
        problems.append(_problem("ISOLATION_ROUTING_UNSUPPORTED", f"{item['protocol']}: {item['reason']}"))

    denied = eos.management_denied(eos.port_ipv4(port), port["ipv6"])
    management = eos.management_plan(config_text, denied, port["vrf"], names)
    facts["management"] = {"denied": denied, "blocked": management["blocked"]}
    for reason in management["blocked"]:
        problems.append(_problem("ISOLATION_MGMT_PLANE_EXPOSED", reason))
    for source in nmas_sources:
        if eos.locks_out(source, denied):
            problems.append(_problem("ISOLATION_MGMT_PLANE_EXPOSED", f"the management ACL would refuse NMAS's own source {source}"))

    bootstrap = {"prefix": prefix, "service_address": network.service_address, "http_port": int(network.http_port)}
    v4_in, v4_out = eos.ipv4_entries(bootstrap), eos.ipv4_egress_entries(bootstrap)
    if child:
        subnets = eos.subinterface_facts(config_text, child["interface"])["ipv4"]
        if not subnets:
            problems.append(_problem("ISOLATION_PORT_NO_ADDRESS", f"management child {child['interface']} has no IPv4 address"))
        extra_in, extra_out = eos.parent_child_entries([s for s in nmas_sources if ipaddress.ip_address(str(s)).version == 4], subnets)
        v4_in, v4_out = [*v4_in[:-1], *extra_in, v4_in[-1]], [*v4_out[:-1], *extra_out, v4_out[-1]]   # before the final deny
    intent = {
        "schema": SCHEMA, "device": device_id,
        "upstream": {"device": upstream, "interface": interface, "platform": "arista_ceos", "vrf": port["vrf"]},
        "bootstrap": bootstrap,
        "elements": {
            "L2": {"mode": "VERIFY", "routed_port": True},
            "IPV4": {"acl": names["in4"], "entries": v4_in, "out_acl": names["out4"], "out_entries": v4_out},
            "IPV6": {"acl": names["in6"], "entries": eos.ipv6_entries(),
                     "out_acl": names["out6"], "out_entries": eos.ipv6_egress_entries()},
            "CONTROL_PLANE": {"ospf_passive": routing["ospf"], "already_passive": routing["already_passive"],
                              # OSPFv3 keys only when the port runs OSPFv3: an IPv4-only policy keeps its earlier intent hash
                              **({"ospf6_passive": routing["ospf6"], "already_passive6": routing["already_passive6"]}
                                 if routing["ospf6"] or routing["already_passive6"] else {})},
            # the control-plane key only when other services need it: an SSH-only policy keeps its earlier intent hash
            "MANAGEMENT_PLANE": {"V4": management["V4"], "V6": management["V6"], **({"CP": management["CP"]} if management.get("CP") else {})},
            # only when the port has a declared management-VRF child: an existing policy keeps its earlier intent hash
            **({"MANAGEMENT_CHILD": child} if child else {}),
        },
    }
    if problems:
        return intent, [], problems, facts
    try:
        ops = eos.render_apply(intent)
    except eos.RenderError as exc:
        return intent, [], [_problem(exc.code if exc.code.startswith("ISOLATION_") else "ISOLATION_PLATFORM_NOT_IMPLEMENTED", exc.detail)], facts
    present = config_paths(config_text)
    for op in ops:
        found = [path for path in op["paths"] if path in present]
        if found:
            problems.append(_problem("ISOLATION_NAME_COLLISION", f"{op['key']}: the upstream already holds {found[0][:120]}"))
    for name, keyword in ((names["in4"], "ip"), (names["out4"], "ip"), (names["mgmt4"], "ip"),
                          (names["in6"], "ipv6"), (names["out6"], "ipv6"), (names["mgmt6"], "ipv6"),
                          (names["cp4"], "ip"), (names["cp6"], "ipv6"), (names["child4"], "ip"), (names["child4out"], "ip")):
        if eos.acl_entries(config_text, name, keyword) is not None and not any(p["code"] == "ISOLATION_NAME_COLLISION" for p in problems):
            problems.append(_problem("ISOLATION_NAME_COLLISION", f"{keyword} access-list {name} already exists"))
    return intent, ([] if problems else ops), problems, facts


def presence(config_text: str, ops) -> dict:
    """{operation key: PRESENT | ABSENT | PARTIAL} of rendered operations in a configuration."""
    present = config_paths(config_text)
    found = {}
    for op in ops:
        hits = sum(1 for path in op["paths"] if path in present)
        found[op["key"]] = "PRESENT" if hits == len(op["paths"]) else "ABSENT" if hits == 0 else "PARTIAL"
    return found


def acl_exact(config_text: str, intent: dict) -> list[str]:
    """ACLs of the intent whose configured entries differ from the intended ones (extra entries included)."""
    wrong = []
    elements = intent["elements"]
    wanted = [(elements["IPV4"]["acl"], "ip", elements["IPV4"]["entries"]), (elements["IPV4"]["out_acl"], "ip", elements["IPV4"]["out_entries"]),
              (elements["IPV6"]["acl"], "ipv6", elements["IPV6"]["entries"]), (elements["IPV6"]["out_acl"], "ipv6", elements["IPV6"]["out_entries"])]
    for family, keyword in (("V4", "ip"), ("V6", "ipv6")):
        element = elements["MANAGEMENT_PLANE"].get(family)
        if element and element["mode"] == "ADD":
            wanted.append((element["acl"], keyword, element["entries"]))
    for tag, keyword in (("v4", "ip"), ("v6", "ipv6")):
        control = (elements["MANAGEMENT_PLANE"].get("CP") or {}).get(tag)
        if control:
            wanted.append((control["acl"], keyword, control["entries"]))
    child = elements.get("MANAGEMENT_CHILD")
    if child:
        wanted += [(child["acl"], "ip", child["entries"]), (child["out_acl"], "ip", child["out_entries"])]
        if child.get("exit_parent"):
            wanted.append((child["exit_acl"], "ip", child["exit_entries"]))
    for name, keyword, entries in wanted:
        configured = eos.acl_entries(config_text, name, keyword)
        if configured is None or [e for e in configured if e != "counters per-entry"] != list(entries):
            wrong.append(name)
    return wrong
