"""Read-only adapter for the existing NetworkX topology service.

This module consumes the already-authoritative ``GET /api/topology`` API.  It
does not inspect Containerlab, query devices, access NetBox, or construct a
graph.  Views call this boundary and never know the upstream service address.
"""

from __future__ import annotations

import json
import math
import socket
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from django.conf import settings

UNAVAILABLE_MESSAGE = "Topology service temporarily unavailable."
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
NODE_STATES = {"HEALTHY", "STALE", "OFFLINE", "UNKNOWN"}
EDGE_STATES = {"UP", "DOWN", "DEGRADED", "UNKNOWN"}
FORBIDDEN_KEY_PARTS = {
    "password",
    "passwd",
    "secret",
    "token",
    "webhook",
    "credential",
    "apikey",
    "api_key",
    "private_key",
}


class TopologyResponseError(ValueError):
    """The upstream response was unsafe or did not match schema version 1."""


def _contains_forbidden_key(value) -> bool:
    if isinstance(value, dict):
        for key, nested in value.items():
            normalized = str(key).lower()
            if any(part in normalized for part in FORBIDDEN_KEY_PARTS):
                return True
            if _contains_forbidden_key(nested):
                return True
    elif isinstance(value, list):
        return any(_contains_forbidden_key(item) for item in value)
    return False


def _validate_upstream_url(url: str) -> None:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise TopologyResponseError("Configured topology service URL is invalid")
    if parsed.query or parsed.fragment or parsed.path != "/api/topology":
        raise TopologyResponseError("Configured topology service URL must target /api/topology")


def _validate_payload(payload) -> dict:
    if not isinstance(payload, dict) or payload.get("schema_version") != 1:
        raise TopologyResponseError("Unexpected topology schema version")
    graph = payload.get("graph")
    if not isinstance(graph, dict):
        raise TopologyResponseError("Topology graph is missing")
    nodes, edges = graph.get("nodes"), graph.get("edges")
    if not isinstance(nodes, list) or not isinstance(edges, list):
        raise TopologyResponseError("Topology nodes or edges are invalid")
    if not all(isinstance(item, dict) for item in [*nodes, *edges]):
        raise TopologyResponseError("Topology members must be objects")

    node_ids = [item.get("id") for item in nodes]
    edge_ids = [item.get("id") for item in edges]
    if not all(isinstance(item, str) and item for item in node_ids):
        raise TopologyResponseError("Topology node identities are invalid")
    if not all(isinstance(item, str) and item for item in edge_ids):
        raise TopologyResponseError("Topology edge identities are invalid")
    if len(node_ids) != len(set(node_ids)):
        raise TopologyResponseError("Topology node identities are invalid")
    if len(edge_ids) != len(set(edge_ids)):
        raise TopologyResponseError("Topology edge identities are invalid")
    if not all(item.get("health") in NODE_STATES for item in nodes):
        raise TopologyResponseError("Topology node health is invalid")
    if not all(item.get("status") in EDGE_STATES for item in edges):
        raise TopologyResponseError("Topology edge state is invalid")
    node_id_set = set(node_ids)
    if not all(
        isinstance(item.get("source"), str)
        and isinstance(item.get("target"), str)
        and item["source"] in node_id_set
        and item["target"] in node_id_set
        for item in edges
    ):
        raise TopologyResponseError("Topology edge endpoint is invalid")
    try:
        coordinates_valid = all(
            math.isfinite(float(item[axis])) for item in nodes for axis in ("x", "y")
        )
    except (KeyError, TypeError, ValueError):
        coordinates_valid = False
    if not coordinates_valid:
        raise TopologyResponseError("Topology layout coordinates are invalid")
    if _contains_forbidden_key(payload):
        raise TopologyResponseError("Topology response contains a forbidden field")

    # The upstream deliberately degrades graph health when InfluxDB cannot be
    # read.  Preserve that state, but never relay its raw internal exception.
    backend = payload.get("backend")
    if not isinstance(backend, dict):
        raise TopologyResponseError("Topology backend status is invalid")
    if isinstance(backend, dict) and backend.get("error"):
        backend["error"] = "Monitoring evidence temporarily unavailable."
    return payload


def _fetch_payload() -> dict:
    url = settings.TOPOLOGY_SERVICE_URL
    _validate_upstream_url(url)
    request = Request(
        url,
        headers={"Accept": "application/json", "User-Agent": "NMAS-Django/1"},
        method="GET",
    )
    with urlopen(request, timeout=settings.TOPOLOGY_SERVICE_TIMEOUT_SECONDS) as response:
        body = response.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            raise TopologyResponseError("Topology response is too large")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TopologyResponseError("Topology response is not valid JSON") from exc
    return _validate_payload(payload)


def get_topology_summary() -> dict:
    """Return safe presentation data or an explicit degraded-state result."""
    try:
        payload = _fetch_payload()
    except (
        HTTPError,
        URLError,
        socket.timeout,
        TimeoutError,
        OSError,
        TypeError,
        ValueError,
        AttributeError,
        RecursionError,
    ):
        return {
            "status": "unavailable",
            "message": UNAVAILABLE_MESSAGE,
            "data": None,
            "node_count": 0,
            "edge_count": 0,
        }
    from django.conf import settings

    if getattr(settings, "DEMO_RUNTIME", None):  # the Lab 8 demo instance only; every other instance keeps the baseline graph
        _overlay_commissioned(payload)
    nodes = payload["graph"]["nodes"]
    edges = payload["graph"]["edges"]
    return {
        "status": "available",
        "message": "Live read-only topology loaded.",
        "data": payload,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "generated_at": payload.get("generated_at"),
        "backend_status": payload["backend"].get("status", "UNKNOWN"),
    }


TIER_SPACING_X = 150.0   # the baseline layered layout's column spacing


def _age(at, now) -> float | None:
    from datetime import datetime

    try:
        stamp = datetime.fromisoformat(str(at))
    except (TypeError, ValueError):
        return None
    return max(0.0, (now - stamp).total_seconds())


def _classify(age, thresholds: dict) -> tuple[str, str]:
    """The baseline topology service's node rule, on the same configured thresholds."""
    if age is None:
        return "UNKNOWN", "No retained telemetry evidence exists"
    healthy, stale = int(thresholds.get("healthy_max", 60)), int(thresholds.get("stale_max", 120))
    if age <= healthy:
        return "HEALTHY", f"Latest telemetry is {age:.1f}s old"
    if age <= stale:
        return "STALE", f"Latest telemetry is {age:.1f}s old"
    return "OFFLINE", f"Latest telemetry is {age:.1f}s old (freshness timeout exceeded)"


def _overlay_commissioned(payload: dict) -> None:
    """Extend NMAS's displayed graph from the persisted, verified Phase 8 NetworkX graph.

    The legacy topology service intentionally reads the frozen Lab 1 snapshot.  A newly admitted device belongs here only when
    the lifecycle projection has a real active production attachment.  Its node carries the same fields, layout rules and health
    rule as a baseline node, fed by the real samples its ACTIVE monitoring target's collector acquired (``ssh_telemetry``).
    The baseline service stays untouched.
    """
    from django.utils import timezone

    from .. import models
    from .infrastructure import ssh_telemetry, topology

    projected = topology.graph()
    nodes = payload["graph"]["nodes"]
    edges = payload["graph"]["edges"]
    by_name = {node["id"]: node for node in nodes}
    thresholds = payload.get("health_thresholds_seconds") or {}
    observed = ssh_telemetry.read_status()
    targets = {t.name: t for t in models.MonitoringTarget.objects.filter(state=models.MonitoringTargetState.ACTIVE)}
    # the edge rows are owned by the admitted device: local_interface is on that device, peer_interface on the peer
    owned = [edge for edge in models.TopologyEdge.objects.select_related("device").filter(
        active=True, kind="PRODUCTION").order_by("pk")]
    now = timezone.now()
    added = True
    while added:  # a device admitted behind another new device (R7 behind R6) is placed once its parent is
        added = False
        for _id, attributes in projected.nodes(data=True):
            name = attributes.get("name")
            if name in by_name or attributes.get("state") != "IN_SERVICE":
                continue
            uplinks = [(by_name[edge.peer], edge.local_interface) for edge in owned
                       if edge.device.name == name and edge.peer in by_name]
            uplinks += [(by_name[edge.device.name], edge.peer_interface) for edge in owned
                        if edge.peer == name and edge.device.name in by_name]
            if not uplinks:
                continue
            parent, local_interface = uplinks[0]
            tier = parent.get("presentation_tier")
            row = [float(node["x"]) for node in nodes if node.get("presentation_tier") == tier and abs(float(node["y"]) - float(parent["y"])) < 1]
            target = targets.get(name)
            sample = observed.get(name, {}) if target else {}
            age = _age(sample.get("at"), now) if sample else None
            health, reason = _classify(age, thresholds) if target else (
                "UNKNOWN", "No continuous monitoring stream is configured for this endpoint")
            collector = next((key for key, spec in ((target.collectors or {}) if target else {}).items() if spec.get("enabled")), "")
            node = {"id": name, "canonical_name": name, "platform": "ceos" if attributes.get("platform") == models.Platform.ARISTA_CEOS
                    else attributes.get("platform", ""),
                    "kind": attributes.get("platform", ""), "role": attributes.get("role") or "router",
                    "image": f"ceos:{sample['version'].split('-')[0]}" if sample.get("version") else None,
                    "runtime_state": "running" if health in ("HEALTHY", "STALE") else "unknown",
                    "presentation_region": parent.get("presentation_region", "data-plane"), "presentation_tier": tier,
                    "x": max(row, default=float(parent["x"])) + TIER_SPACING_X, "y": float(parent["y"]),
                    "health": health, "health_reason": reason,
                    "monitored": target is not None, "monitoring_address": target.address if target else None,
                    "monitoring_address_v6": _first_v6(sample, local_interface) if target else None,
                    "monitoring_interface": local_interface if target else None,
                    "monitoring_implementation": "NMAS pinned SSH (commissioning transport)" if collector == "ssh" else collector,
                    "management_ipv4": None, "management_ipv6": None,
                    "last_telemetry_timestamp": sample.get("at"), "telemetry_age_seconds": round(age, 2) if age is not None else None,
                    "cpu_percent": sample.get("cpu_percent"), "memory_percent": sample.get("memory_percent"),
                    "recent_critical_syslog_count": 0, "recent_snmp_trap_count": 0, "latest_event_timestamp": None,
                    "attention": False, "lifecycle_state": attributes["state"], "device_id": _id}
            nodes.append(node)
            by_name[name] = node
            added = True
    stale = int(thresholds.get("stale_max", 120))
    for row in owned:
        left, right = row.device.name, row.peer
        if left not in by_name or right not in by_name:
            continue
        if not any(by_name[name].get("device_id") for name in (left, right)):
            continue
        sides = ((left, row.local_interface), (right, row.peer_interface))
        edge = _observed_edge(sides, by_name, observed, now, stale, row.source)
        if not any(existing["id"] == edge["id"] for existing in edges):
            edges.append(edge)
    _overlay_hosts(nodes, edges, by_name, observed, now, thresholds)


def _first_v6(sample: dict, interface) -> str | None:
    """The first global IPv6 address (no prefix length) the collector read back on ``interface``; None when there is none."""
    found = ((sample or {}).get("ipv6") or {}).get(interface) or []
    return str(found[0]).split("/")[0] if found else None


def _endpoint(name: str, interface: str, sample: dict, now, stale: int) -> dict:
    state = ((sample or {}).get("interfaces") or {}).get(interface) or {}
    age = _age(sample.get("at"), now) if state else None
    return {"node": name, "interface": interface, "monitor_interface": interface,
            "admin_status": state.get("admin_status"), "oper_status": state.get("oper_status"),
            "errors": state.get("errors"), "discards": state.get("discards"),
            "last_update": sample.get("at") if state else None,
            "age_seconds": round(age, 2) if age is not None else None,
            "evidence_fresh": age is not None and age <= stale and state.get("oper_status") is not None}


def _observed_edge(sides, by_name: dict, observed: dict, now, stale: int, source: str) -> dict:
    """One data-plane edge whose status follows the baseline rule on the fresh endpoint evidence the collector holds
    (only NMAS-collected endpoints have evidence; a host or baseline peer contributes none)."""
    endpoint_state = [_endpoint(name, interface, observed.get(name, {}) if by_name[name].get("device_id") else {}, now, stale)
                      for name, interface in sides]
    fresh = [item for item in endpoint_state if item["evidence_fresh"]]
    if any(item["oper_status"] != "UP" for item in fresh):
        status, reason = "DOWN", "A fresh monitored endpoint reports oper-status != UP"
    elif any(item["admin_status"] != "UP" for item in fresh):
        status, reason = "DEGRADED", "A fresh monitored endpoint reports admin-status != UP"
    elif fresh:
        status, reason = "UP", "Fresh endpoint evidence reports admin/oper UP on the approved, verified attachment"
    else:
        status, reason = "UNKNOWN", "No fresh monitored endpoint evidence is available"
    (left, _), (right, _) = sides
    return {"id": "--".join(sorted(f"{name}:{interface}" for name, interface in sides)), "source": left, "target": right,
            "plane": "data",
            "endpoints": [{"node": item["node"], "interface": item["interface"], "monitor_interface": item["interface"]}
                          for item in endpoint_state],
            "endpoint_state": endpoint_state,
            "status": status, "health": status, "health_reason": reason,
            "status_source": "pinned_ssh" if fresh else "none",
            "last_state_update": max((item["last_update"] for item in fresh), default=None),
            "recent_link_event_count": 0, "latest_link_event": None, "latest_link_event_timestamp": None,
            "attachment_source": source}


def _overlay_hosts(nodes: list, edges: list, by_name: dict, observed: dict, now, thresholds: dict) -> None:
    """Disposable lab end hosts declared in the demo runtime ``hosts.json`` (H5), drawn exactly like the baseline end hosts H1-H4.

    An end host is never a managed or monitored device: its node carries the baseline end-host fields and values (``UNKNOWN``
    health, "No continuous monitoring stream ...", no monitoring address), so it renders and reads like H1-H4.  It is drawn from
    its declaration (as H1-H4 are drawn from the lab topology file) behind its displayed, NMAS-collected router; its access link's
    state comes from that router's own fresh port evidence, as H1's link state comes from S1's.
    """
    from .infrastructure import ssh_telemetry

    stale = int(thresholds.get("stale_max", 120))
    for name, declared in sorted(ssh_telemetry.declared_hosts().items()):
        router, access, interface = declared.get("attached_to"), declared.get("access_interface"), declared.get("interface")
        if name in by_name or router not in by_name or not by_name[router].get("device_id") or not (access and interface):
            continue
        parent = by_name[router]
        # optional declared placement relative to the attached device: "below" (default, next tier) or "right" (same row)
        if declared.get("placement") == "right":
            tier = parent.get("presentation_tier") or 0
            row_x = [float(node["x"]) for node in nodes if node.get("presentation_tier") == tier
                     and abs(float(node["y"]) - float(parent["y"])) < 1]
            x, y = max(row_x, default=float(parent["x"])) + TIER_SPACING_X, float(parent["y"])
        else:
            tier = (parent.get("presentation_tier") or 0) + 1
            row_y = [float(node["y"]) for node in nodes if node.get("presentation_tier") == tier]
            x, y = float(parent["x"]), row_y[0] if row_y else float(parent["y"]) + 130.0
        node = {"id": name, "canonical_name": name, "platform": "linux-endpoint", "kind": "linux", "role": "host",
                "image": declared.get("image"), "runtime_state": "running",
                "presentation_region": parent.get("presentation_region", "data-plane"), "presentation_tier": tier,
                "x": x, "y": y,
                "health": "UNKNOWN", "health_reason": "No continuous monitoring stream is configured for this endpoint",
                "monitored": False, "monitoring_address": None, "monitoring_address_v6": None, "monitoring_interface": None,
                "monitoring_implementation": "none", "management_ipv4": None, "management_ipv6": None,
                "last_telemetry_timestamp": None, "telemetry_age_seconds": None, "cpu_percent": None, "memory_percent": None,
                "recent_critical_syslog_count": 0, "recent_snmp_trap_count": 0, "latest_event_timestamp": None, "attention": False}
        nodes.append(node)
        by_name[name] = node
        edge = _observed_edge(((name, interface), (router, access)), by_name, observed, now, stale, "LAB_HOST_DECLARATION")
        if not any(existing["id"] == edge["id"] for existing in edges):
            edges.append(edge)
