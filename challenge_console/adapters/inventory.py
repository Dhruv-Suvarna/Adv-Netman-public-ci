"""The tracked lab inventory, read once per call: which endpoints are probed, which devices are managed.

``inventory.yml`` is the same source the website's traffic endpoint catalogue and health engine use (``hosts`` and
``network_devices``); nothing here is a second inventory.  A device is treated as managed when it has a management-VLAN monitoring
address -- the tracked rule ("each managed device has a dedicated mgmt_swt link"); R5 (``address: auto``, ``edge``) is not.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from ..models import V4, V6, ProbeSpec

PLATFORMS = {"ceos": "ceos", "arista_ceos": "ceos", "linux": "linux", "ubuntu_frr": "linux"}


@dataclass(frozen=True)
class Endpoint:
    name: str
    container: str
    families: tuple[str, ...]
    static: tuple[tuple[str, str], ...] = ()   # fixed (family, address) pairs: probed AND used as the ping source (``ping -I``)

    @property
    def static_addresses(self) -> dict[str, str]:
        return dict(self.static)


@dataclass(frozen=True)
class ManagedDevice:
    name: str
    container: str
    platform: str                 # "ceos" / "linux"
    address: str = ""
    address_v6: str = ""


def load(path: Path) -> dict:
    with open(path, encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


def endpoints(document: dict, *, webserver: tuple[str, str, str] | None = None) -> list[Endpoint]:
    """The probed endpoints and the address families the lab design gives each (H4 is IPv6-only by design).

    ``webserver`` = (name, IPv4, IPv6): the web server joins the mesh by its fixed service addresses (it has no DHCP address to
    discover, and replies / probes sourced from its unrouted transit address would fail by design)."""
    lab = str(document.get("lab_name") or "")
    found = []
    for name, flags in sorted((document.get("hosts") or {}).items()):
        flags = flags or {}
        families = tuple(f for f, on in ((V4, flags.get("ipv4", True)), (V6, flags.get("ipv6", True))) if on)
        found.append(Endpoint(str(name), f"clab-{lab}-{name}", families))
    if webserver and webserver[0]:
        name, v4, v6 = webserver
        static = tuple((family, address) for family, address in ((V4, v4), (V6, v6)) if address)
        found.append(Endpoint(str(name), f"clab-{lab}-{name}", tuple(f for f, _a in static), static))
    return found


def probe_plan(found: list[Endpoint]) -> list[ProbeSpec]:
    """Full mesh: every endpoint probes every OTHER endpoint over every family both have, so a failure anywhere in the switched /
    routed fabric shows on the exact pair.  No row exists for a family an endpoint does not have (no H4 IPv4)."""
    plan = [ProbeSpec(source.name, family, destination.name)
            for family in (V4, V6) for source in found for destination in found
            if source.name != destination.name and family in source.families and family in destination.families]
    return sorted(plan, key=lambda spec: (spec.source, spec.family, spec.destination))


def managed_devices(document: dict) -> list[ManagedDevice]:
    lab = str(document.get("lab_name") or "")
    found = []
    for name, entry in sorted((document.get("network_devices") or {}).items()):
        monitoring = (entry or {}).get("monitoring") or {}
        address = monitoring.get("address")
        platform = PLATFORMS.get(str(monitoring.get("platform") or ""))
        if (entry or {}).get("edge") or not address or address == "auto" or platform is None:
            continue
        found.append(ManagedDevice(str(name), f"clab-{lab}-{name}", platform, str(address), str(monitoring.get("address_v6") or "")))
    return found


def network_device_names(document: dict) -> list[str]:
    return sorted(str(name) for name in (document.get("network_devices") or {}))
