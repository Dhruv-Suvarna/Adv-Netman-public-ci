"""The Troubleshooter's device scope: every network device NMAS manages, re-resolved on every use.

Scope is never a fixed list.  It is the shared managed-device resolver's view (``core.services.devices.resolver.engine_devices``:
the tracked ``inventory.yml`` devices plus every live provisioning-registry device), minus every device whose registry rows are
all terminal (``DEVICE_LIFECYCLE_TERMINAL``: decommissioned / withdrawn).  A newly admitted device therefore enters scope on the
next intake pass and a removed one leaves it, without a restart or a configuration change.

Per device it also answers HOW it is read and WHAT it is intended to be:

* ``console(name)``: the trusted Containerlab console container the resolver records (the Lab 1 read path), else ''.
* ``registry_device(name)``: the live ``ManagedDevice`` row; a device without a console is read through the commissioning
  transport (``commissioning.transport``: pinned host key, the device's own transitioned read credential, ``purpose="READ"``).
* ``netbox_interfaces(name)``: per-interface intent from NetBox (NMAS's source of truth): ``enabled`` and ``mtu`` (null = the
  platform default).  Used only for a registered device outside the tracked inventory; an inventory device's template is its intent.

Everything here is read-only and fails closed: an unreadable source yields ``None`` (unknown), never an assumed healthy value.
"""

from __future__ import annotations

from typing import Any

from core import models


def _terminal() -> tuple[str, ...]:
    return tuple(str(getattr(s, "value", s)) for s in models.DEVICE_LIFECYCLE_TERMINAL)


def managed() -> dict[str, dict]:
    """The resolver's engine view (inventory devices, then live registry devices)."""
    from core.services.health import inventory as health_inventory

    return health_inventory.managed_devices()


def removed(names: set[str]) -> set[str]:
    """Names among ``names`` that the registry knows only in terminal states (decommissioned / withdrawn)."""
    seen, live = set(), set()
    for name, state in models.ManagedDevice.objects.filter(name__in=sorted(names)).values_list("name", "lifecycle_state"):
        seen.add(name)
        if str(state) not in _terminal():
            live.add(name)
    return seen - live


def devices() -> tuple[str, ...]:
    """Every in-scope device name, sorted: managed by NMAS and not removed."""
    names = set(managed())
    return tuple(sorted(names - removed(names)))


def console(name: str) -> str:
    """The device's Containerlab console container ('' when it has none and must be read through its transport)."""
    return str((managed().get(name) or {}).get("container") or "")


def registry_device(name: str) -> Any:
    """The device's live (non-terminal) registry row, newest first, else None."""
    return (models.ManagedDevice.objects.filter(name=name).exclude(lifecycle_state__in=_terminal()).order_by("-id").first())


def transport_problems(name: str) -> list[str]:
    """Why ``name`` cannot be read through the commissioning transport ([] when it can)."""
    from core.services.commissioning import transport

    return list(transport.problems(registry_device(name), purpose="READ"))


def transport_json(name: str, command: str) -> dict | None:
    """``<command> | json`` read over the device's commissioning transport (READ purpose).  None when not authorized or unreadable."""
    import json

    from core.services.commissioning import transport

    if transport_problems(name):
        return None
    connection = None
    try:
        connection = transport.read_connection({"name": name, "platform": "ceos"})
        doc = json.loads(connection.send_command(f"{command} | json"))
        return doc if isinstance(doc, dict) else None
    except Exception:  # pylint: disable=broad-exception-caught  # noqa: BLE001 - an unreadable device is reported unread, never healthy
        return None
    finally:
        if connection is not None:
            try:
                connection.disconnect()
            except Exception:  # pylint: disable=broad-exception-caught  # noqa: BLE001 - closing a read session never fails the read
                pass


def in_inventory(name: str) -> bool:
    """True for a device of the tracked ``inventory.yml`` (its template is its only intent source)."""
    from core.services.health import inventory as health_inventory

    return str(name) in ((health_inventory.load_inventory() or {}).get("network_devices") or {})


def netbox_interfaces(name: str) -> dict[str, dict] | None:
    """{interface: {"enabled": bool, "mtu": int | None}} from NetBox for a registered device outside the tracked inventory; None when
    unknown.  An inventory device never falls back to NetBox: its tracked template is its intent (absent template == unknown)."""
    if in_inventory(name) or registry_device(name) is None:
        return None
    from core.services import nsot_service

    try:
        answer = nsot_service.get_interfaces(name)
    except Exception:  # pylint: disable=broad-exception-caught  # noqa: BLE001 - an unavailable source of truth is unknown intent
        return None
    rows = answer.get("data") if isinstance(answer, dict) and answer.get("status") == "available" else None
    if not isinstance(rows, list):
        return None
    out: dict[str, dict] = {}
    for row in rows:
        if not isinstance(row, dict) or not row.get("name") or (row.get("device") not in (None, name)):
            continue
        mtu = row.get("mtu")
        out[str(row["name"])] = {"enabled": row.get("enabled") is not False,
                                 "mtu": mtu if isinstance(mtu, int) and not isinstance(mtu, bool) else None}
    return out or None
