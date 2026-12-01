"""REM-IFACE-MTU-DEFAULT: remove an explicit interface MTU that lowers the MTU below the platform default which tracked intent
requires (the interface block of the device's inventory template sets no ``mtu``).

Remediates runbook finding ``F-mtu`` (HC21: an interface MTU below intent with size-dependent DF loss).  The delta is derived with
the EXISTING Remove Configuration workflow from the live running-config snapshot: exactly one parser-validated attribute item
``interface <X>`` / ``no mtu <N>`` whose restore is the captured ``mtu <N>`` line.  The script never chooses an MTU value: it only
removes a drifted override, and only where intent declares the default.  An interface whose intent states an explicit MTU, a
broader delta, an unrestorable item or an unsupported platform is refused, never widened.  No standing policy may cover it
(``governance.RECOVERY_OPERATIONS``): it runs only after a human approves the exact derived delta.
"""

from __future__ import annotations

import re

from ... import workbench_service
from .... import models
from ...config_workbench import removal, semantics
from ...execution import capability
from .base import Derivation, RemediationScript, ScriptRefused

ID, VERSION = "REM-IFACE-MTU-DEFAULT", "1"
INTENDED = "mtu_default"
MTU_LINE = re.compile(r"^mtu (\d+)$")


def _norm(text: str) -> list[str]:
    return [line.rstrip() for line in (text or "").splitlines() if line.strip() and line.strip() != "!"]


def mtu_line(snapshot, interface: str) -> tuple[int, int] | None:
    """(line number, MTU) of a literal ``mtu N`` directly under ``interface <X>`` in the snapshot; None if the interface sets none."""
    model = semantics.build_model(snapshot.text, snapshot.platform)
    for number, attr in model.attributes.items():
        node = model.tree.node(number)
        match = MTU_LINE.match(node.stripped) if node is not None else None
        if match and attr.kind == "mtu" and [n.text for n in node.ancestors()] == [f"interface {interface}"]:
            return number, int(match.group(1))
    return None


def _operation(scope: dict) -> dict:
    return {"kind": "mtu_change", "device": scope["device"], "interface": scope["interface"], "intended_state": INTENDED}


def _targets(observed: dict) -> list[dict]:
    """HC21 ``mtus`` ({"<device>:<interface>": MTU}) -> the interfaces whose MTU is below the case's expected MTU."""
    expected = observed.get("expected_mtu", 1500)
    out = []
    for key, value in sorted((observed.get("mtus") or {}).items()):
        device, _, interface = str(key).partition(":")
        if device and interface and isinstance(value, int) and isinstance(expected, int) and value < expected:
            out.append({"device": device, "interface": interface})
    return out


def _addressed_fault(scope: dict) -> str:
    return f"{scope['device']} {scope['interface']} MTU override below the platform default that intent requires"


def _observe(snapshot, scope: dict) -> dict:
    found = mtu_line(snapshot, scope["interface"])
    return {"mtu": found[1] if found else "default", "line": found[0] if found else None}


def _observed_state(pre: dict) -> str | None:
    value = pre.get("mtu")
    return None if value is None else (INTENDED if value == "default" else f"mtu_{value}")


def _intended_state(deps, scope: dict) -> str | None:
    """``mtu_default`` when the tracked template's interface block sets no MTU; an explicit intended MTU is not this script's."""
    intents = deps.mtu_intent(scope["device"]) or {}
    value = intents.get(scope.get("interface"))
    return None if value is None else (INTENDED if value == "default" else f"mtu_{value}")


def _derive(snapshot, scope: dict) -> Derivation:
    iface = scope["interface"]
    found = mtu_line(snapshot, iface)
    if found is None:
        raise ScriptRefused("NOOP", f"{iface} sets no MTU override: already at the platform default")
    line, value = found
    header, delta_line = f"interface {iface}", f"   no mtu {value}"
    selection = workbench_service.removal_selection(models.RemovalMode.LINE_RANGE, from_line=line, to_line=line)
    analysis = workbench_service.analyze_removal(snapshot, models.RemovalMode.LINE_RANGE, selection)
    items = analysis.get("items") or []
    if not (analysis.get("status") == "READY" and len(items) == 1 and items[0]["removal_lines"] == [header, delta_line]
            and not analysis.get("proposals")):
        raise ScriptRefused("SCOPE_VIOLATION", f"the derived delta is not exactly 'interface/no mtu {value}'")
    item = items[0]
    if not (item["restorable"] and _norm("\n".join(item["restore_lines"])) == [header, f"   mtu {value}"]
            and item["support"] == removal.PARSER_VALIDATED
            and capability.capability_for(snapshot.platform, "config_removal_detach").compensation == "SUPPORTED"):
        raise ScriptRefused("ROLLBACK_NOT_READY", "compensation from the captured pre-change state is unavailable")
    return Derivation(script_id=ID, script_version=VERSION, device=scope["device"], target=iface, operation=_operation(scope),
                      delta=(header, delta_line), restore=tuple(item["restore_lines"]), pre_state={"mtu": value, "line": line},
                      selection=selection, snapshot_id=str(snapshot.snapshot_id))


def _build_change(snapshot, derivation: Derivation, actor: str, title: str):
    return workbench_service.create_removal_change(snapshot=snapshot, mode=models.RemovalMode.LINE_RANGE, selection=derivation.selection,
                                                   actor=actor, title=title)


def _plan_in_scope(configlets: list, derivation: Derivation) -> bool:
    restore = [derivation.delta[0], derivation.delta[1].replace("no mtu ", "mtu ", 1)]
    return (len(configlets) == 1 and configlets[0].target_device == derivation.device
            and _norm(configlets[0].rendered_config) == list(derivation.delta)
            and _norm(configlets[0].rollback_config) in (restore, []))


def _fixed(snapshot, scope: dict) -> bool:
    return snapshot is not None and mtu_line(snapshot, scope["interface"]) is None


SCRIPT = RemediationScript(
    id=ID, version=VERSION, title="Restore the intended default MTU (no mtu)", kind="mtu_change",
    findings=("F-mtu",), categories=("MTU_DRIFT",),
    rollback_steps=("Change Engine compensation re-applies the captured 'mtu <N>' line (pre-change state)",),
    operation=_operation, targets=_targets, addressed_fault=_addressed_fault, observe=_observe, derive=_derive,
    build_change=_build_change, plan_in_scope=_plan_in_scope, fixed=_fixed,
    intended_state=_intended_state, observed_state=_observed_state)
