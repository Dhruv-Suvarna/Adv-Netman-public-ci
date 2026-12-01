"""REM-IFACE-ADMIN-ENABLE: restore the administrative state of an interface that is configured ``shutdown`` while tracked intent
requires it up.

Remediates runbook finding ``F-admin-state`` (RB02 HC29, intended ``up`` only) and deterministic fault category
``ADMIN_STATE_MISMATCH``.  The delta is derived with the EXISTING Remove Configuration workflow from the live running-config
snapshot: exactly one parser-validated item ``interface <X>`` / ``no shutdown`` whose restore is the captured ``shutdown`` line.
Anything else (a broader delta, an unrestorable item, an unsupported platform) is refused, never widened.
"""

from __future__ import annotations

from ... import workbench_service
from .... import models
from ...config_workbench import removal, semantics
from ...execution import capability
from .base import Derivation, RemediationScript, ScriptRefused

ID, VERSION = "REM-IFACE-ADMIN-ENABLE", "1"


def _norm(text: str) -> list[str]:
    return [line.rstrip() for line in (text or "").splitlines() if line.strip() and line.strip() != "!"]


def shutdown_line(snapshot, interface: str) -> int | None:
    """Line number of a literal admin ``shutdown`` directly under ``interface <X>`` in the snapshot; None if absent."""
    model = semantics.build_model(snapshot.text, snapshot.platform)
    for number, attr in model.attributes.items():
        node = model.tree.node(number)
        if node is not None and node.stripped == "shutdown" and attr.kind == "admin_shutdown" \
                and [n.text for n in node.ancestors()] == [f"interface {interface}"]:
            return number
    return None


def _operation(scope: dict) -> dict:
    return {"kind": "interface_enable", "device": scope["device"], "interface": scope["interface"], "intended_state": "admin_up"}


def _targets(observed: dict) -> list[dict]:
    """HC29 ``mismatches`` -> the interfaces configured down whose intent is up (the reverse direction is not this script's)."""
    return [{"device": m["device"], "interface": m["interface"]} for m in observed.get("mismatches") or []
            if str(m.get("observed")).lower() == "down" and str(m.get("intended")).lower() == "up" and m.get("device") and m.get("interface")]


def _addressed_fault(scope: dict) -> str:
    return f"{scope['device']} {scope['interface']} administratively down while intent requires admin up"


def _observe(snapshot, scope: dict) -> dict:
    line = shutdown_line(snapshot, scope["interface"])
    return {"admin": "down" if line else "up", "line": line}


def _derive(snapshot, scope: dict) -> Derivation:
    iface = scope["interface"]
    line = shutdown_line(snapshot, iface)
    if line is None:
        raise ScriptRefused("NOOP", f"{iface} is not configured shutdown: nothing to restore")
    selection = workbench_service.removal_selection(models.RemovalMode.LINE_RANGE, from_line=line, to_line=line)
    analysis = workbench_service.analyze_removal(snapshot, models.RemovalMode.LINE_RANGE, selection)
    items = analysis.get("items") or []
    header = f"interface {iface}"
    if not (analysis.get("status") == "READY" and len(items) == 1 and items[0]["removal_lines"] == [header, "   no shutdown"]
            and not analysis.get("proposals")):
        raise ScriptRefused("SCOPE_VIOLATION", "the derived delta is not exactly 'interface/no shutdown'")
    item = items[0]
    if not (item["restorable"] and _norm("\n".join(item["restore_lines"])) == [header, "   shutdown"]
            and item["support"] == removal.PARSER_VALIDATED
            and capability.capability_for(snapshot.platform, "config_removal_detach").compensation == "SUPPORTED"):
        raise ScriptRefused("ROLLBACK_NOT_READY", "compensation from the captured pre-change state is unavailable")
    return Derivation(script_id=ID, script_version=VERSION, device=scope["device"], target=iface, operation=_operation(scope),
                      delta=(header, "   no shutdown"), restore=tuple(item["restore_lines"]), pre_state={"admin": "down", "line": line},
                      selection=selection, snapshot_id=str(snapshot.snapshot_id))


def _build_change(snapshot, derivation: Derivation, actor: str, title: str):
    return workbench_service.create_removal_change(snapshot=snapshot, mode=models.RemovalMode.LINE_RANGE, selection=derivation.selection,
                                                   actor=actor, title=title)


def _plan_in_scope(configlets: list, derivation: Derivation) -> bool:
    return (len(configlets) == 1 and configlets[0].target_device == derivation.device
            and _norm(configlets[0].rendered_config) == list(derivation.delta)
            and _norm(configlets[0].rollback_config) in ([derivation.delta[0], "   shutdown"], []))


def _fixed(snapshot, scope: dict) -> bool:
    return snapshot is not None and shutdown_line(snapshot, scope["interface"]) is None


SCRIPT = RemediationScript(
    id=ID, version=VERSION, title="Restore intended administrative state (no shutdown)", kind="interface_enable",
    findings=("F-admin-state",), categories=("ADMIN_STATE_MISMATCH",),
    rollback_steps=("Change Engine compensation re-applies the captured 'shutdown' line (pre-change state)",),
    operation=_operation, targets=_targets, addressed_fault=_addressed_fault, observe=_observe, derive=_derive,
    build_change=_build_change, plan_in_scope=_plan_in_scope, fixed=_fixed)
