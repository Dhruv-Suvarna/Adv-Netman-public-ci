"""Types of the NMAS remediation-script library.

A remediation script is PRE-EXISTING, reviewed, tested NMAS code that fixes ONE identified issue.  It derives the exact
configuration delta from live state plus tracked intent (never from model text), builds the governed Change, states the rollback
it relies on and the read-back that proves the fix.  Scripts never write to a device: the Change Engine does, under either a human
approval of the exact derived delta or a standing owner policy (``troubleshooting/recovery.py``).

A runbook finding no script covers carries an explicit ``Manual`` disposition stating why NMAS does not fix it automatically.  The
library grows only through a repository change (new identification test in the runbook + new or extended script + tests), never
through an incident-time fix written by an agent.  See docs/troubleshooting/remediation-library.md.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

# Why a finding has no remediation script (each value is shown to operators and to the investigating agent)
EXPECTED = "EXPECTED"            # expected / planned behaviour: nothing to fix
SYMPTOM = "SYMPTOM"              # a symptom, not a cause: remediate the underlying cause the runbook identifies
PHYSICAL = "PHYSICAL"            # needs on-site physical work (optics, cabling, hardware)
EXTERNAL = "EXTERNAL"            # outside NMAS-managed network devices (end hosts, DNS/NTP servers, registrars)
JUDGEMENT = "JUDGEMENT"          # correction depends on human judgement; automation would be speculative or unsafe
NOT_SCRIPTED = "NOT_SCRIPTED"    # correctable toward intent, but no script exists yet: a library extension is required
MANUAL_KINDS = (EXPECTED, SYMPTOM, PHYSICAL, EXTERNAL, JUDGEMENT, NOT_SCRIPTED)


@dataclass(frozen=True)
class Manual:
    """A finding NMAS does not remediate automatically, and why."""
    kind: str
    reason: str

    def __post_init__(self):
        if self.kind not in MANUAL_KINDS:
            raise ValueError(f"unknown manual disposition {self.kind!r}")
        if len(self.reason.strip()) < 12:
            raise ValueError("a manual disposition needs a stated reason")


class ScriptRefused(Exception):
    """The script cannot produce a safe, exact remediation for these facts.  ``code`` is stable."""

    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {detail}" if detail else code)


@dataclass(frozen=True)
class Derivation:
    """The exact remediation a script derived from one live snapshot."""
    script_id: str
    script_version: str
    device: str
    target: str
    operation: dict                 # governance operation (OPERATION_SCHEMA)
    delta: tuple[str, ...]          # exact configuration the Change Engine will apply
    restore: tuple[str, ...]        # exact compensation restoring the captured pre-change state
    pre_state: dict
    selection: dict = field(default_factory=dict)
    snapshot_id: str = ""


@dataclass(frozen=True)
class RemediationScript:
    """A registered remediation.  Every callable is pure over its inputs except ``build_change`` (creates a DRAFT Change)."""
    id: str
    version: str
    title: str
    kind: str                                         # governance.OP_KINDS key the script's operation uses
    findings: tuple[str, ...]                         # runbook finding ids it remediates
    categories: tuple[str, ...]                       # deterministic fault categories (faults.py) it remediates
    rollback_steps: tuple[str, ...]
    operation: Callable[[dict], dict]                 # scope -> operation
    targets: Callable[[dict], list[dict]]             # finding observation -> scopes the script applies to
    addressed_fault: Callable[[dict], str]            # scope -> one-line fault statement
    observe: Callable[[Any, dict], dict]              # (snapshot, scope) -> pre-state facts
    derive: Callable[[Any, dict], Derivation]         # (snapshot, scope) -> exact delta + rollback (raises ScriptRefused)
    build_change: Callable[..., Any]                  # (snapshot, derivation, actor, title) -> Change
    plan_in_scope: Callable[[list, Derivation], bool]  # (Change plan configlets, derivation) -> nothing broader than the delta
    fixed: Callable[[Any, dict], bool]                # (post-change snapshot, scope) -> the fault is gone in running config
    # Non-admin scripts state their own intent and observation (admin-state scripts leave both None: recovery reads the tracked
    # admin intent and the observed ``admin`` pre-state).  ``intended_state``: (recovery deps, scope) -> the operation's
    # ``intended_state`` token the authoritative intent requires, else None.  ``observed_state``: pre-state -> the same kind of token.
    intended_state: Callable[[Any, dict], str | None] | None = None
    observed_state: Callable[[dict], str | None] | None = None
