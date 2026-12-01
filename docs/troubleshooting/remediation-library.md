# Remediation-script library — `troubleshooting/remediations/`

**Rule:** an identified issue is fixed only by a *pre-existing, reviewed, tested* NMAS remediation script. No model or agent
authors a fix at incident time. Identification (runbooks RB01–RB07, executed as Python by `engine.Engine`) and remediation (this
library) are both repository code, and CI keeps them aligned.

## Pieces

| Piece | Where | What it does |
|---|---|---|
| Script | `remediations/<name>.py` (`base.RemediationScript`) | Derives the exact config delta from the live running-config snapshot + tracked intent, states its rollback, builds the governed Change, checks the plan is no broader than the delta, reads back the fix. Never writes to a device. |
| Coverage | `remediations/__init__.py` `COVERAGE` | Every finding id any runbook can raise → a script id, or `Manual(kind, reason)` (`EXPECTED`, `SYMPTOM`, `PHYSICAL`, `EXTERNAL`, `JUDGEMENT`, `NOT_SCRIPTED`). |
| Proposal | `remediations/proposals.py` | NMAS (`nmas-script:<id>`, a system actor) proposes the plan from the script: from a deterministic runbook root cause (`runtime.run_case` → `propose_for_diagnosis`) or from the intake's deterministic classification (`intake.open_incident`). A covered intake fault is not handed to the AI. |
| Runner | `recovery.py` (`_run`) | The exact-scoped Change Engine caller. Same live-fact gates for both authorities. |
| Watcher | `manage.py nmas_ts_auto_recover --watch` | Policy-covered plans → `recover`; other script plans → `prepare_scripted`; human-approved script plans → `execute_approved`. |

Registered today: `REM-IFACE-ADMIN-ENABLE` v1 (`F-admin-state` intended-up, `ADMIN_STATE_MISMATCH`): `interface <X>` / `no shutdown`,
derived with the Remove Configuration workflow, compensation = the captured `shutdown`.

`REM-IFACE-MTU-DEFAULT` v1 (`F-mtu`, operation `mtu_change` / `intended_state: mtu_default`): `interface <X>` / `no mtu <N>`,
derived with the same workflow (parser-validated `attribute:mtu`), compensation = the captured `mtu <N>`.  It only removes a drifted
MTU override where the interface block of the tracked inventory template sets no `mtu` (`hc._intended_mtus` → `"default"`); an
interface whose intent states an explicit MTU is `INTENT_DOES_NOT_REQUIRE_STATE`, and it never chooses an MTU value.  It is
human-approval only: no standing policy may cover `mtu_change` (`governance.RECOVERY_OPERATIONS` is unchanged).  A script that is
not an admin-state script states its own intent and observation (`RemediationScript.intended_state` / `observed_state`); the
fact gates then compare those tokens and skip the admin/oper rules.

## Lifecycle of a scripted fix

1. **Identify:** a runbook test (Python) proves the finding, or the intake classifies the fault deterministically.
2. **Propose:** NMAS proposes the script's operation for that exact target (`SCRIPTED_REMEDIATION_PROPOSED`).
3. **Authorize**, one of:
   * **Standing owner policy** (`PREAUTHORIZED_AUTOMATED_RECOVERY`, `recover`): unchanged from 2026-11-17; unattended.
   * **Human approval** (`HUMAN_APPROVAL`, user-directed 2026-11-30): `prepare_scripted` derives the delta read-only and puts
     it on the case page (`DRY_RUN_PASS`, delta + rollback shown); a human other than the proposer approves
     (`governance.approve`; agents never can).
4. **Execute:** NMAS re-reads live facts (`governance.evaluate_approved_execution`: intent, maintenance, conflicting change,
   management path, protected flows, rollback readiness, contradictory/ineffective state, evidence age), re-derives the delta and
   requires it to equal the approved one (`DELTA_CHANGED_SINCE_APPROVAL` otherwise), then Change validation, network-config
   validation, plan scope, GitHub Configuration Validation, precheck, and the Change Engine (locks, apply, compensation, postcheck).
5. **Verify:** running-config read-back, oper state, protected-flow samples, the case's own verification; the case closes only on
   `VERIFIED`. The change history reports the run as `HUMAN_APPROVAL` only when the action execution, the plan's human approver and
   the audit chain agree (`baselines.execution_authorization`).

Anything refused is `BLOCKED` with the reason, audited, emailed, and never retried automatically.

## The agent's role

* For a covered fault, the agent may only **select** a registered script (`propose_remediation` with that script's operation kind
  and target); NMAS rebuilds the canonical operation and binds the plan to the script. Any other operation is refused
  (`NO_REGISTERED_SCRIPT`).
* For an uncovered case, the agent submits `runbook_gap` (finding, fault domain, the deterministic identification step, the
  intended-state correction in intent terms, evidence ids) → audited as `RUNBOOK_GAP_REPORTED`.
* The library is then extended through a **repository change** (never an incident-time script):
  1. append the identification test to the runbook (a `TestSpec` with its Python function and a `Finding`);
  2. add or extend the remediation script (derive / rollback / plan scope / read-back) and register it in `SCRIPTS`;
  3. point the finding's `COVERAGE` entry at the script (or give it a `Manual` reason);
  4. tests: the finding's runbook test, the script's derivation (positive and refusals), and an end-to-end approved execution
     through the real Change Engine (`core.tests.test_troubleshooting_remediation_library` is the pattern);
  5. PR, full Tier-3, deploy.

## Guarantees enforced by tests

`core.tests.test_troubleshooting_remediation_library`: every runbook finding is covered and no coverage entry is stale; scripts
match their kinds/categories; NMAS-proposed plans are script-bound and idempotent; the approved delta is exactly what executes;
changed deltas, missing approvals, intent-down interfaces, already-fixed interfaces and unhealthy/unconfigured protected flows are
refused; unregistered operations from the agent are refused; runbook gaps with device commands are refused.
