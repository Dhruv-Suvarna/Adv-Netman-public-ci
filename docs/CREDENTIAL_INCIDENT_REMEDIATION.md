# Credential incident remediation

This document records the source-side controls for the 2026 public-history
credential incident. It intentionally contains no credential values, password
hashes, private keys, or authentication responses.

## cEOS replacement privilege

The dedicated cEOS service accounts declare privilege 15 and the
`network-admin` role. Live read-only diagnosis found that an authenticated SSH
session nevertheless started at privilege 1 because the candidate did not
configure local EXEC authorization. EOS applies a local username's configured
initial privilege through local EXEC authorization.

The reviewed candidate now includes:

```text
aaa authorization exec default local group NMAS-HUMAN-MFA none
```

and the FreeRADIUS post-auth reply adds `Arista-AVPair += "shell:priv-lvl=15"`.

`local` applies the configured privilege to local service and break-glass
accounts. The RADIUS group applies the `shell:priv-lvl` that FreeRADIUS returns
for the authenticated human; `none` leaves an authenticated user without that
attribute at privilege 1. Command authorization continues to use the
RADIUS-supplied role through `aaa authorization commands all default local`.
Rollback removes the explicit EXEC list.

The first revision (`aaa authorization exec default local none`, without the
reply attribute) fixed the local accounts but still started the RADIUS human at
privilege 1, so the human verifier (`verify-positive`, `verify-logins`)
correctly failed on R1 (2026-12-02, `AUTH_SUCCESS_PRIVILEGE_MISMATCH`).
A disposable cEOS 4.36.2F + FreeRADIUS lab (isolated network, test users only)
measured the initial `show privilege` level:

| exec authorization | RADIUS, `roles` only | RADIUS, + `priv-lvl=15` | local, privilege 15 |
|---|---|---|---|
| (none) | 1 | 1 | 1 |
| `local none` | 1 | 1 | 15 |
| `local group NMAS-HUMAN-MFA none` | 1 | **15** | 15 |

With the final form, a privilege-1 RADIUS user is still denied `show
running-config` and `configure terminal`, and with the RADIUS server stopped
RADIUS users are rejected while local accounts keep privilege 15.

The login verifier now parses the exact numeric result of `show privilege`.
Level 1 is a failure, not merely a different success banner, and raw command
output is no longer retained in evidence.

## Deployment boundary

These source changes do not modify a live device. Applying the candidate to a
managed device still requires the existing checkpoint, automatic rollback,
recovery-access, fresh-login, human-MFA, health, and persistence gates. The
legacy shared cEOS account and Linux root-password retirement remain separate
operator-approved production changes.

### Reconciling an already-activated device

`stage2` applies the candidate only to a device that still has the legacy
`admin` account, so a device that was activated before a reviewed line was added
uses `ceos_mfa_rollout reconcile` instead. It applies only allowlisted,
secret-free reviewed lines (`r1_pilot.RECONCILE_PREFIXES`, today only the EXEC
authorization list) that are absent from the running configuration. It refuses
unless the device is in the activated state, has no unsaved configuration,
passes the usual gates (reviewed digest, sessions, protected references,
infrastructure, reachability) and the operator types the approval phrase.

```text
manage.py ceos_mfa_rollout reconcile --device R1          # session + 10-minute commit timer (auto-rollback)
manage.py ceos_mfa_rollout verify-positive --device R1    # owner: one real password+TOTP login, privilege 15
manage.py ceos_mfa_rollout reconcile-confirm --device R1  # only with a passing verify-positive inside the timer; commits + write memory
```

If verification does not pass, do nothing: EOS reverts the session when the timer expires.

## Shared-credential path removal

Managed cEOS inventory entries now require a dedicated username and protected
credential reference. The shared fleet fallback has been removed from the
credential resolver, NSOT live reads, workbench captures, and the core
orchestrator. A missing device profile fails closed. R5 remains outside NMAS
managed scope and is reached only through the explicit host-side container
console for repository-owned bootstrap and read-only commands.

The Linux plaintext was also reused by H1-H4 and WebServer in addition to the
two managed Ubuntu/FRR routers. Current source no longer imports or consumes a
shared Linux root-password reference. Lab Linux orchestration and reporting use
fixed container-console targets, while the prepared bootstrap candidate denies
remote root/password login and locks the root password. Those candidate
effects are not applied to running containers by this source-only change.

## Preventive controls

The repository uses a tracked-file scanner for NMAS-specific low-entropy
assignments, redacted Gitleaks scans for the current tree and new commits,
immutable GitHub Action pins, read-only workflow permissions, and local
pre-commit/pre-push hooks. Runtime credentials remain in the protected local
provider and are referenced from source only by opaque identifiers.
