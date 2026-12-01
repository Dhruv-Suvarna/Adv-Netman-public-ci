"""The isolated diagnostic worker's reach, derived from the registry instead of a hand-maintained list.

The worker (``troubleshooting_device_worker``) already resolves every request through the device's approved, healthy, pinned
ManagementPath and a least-privileged ``nmas-diag`` identity (``diagnostic_worker._active_path`` /
``_diagnostic_auth_material``).  What used to be fixed by hand is its HOST envelope: the namespace nft target set, the unit's
``IPAddressAllow`` and the copy of the credential store it may read.  ``scope()`` computes that envelope from the same rules
for every device in the Troubleshooter's scope (``device_scope.devices()``: newly admitted devices enter, removed ones leave):

* eligible  -> its path endpoint (TCP/22) and the exact secret reference(s) of its ``nmas-diag`` identity;
* otherwise -> the precise reason (no approved healthy pinned path, no least-privileged identity, ...).

Read-only.  Never loads, prints or returns a secret value; only opaque ``runtime://device-credentials/...`` references.
The root-side ``deploy/sandbox/diagnostic_scope_sync.py`` turns this document into the overlay / drop-in / store copy.
"""

from __future__ import annotations

from datetime import datetime, timezone

from . import device_scope

SCHEMA = "nmas.diagnostic-scope/1"


def _identity(device):
    from core import models

    return models.DeviceCredential.objects.filter(device_name=device.name, username="nmas-diag").first()


def device_row(name: str) -> dict:
    """One device's eligibility for the isolated worker (no secret is read)."""
    from .diagnostic_worker import _active_path, identity_problem
    from .worker_ipc import IpcRefused

    try:
        path = _active_path(name)
    except IpcRefused as exc:
        return {"device": name, "eligible": False, "reason": exc.code}
    except Exception as exc:  # pylint: disable=broad-exception-caught  # noqa: BLE001 - an unresolvable device is reported, never admitted
        return {"device": name, "eligible": False, "reason": f"PATH_UNRESOLVABLE:{type(exc).__name__}"}
    credential = _identity(path.device)
    problem = identity_problem(credential, path.device.platform, path.device.name)
    if problem:
        return {"device": name, "eligible": False, "reason": "NO_LEAST_PRIVILEGE_DIAGNOSTIC_IDENTITY", "detail": problem,
                "path_id": f"MPATH-{path.pk}", "address": path.endpoint_address}
    refs = [ref for ref in (credential.secret_ref, credential.ssh_key_ref) if ref]
    return {"device": name, "eligible": True, "path_id": f"MPATH-{path.pk}", "address": path.endpoint_address, "port": path.port,
            "credential_refs": refs}


def scope(now: datetime | None = None) -> dict:
    rows = [device_row(name) for name in device_scope.devices()]
    eligible = [r for r in rows if r["eligible"]]
    return {"schema": SCHEMA, "generated_at": (now or datetime.now(timezone.utc)).isoformat(), "devices": rows,
            "targets": sorted({r["address"] for r in eligible if r.get("port") == 22}),
            "credential_refs": sorted({ref for r in eligible for ref in r["credential_refs"]})}
