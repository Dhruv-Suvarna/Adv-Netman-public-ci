"""Authoritative SSH host-key pins for the credential / MFA login probes (no trust-on-first-use).

Every probe that sends a password, a password+TOTP response or a service key first checks the key the peer presents against the
pin NMAS already holds, and refuses to authenticate on any difference.  The pin comes only from the documented enrollment routes
(``core.services.devices.host_key_pins.enrollment_route``):

* Ubuntu/FRR (R3/R4): ``inventory.yml network_devices.<name>.ssh_host_key`` (the legacy inventory route; reviewed Git change).
* cEOS: the APPROVED, active ``ManagementPath.expected_host_key`` of the device's live ``ManagedDevice``.  All such paths must agree,
  and they must equal the device's ``verified_host_key`` when one is recorded; any disagreement is a conflict and fails closed.

Nothing here writes a pin; a missing, malformed or conflicting pin is a refusal, never a reason to accept the presented key.
"""

from __future__ import annotations

import re

PIN_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
HOST_KEY_MISMATCH = "HOST_KEY_MISMATCH"
HOST_KEY_PIN_MISSING = "HOST_KEY_PIN_MISSING"
HOST_KEY_PIN_CONFLICT = "HOST_KEY_PIN_CONFLICT"


class HostKeyPinError(RuntimeError):
    """The device has no single authoritative pin; ``code`` is one of the constants above."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def fingerprint(key) -> str:
    from ..management.probes import fingerprint as _fingerprint
    return _fingerprint(key)


def authoritative_pin(device: str, *, inventory: dict | None = None) -> str:
    from ... import models
    from ..devices import identity
    from ..health import inventory as health_inventory

    inventory = health_inventory.load_inventory() if inventory is None else inventory
    pinned = str((((inventory.get("network_devices") or {}).get(device)) or {}).get("ssh_host_key") or "")
    if pinned:
        if not PIN_RE.fullmatch(pinned):
            raise HostKeyPinError(HOST_KEY_PIN_MISSING)
        return pinned
    managed = models.ManagedDevice.objects.filter(identity.LIVE, name=device).order_by("-pk").first()
    if managed is None:
        raise HostKeyPinError(HOST_KEY_PIN_MISSING)
    paths = set(models.ManagementPath.objects.filter(device=managed, approval_state="APPROVED", is_active=True)
                .exclude(expected_host_key="").values_list("expected_host_key", flat=True))
    if not paths:
        raise HostKeyPinError(HOST_KEY_PIN_MISSING)
    if len(paths) != 1 or (managed.verified_host_key and managed.verified_host_key not in paths):
        raise HostKeyPinError(HOST_KEY_PIN_CONFLICT)
    pin = paths.pop()
    if not PIN_RE.fullmatch(pin):
        raise HostKeyPinError(HOST_KEY_PIN_MISSING)
    return pin


def check_transport(transport, expected: str) -> str:
    """Return the presented fingerprint; raise ``HostKeyPinError(HOST_KEY_MISMATCH)`` unless it equals ``expected``.
    Call it after the key exchange and BEFORE any authentication is attempted."""
    key = transport.get_remote_server_key() if transport is not None else None
    presented = fingerprint(key) if key is not None else ""
    if not expected or presented != expected:
        raise HostKeyPinError(HOST_KEY_MISMATCH)
    return presented


def pinned_policy(expected: str):
    """A paramiko policy for an ``SSHClient`` with no loaded known_hosts: accept only the pinned key."""
    import paramiko

    class PinnedHostKey(paramiko.MissingHostKeyPolicy):
        def missing_host_key(self, _client, _hostname, key):
            if not expected or fingerprint(key) != expected:
                raise paramiko.SSHException(HOST_KEY_MISMATCH)

    return PinnedHostKey()
