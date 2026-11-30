"""The authorized SSH transport to an Ubuntu/FRR device (V2 Phase 9): replaces ``docker exec`` for the trusted-upstream
isolation executor.

Who may be reached, and how, is decided by the same inventory resolver every other executor uses
(``nsot_live.get_live_target_metadata``): a ``linux`` device in WRITABLE scope with a declared management address, its
dedicated automation account (``username``) and a provider REFERENCE to its private key (``ssh_key_ref``).  On top of that this
transport requires, and checks before any credential is offered:

* a pinned host key (``ssh_host_key``: ``SHA256:<base64>`` in the device's inventory entry) -- an unknown or different
  key refuses the session (no trust-on-first-use, no system ``known_hosts``);
* key-only authentication from the provider (no agent, no key files, no password);
* the inventory's declared management address only, and never a path's credential.  Ubuntu/FRR paths
  (``paths.VERIFIED_PLATFORMS``) are read-only: they reach the device's restricted diagnostic broker account, never
  ``nmas-automation``.  A device whose management resolves to a registered path is reached here ONLY when that selected path
  is approved, HEALTHY and ends at exactly the inventory's declared address (the route the path verifies is the route this
  session takes; the session still authenticates as the inventory account with the inventory pin).  Any other path state --
  pending, failed, blocked, another endpoint -- refuses (fail closed); nothing is ever reached "by another route".

Commands are argv lists.  Each token is quoted with ``shlex.quote`` (the remote login shell sees exactly one word per
token; a multi-line nftables ruleset stays one single-quoted word -- newlines are literal inside single quotes).  A token
with a NUL byte cannot be carried and is refused.  ``nft`` and ``vtysh`` run through ``sudo -n`` when the account is not root (the
device grants the account exactly those two programs); nothing else is elevated.  Every failure is a sanitized
``ExecutorError`` code; no host, key or output detail leaves this module in an exception.
"""

from __future__ import annotations

import re
import shlex
import socket

from ..execution.executors.base import ExecutorError

PRIVILEGED = frozenset({"nft", "vtysh"})
# The read-only diagnostic broker account: its forced command matches the exact command string against an allowlist and runs
# ``vtysh`` as an frrvty member -- it never uses (and holds no) sudo, so no prefix is added for it.
BROKER_USERNAME = "nmas-diag"
_FINGERPRINT = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
# A device may grant the account ONE root-owned wrapper instead of nft / vtysh themselves (production R4: the wrapper allows only
# NMAS's fixed isolation operations).  Declared per device in the inventory (``privilege_wrapper``); a fixed system path only.
_WRAPPER = re.compile(r"^/usr/local/sbin/[a-z0-9][a-z0-9-]{0,62}$")
_TOKEN = re.compile(r"^[^\x00]*$")
_SHOW = re.compile(r"^show [A-Za-z0-9 ._:/-]+$")


def frr_show(command: str) -> list[str]:
    """The argv of one read-only FRR shell query: ``show ...`` only (no configure, no chaining, no shell metacharacters).

    Execution modules never spell the FRR shell's argv themselves; this is the one place it is built, and it builds reads only.
    """
    if not isinstance(command, str) or not _SHOW.fullmatch(command) or "  " in command:
        raise ExecutorError("UNSUPPORTED")
    return ["vtysh", "-c", command]


def command_line(argv, username: str, privilege_wrapper: str = "") -> str:
    """The exact remote command for ``argv``: shell-quoted tokens, ``sudo -n --`` for the privileged programs (through the device's
    declared ``privilege_wrapper`` when it has one)."""
    if not argv or not all(isinstance(token, str) and _TOKEN.fullmatch(token) for token in argv):
        raise ExecutorError("UNSUPPORTED")
    if privilege_wrapper and not _WRAPPER.fullmatch(privilege_wrapper):
        raise ExecutorError("NOT_CONFIGURED")
    prefix = []
    if username not in ("root", BROKER_USERNAME) and argv[0] in PRIVILEGED:
        prefix = ["sudo", "-n", "--", privilege_wrapper] if privilege_wrapper else ["sudo", "-n", "--"]
    return shlex.join([*prefix, *argv])


class LinuxSession:
    """One open SSH connection; ``run(argv, timeout) -> (exit status, stdout)``."""

    def __init__(self, client, username: str, host_key: str = "", privilege_wrapper: str = ""):
        self._client = client
        self.username = username
        self.privilege_wrapper = privilege_wrapper
        # Provenance: the fingerprint the peer actually presented, set only by ``connect_found`` after it matched the pin.
        # Sessions built any other way carry no host-key evidence (never invented).
        self.host_key = host_key

    @property
    def host_key_pinned(self) -> bool:
        return bool(self.host_key)

    def run(self, argv, timeout: float) -> tuple[int, str]:
        command = command_line(argv, self.username, self.privilege_wrapper)
        import paramiko

        try:
            stdin, stdout, _stderr = self._client.exec_command(command, timeout=timeout)
            stdin.close()
            out = stdout.read().decode("utf-8", "replace")
            code = stdout.channel.recv_exit_status()
        except socket.timeout as exc:
            raise ExecutorError("TIMEOUT") from exc
        except (paramiko.SSHException, OSError, EOFError) as exc:
            raise ExecutorError("TRANSPORT_ERROR") from exc
        return code, out

    def close(self) -> None:
        try:
            self._client.close()
        except Exception:  # pylint: disable=broad-exception-caught  # noqa: BLE001 - closing a session never masks the outcome
            pass


def target(device_name: str, *, purpose: str = "WRITE") -> dict:
    """The resolved, authorized target: {address, username, ssh_key_ref, host_key}.  Raises ExecutorError NOT_CONFIGURED."""
    from .. import nsot_live
    from . import resolve

    meta = nsot_live.get_live_target_metadata(device_name, purpose=purpose)
    if meta is None or meta.get("platform") != "linux":
        raise ExecutorError("NOT_CONFIGURED")
    entry = ((nsot_live._load_inventory() or {}).get("network_devices") or {}).get(device_name) or {}   # pylint: disable=protected-access
    management = meta.get("management") or {}
    if management.get("source") == resolve.LEGACY:
        account = {"username": meta.get("username"), "ssh_key_ref": meta.get("ssh_key_ref"), "address": meta.get("address")}
    elif _verified_route(device_name, management, entry):
        # the verified route, the inventory's own account and key reference (never the path's credential)
        account = {"username": entry.get("username"), "ssh_key_ref": entry.get("ssh_key_ref"),
                   "address": str((entry.get("monitoring") or {}).get("address") or "")}
    else:
        raise ExecutorError("NOT_CONFIGURED")
    pin = str(entry.get("ssh_host_key") or "")
    if not account["username"] or not account["ssh_key_ref"] or not account["address"] or not _FINGERPRINT.fullmatch(pin):
        raise ExecutorError("NOT_CONFIGURED")
    wrapper = str(entry.get("privilege_wrapper") or "")
    if wrapper and not _WRAPPER.fullmatch(wrapper):
        raise ExecutorError("NOT_CONFIGURED")
    return {"address": account["address"], "username": account["username"], "ssh_key_ref": account["ssh_key_ref"], "host_key": pin,
            "port": int(entry.get("ssh_port") or 22), "privilege_wrapper": wrapper}


def _verified_route(device_name: str, management: dict, entry: dict) -> bool:
    """The resolved management is a registered path: is it the approved, HEALTHY path that ends at the inventory's declared
    address?  (Only the route is shared; the path's own credential is never used here.)"""
    from ... import models
    from . import resolve

    declared = str(((entry.get("monitoring") or {}).get("address")) or "")
    if management.get("source") != resolve.PATH or not declared or str(management.get("address") or "") != declared:
        return False
    return models.ManagementPath.objects.filter(pk=_path_pk(management.get("path_id")), device__name=device_name, endpoint_address=declared,
                                                approval_state=models.ManagementApproval.APPROVED,
                                                health_state=models.ManagementPathHealth.HEALTHY).exists()


def _path_pk(path_id) -> int:
    match = re.fullmatch(r"MPATH-(\d{6})", str(path_id or ""))
    return int(match.group(1)) if match else -1


def connect(device_name: str, *, timeout: float, purpose: str = "WRITE") -> LinuxSession:
    """Open an authorized session to ``device_name`` (see the module docstring)."""
    return connect_found(target(device_name, purpose=purpose), timeout=timeout, observe_host_key=False)


def connect_found(found: dict, *, timeout: float, observe_host_key: bool = True) -> LinuxSession:
    """Open the session for an already resolved ``target()`` result.

    With ``observe_host_key`` the key the peer actually presented is re-read from the live transport, must equal the pin, and is
    exposed as ``LinuxSession.host_key`` / ``host_key_pinned`` (read-only observation).  Without it the session carries no
    host-key evidence (the executors' behaviour, unchanged)."""
    import paramiko

    from . import probes

    from modules.device_credentials import SecretProviderError, load_ssh_private_key  # pylint: disable=import-outside-toplevel

    try:
        key = load_ssh_private_key(found["ssh_key_ref"])
    except SecretProviderError as exc:
        raise ExecutorError("NOT_CONFIGURED") from exc
    expected = found["host_key"]

    class PinnedHostKey(paramiko.MissingHostKeyPolicy):
        def missing_host_key(self, _client, _hostname, key):
            if probes.fingerprint(key) != expected:
                raise paramiko.SSHException("HOST_KEY_MISMATCH")

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(PinnedHostKey())
    try:
        client.connect(found["address"], port=found["port"], username=found["username"], pkey=key, timeout=timeout,
                       banner_timeout=timeout, auth_timeout=timeout, allow_agent=False, look_for_keys=False)
        presented = ""
        if observe_host_key:
            transport = client.get_transport()
            presented = probes.fingerprint(transport.get_remote_server_key()) if transport is not None else ""
            if presented != expected:
                raise paramiko.SSHException("HOST_KEY_MISMATCH")
    except paramiko.AuthenticationException as exc:
        client.close()
        raise ExecutorError("AUTH_FAILED") from exc
    except socket.timeout as exc:
        client.close()
        raise ExecutorError("TIMEOUT") from exc
    except (paramiko.SSHException, OSError, EOFError) as exc:          # includes HOST_KEY_MISMATCH
        client.close()
        raise ExecutorError("CONNECTION_FAILED") from exc
    return LinuxSession(client, found["username"], host_key=presented, privilege_wrapper=found.get("privilege_wrapper", ""))
