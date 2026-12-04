#!/usr/bin/env python3
"""Keep the Lab 8/9 end hosts (H5, H1-1, H6) attached and addressed across restarts (idempotent).

Each host container runs in the network namespace of its own holder container (``--network container:<holder>``, the same
pattern the Lab 8/9 cEOS nodes use), so restarting a host keeps eth1, its addresses and routes.  This script (re)creates
whatever is missing, from ``hosts.json`` next to it:

1. holder  -- ``alpine sleep infinity``, ``--network none``, ``--restart unless-stopped``, hostname = the host's name
2. host    -- (migration: the old host's live eth1 is moved into the holder, so the peer cEOS keeps its port and needs
              no restart) the host container runs the DHCP client (``udhcpc``) in its holder's namespace; one that does not (the old
              ``net=none`` / static-address hosts) is re-created that way
3. link    -- holder eth1 <-> the peer switch/router port (veth, fixed MACs, so SLAAC IPv6 addresses never change)
4. address -- NONE configured here: IPv4 + gateway from the NMAS DHCP service (IPAM: netbox/lab_clients.yml), IPv6 by
              SLAAC; only the link is prepared (fixed MAC, RA acceptance, TX checksum offload off for HTTP over the veth)
5. port    -- the peer cEOS sees its port connected (in-place EOS restart only when a re-created port stays undiscovered,
              or when a port that says "connected" has not learned the host's MAC for STALE_TICKS consecutive ticks while
              the host has no lease: a stale data plane, told apart from a DHCP-service outage, where the MAC IS learned)

Nothing is changed when everything holds.  Never deletes or renames a peer interface it did not just create.  Disabled while
/etc/nmas/lab-hosts-ensure.disabled exists.  Run by master.py (lab-attachment stage) and by nmas-lab-hosts-ensure.timer from the
versioned lab runtime (deploy/scripts/install_lab_runtime.sh).  Prints one JSON object; exit 1 when a host did not converge.
"""
from __future__ import annotations

import fcntl
import json
import os
import subprocess
import sys
import time
from pathlib import Path

SPEC = Path(__file__).resolve().with_name("hosts.json")
DISABLED = "/etc/nmas/lab-hosts-ensure.disabled"
LOCK = "/tmp/nmas-lab-hosts-ensure.lock"
OK_STATES = ("OK", "REPAIRED", "PEER_ABSENT")
RESTART_STAMP = "/tmp/nmas-lab-hosts-ensure.{}.restarted"
RESTART_MIN_INTERVAL = 900   # never restart the same peer EOS more than once per 15 minutes
PENDING = "/tmp/nmas-lab-hosts-ensure.{}.pending"   # a re-created link whose data plane is not yet proven (retried per tick)
STALE = "/tmp/nmas-lab-hosts-ensure.{}.stale"         # consecutive ticks: no lease AND the peer has not learned the host MAC
STALE_TICKS = 3              # ticks of that evidence before an unconfirmed-port repair (pending) is started
LEASE_WAIT = 45              # seconds a (re)started DHCP client gets to obtain its lease
UDHCPC_SCRIPT = "/usr/share/udhcpc/default.script"


def host_command(host: dict) -> list[str]:
    """PID 1 of the host container: wait for eth1, then the DHCP client in the foreground (renews its lease for as long as
    the host runs; on start it flushes any IPv4 on eth1, so no static address can survive)."""
    return ["sh", "-c", "until ip link show eth1 >/dev/null 2>&1; do sleep 2; done; "
            f"exec udhcpc -f -i eth1 -x hostname:{host['hostname']} -s {UDHCPC_SCRIPT}"]


class EnsureError(RuntimeError):
    pass


def run(argv, check=True, timeout=60) -> subprocess.CompletedProcess:
    p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    if check and p.returncode:
        raise EnsureError(f"{' '.join(argv[:6])}: rc={p.returncode} {p.stderr.strip()[:200]}")
    return p


def inspect(container: str) -> dict | None:
    p = run(["docker", "inspect", container], check=False)
    if p.returncode:
        return None
    return json.loads(p.stdout)[0]


def running_pid(container: str) -> str:
    info = inspect(container)
    if not info or not info["State"]["Running"]:
        return ""
    return str(info["State"]["Pid"])


def ns(pid: str, *argv, check=True) -> subprocess.CompletedProcess:
    return run(["sudo", "-n", "nsenter", "-t", pid, "-n", *argv], check=check)


def link(pid: str, name: str) -> dict | None:
    p = ns(pid, "ip", "-j", "link", "show", name, check=False)
    return json.loads(p.stdout)[0] if p.returncode == 0 and p.stdout.strip() else None


def ensure_holder(host: dict, image: str, actions: list) -> str:
    info = inspect(host["holder"])
    if info is None:
        run(["docker", "run", "-d", "--name", host["holder"], "--hostname", host["hostname"], "--network", "none",
             "--restart", "unless-stopped", "--label", f"nmas.lab-host-holder={host['name']}", image, "sleep", "infinity"])
        actions.append("holder_created")
    elif not info["State"]["Running"]:
        run(["docker", "start", host["holder"]])
        actions.append("holder_started")
    pid = running_pid(host["holder"])
    if not pid:
        raise EnsureError("holder not running")
    return pid


def host_in_holder(host: dict) -> bool | None:
    """True: the host runs the DHCP client in its holder's namespace; False: it exists in another form (net=none, static
    addressing, old command); None: absent."""
    info, holder = inspect(host["container"]), inspect(host["holder"])
    if info is None:
        return None
    joined = holder is not None and info["HostConfig"]["NetworkMode"] in (f"container:{holder['Id']}", f"container:{host['holder']}")
    return joined and info["Config"]["Cmd"] == host_command(host) and "NET_ADMIN" in (info["HostConfig"]["CapAdd"] or [])


def netns_id(pid: str) -> str:
    return run(["sudo", "-n", "readlink", f"/proc/{pid}/ns/net"]).stdout.strip()


def rejoin_if_diverged(host: dict, holder_pid: str, actions: list) -> None:
    """A holder that restarted got a NEW namespace while the running host still holds the old one (with the old veth):
    restart the host so it joins the holder's current namespace and the old namespace and veth are released."""
    if not host_in_holder(host):
        return
    host_pid = running_pid(host["container"])
    if host_pid and netns_id(host_pid) != netns_id(holder_pid):
        run(["docker", "restart", "-t", "1", host["container"]])
        actions.append("host_rejoined_holder_netns")
        time.sleep(1)


def ensure_link(host: dict, holder_pid: str, peer_pid: str, index: int, actions: list) -> None:
    if link(holder_pid, "eth1"):
        return
    peer = host["peer"]
    if link(peer_pid, peer["interface"]):
        raise EnsureError(f"PEER_INTERFACE_IN_USE {peer['holder']}:{peer['interface']}")
    a, b = f"nmh{index}{os.getpid() % 10000}a", f"nmh{index}{os.getpid() % 10000}b"
    try:
        run(["sudo", "-n", "ip", "link", "add", a, "type", "veth", "peer", "name", b])
        run(["sudo", "-n", "ip", "link", "set", a, "netns", holder_pid])
        run(["sudo", "-n", "ip", "link", "set", b, "netns", peer_pid])
    except EnsureError:
        run(["sudo", "-n", "ip", "link", "del", a], check=False)
        raise
    ns(holder_pid, "ip", "link", "set", a, "name", "eth1", "address", host["mac"], "mtu", str(host["mtu"]))
    ns(peer_pid, "ip", "link", "set", b, "name", peer["interface"], "address", peer["mac"], "mtu", str(peer["mtu"]))
    ns(peer_pid, "ip", "link", "set", peer["interface"], "up")
    actions.append("link_created")


def ensure_addressing(host: dict, pid: str, actions: list) -> None:
    """Link-level preparation only; IPv4 is DHCP, IPv6 is SLAAC."""
    for key, want in (("accept_ra", str(host["accept_ra"])), ("autoconf", "1")):
        path = f"net.ipv6.conf.eth1.{key}"
        if ns(pid, "sysctl", "-n", path).stdout.strip() != want:
            ns(pid, "sysctl", "-qw", f"{path}={want}")
            actions.append(f"sysctl_{key}")
    state = link(pid, "eth1") or {}
    if state.get("address") != host["mac"]:
        ns(pid, "ip", "link", "set", "eth1", "down")
        ns(pid, "ip", "link", "set", "eth1", "address", host["mac"])
        actions.append("mac")
    if "UP" not in (link(pid, "eth1") or {}).get("flags", []):
        ns(pid, "ip", "link", "set", "eth1", "up")
        actions.append("link_up")
    if host.get("tx_off") and "tx-checksumming: on" in ns(pid, "ethtool", "-k", "eth1").stdout:
        ns(pid, "ethtool", "-K", "eth1", "tx", "off")
        actions.append("tx_off")


def ensure_host_container(host: dict, image: str, actions: list) -> None:
    if host_in_holder(host):
        if not inspect(host["container"])["State"]["Running"]:
            run(["docker", "start", host["container"]])
            actions.append("host_started")
        return
    if inspect(host["container"]) is not None:          # joined but still the static-address form: replace in place
        run(["docker", "rm", "-f", host["container"]])
        actions.append("host_replaced_with_dhcp_client")
    run(["docker", "run", "-d", "--name", host["container"], "--network", f"container:{host['holder']}",
         "--cap-add", "NET_ADMIN", "--restart", "unless-stopped", "--label", f"nmas.lab-host={host['name']}",
         image, *host_command(host)])
    actions.append("host_created_in_holder")


def ceos_connected(container: str, interface: str) -> bool:
    p = run(["docker", "exec", container, "Cli", "-p", "15", "-c", f"show interfaces {interface} status | json"], check=False)
    try:
        return json.loads(p.stdout)["interfaceStatuses"][interface]["linkStatus"] == "connected"
    except (ValueError, KeyError):
        return False


def wait(predicate, seconds: int) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(3)
    return predicate()


def default_gateway(pid: str) -> str:
    out = ns(pid, "ip", "-4", "route", "show", "default", check=False).stdout.split()
    return out[out.index("via") + 1] if "via" in out else ""


def ipv4_addresses(pid: str) -> list[str]:
    out = ns(pid, "ip", "-4", "-o", "addr", "show", "dev", "eth1", "scope", "global", check=False).stdout.split()
    return [out[i + 1] for i, word in enumerate(out) if word == "inet"]


def gateway_ok(host: dict, pid: str) -> bool:
    """The data plane works end to end: a DHCP lease arrived (address + default route via option 3) and the gateway answers."""
    gateway = default_gateway(pid)
    return bool(gateway and ipv4_addresses(pid)) and ns(pid, "ping", "-c", "1", "-W", "1", gateway, check=False).returncode == 0


def unsaved_config(ceos: str) -> bool:
    """True when running-config differs from startup-config, or when that cannot be established (fail safe)."""
    result = run(["docker", "exec", ceos, "Cli", "-p", "15", "-c", "show running-config diffs"], check=False)
    return result.returncode != 0 or bool(result.stdout.strip())


def peer_learned_mac(host: dict) -> bool | None:
    """Has the peer cEOS learned the host's MAC on the host's port?  None when that cannot be established (never escalates)."""
    peer = host["peer"]
    mac = host["mac"].replace(":", "").lower()
    dotted = ".".join(mac[i:i + 4] for i in (0, 4, 8))
    p = run(["docker", "exec", peer["ceos"], "Cli", "-p", "15", "-c", f"show mac address-table address {dotted} | json"],
            check=False)
    try:
        entries = json.loads(p.stdout)["unicastTable"]["tableEntries"]
    except (ValueError, KeyError, TypeError):
        return None
    return any(entry.get("interface") == peer["ceos_interface"] for entry in entries)


def stale_data_plane(host: dict, pid: str) -> bool:
    """A port can report "connected" while its data plane is dead (no MAC learning), and nothing re-created it in this run
    (for example the pending marker of an earlier re-creation was lost).  Counted across ticks: True once the host has had
    no lease AND the peer has not learned its MAC for STALE_TICKS consecutive ticks.  A DHCP-service outage alone never
    counts (the client's broadcasts keep the MAC learned), and an unreadable MAC table resets the count."""
    strikes = Path(STALE.format(host["container"]))
    if gateway_ok(host, pid) or peer_learned_mac(host) is not False:
        strikes.unlink(missing_ok=True)
        return False
    try:
        count = int(strikes.read_text()) + 1
    except (OSError, ValueError):
        count = 1
    if count < STALE_TICKS:
        strikes.write_text(str(count))
        return False
    strikes.unlink(missing_ok=True)
    return True


def ensure_peer_port(host: dict, pid: str, actions: list, grace: int = LEASE_WAIT, restart_wait: int = 300) -> None:
    """A port re-created under a running cEOS can report "connected" while its data plane is still bound to the old veth
    (no MAC learning).  So after (re)creating the link the gateway must answer; if it does not within ``grace`` seconds the
    peer EOS gets an in-place restart (container, namespace and other ports kept) and must then answer."""
    peer = host["peer"]
    if not peer.get("ceos") or not running_pid(peer["ceos"]):
        return

    def connected() -> bool:
        return ceos_connected(peer["ceos"], peer["ceos_interface"])

    pending = Path(PENDING.format(host["container"]))
    if "link_created" in actions:
        pending.touch()                         # survives a failed/rate-limited tick, so the next tick retries
    if not pending.exists() and connected():
        if not stale_data_plane(host, pid):
            return                              # nothing re-created and the port is up: never restart on a routine tick
        actions.append("stale_data_plane_detected")
        pending.touch()                         # from here on exactly the re-created-link repair (rate limit, unsaved guard)
    if wait(lambda: gateway_ok(host, pid), grace):   # lease obtained = data plane works
        pending.unlink(missing_ok=True)
        return
    stamp = Path(RESTART_STAMP.format(peer["ceos"]))
    if stamp.exists() and time.time() - stamp.stat().st_mtime < RESTART_MIN_INTERVAL:
        if wait(lambda: gateway_ok(host, pid), restart_wait):   # another host's restart of the same peer is still settling
            pending.unlink(missing_ok=True)
            return
        raise EnsureError(f"PEER_RESTART_RATE_LIMITED {peer['ceos']}")
    if unsaved_config(peer["ceos"]):            # the restart reloads startup-config: never discard unsaved changes
        raise EnsureError(f"PEER_HAS_UNSAVED_CONFIG {peer['ceos']}")
    run(["docker", "exec", peer["ceos"], "systemctl", "restart", "ProcMgr"])
    stamp.touch()
    actions.append("peer_eos_restarted")
    if not wait(connected, restart_wait):
        raise EnsureError(f"PEER_PORT_NOT_CONNECTED {peer['ceos']}:{peer['ceos_interface']}")
    if not wait(lambda: gateway_ok(host, pid), 180):
        raise EnsureError("NO_DHCP_LEASE_AFTER_PEER_RESTART")
    pending.unlink(missing_ok=True)


def verify(host: dict, pid: str) -> dict:
    """DHCP lease + gateway reachability (waits up to LEASE_WAIT for a freshly started client); SLAAC addresses reported."""
    leased = wait(lambda: gateway_ok(host, pid), LEASE_WAIT)
    v6 = [a["local"] for a in link_addresses(pid) if a.get("scope") == "global"]
    return {"dhcp_lease": leased, "ipv4": ipv4_addresses(pid), "gateway4": default_gateway(pid), "ipv6_global": v6}


def link_addresses(pid: str) -> list:
    p = ns(pid, "ip", "-j", "-6", "addr", "show", "dev", "eth1", check=False)
    try:
        return json.loads(p.stdout)[0].get("addr_info", [])
    except (ValueError, IndexError):
        return []


def adopt_link(host: dict, holder_pid: str, actions: list) -> None:
    """Migration without touching the peer: move the old ``net=none`` host's eth1 (the live veth whose other end the peer
    cEOS is bound to) into the holder's namespace.  The peer end stays the same interface, so no EOS restart is needed.
    Moving clears the interface's addresses: no static address survives."""
    info = inspect(host["container"])
    if not info or not info["State"]["Running"] or info["HostConfig"]["NetworkMode"].startswith("container:"):
        return
    host_pid = str(info["State"]["Pid"])
    if link(host_pid, "eth1") is None or link(holder_pid, "eth1") is not None:
        return
    ns(host_pid, "ip", "link", "set", "eth1", "netns", holder_pid)
    actions.append("link_adopted_from_old_host")


def prepare_host(host: dict, image: str, index: int) -> tuple[str, list] | None:
    """Holder, link, link-level settings and the DHCP-client host container.  None when the peer is absent."""
    actions: list = []
    peer_pid = running_pid(host["peer"]["holder"])
    if not peer_pid:
        return None
    holder_pid = ensure_holder(host, image, actions)
    if host_in_holder(host) is False:            # one-time migration from the static-address host
        adopt_link(host, holder_pid, actions)
        run(["docker", "rm", "-f", host["container"]])
        actions.append("host_removed_for_migration")
    rejoin_if_diverged(host, holder_pid, actions)
    ensure_link(host, holder_pid, peer_pid, index, actions)
    ensure_addressing(host, holder_pid, actions)
    ensure_host_container(host, image, actions)
    return holder_pid, actions


def finish_host(host: dict, holder_pid: str, actions: list) -> dict:
    """Peer port / data plane, then the lease check."""
    ensure_peer_port(host, holder_pid, actions)
    facts = verify(host, holder_pid)
    if not facts["dhcp_lease"]:
        raise EnsureError(f"NO_DHCP_LEASE_OR_GATEWAY actions={actions}")
    return {"state": "REPAIRED" if actions else "OK", "actions": actions, **facts}


def ensure_host(host: dict, image: str, index: int) -> dict:
    prepared = prepare_host(host, image, index)
    if prepared is None:
        return {"state": "PEER_ABSENT", "actions": []}
    return finish_host(host, *prepared)


HOST_KEYS = ("name", "container", "holder", "hostname", "mac", "mtu", "peer", "accept_ra")
PEER_KEYS = ("holder", "interface", "mac", "mtu", "ceos", "ceos_interface")


def load_spec(path: Path = SPEC) -> dict:
    """hosts.json, validated: fail closed (ValueError) before any container is touched."""
    try:
        spec = json.loads(Path(path).read_text())
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: not JSON ({exc.msg})") from None
    if not isinstance(spec, dict) or spec.get("schema") != "nmas.lab-hosts/1":
        raise ValueError(f"{path}: unexpected schema")
    if not isinstance(spec.get("image"), str) or not spec["image"]:
        raise ValueError(f"{path}: image missing")
    hosts = spec.get("hosts")
    if not isinstance(hosts, list) or not hosts:
        raise ValueError(f"{path}: no hosts")
    names = set()
    for host in hosts:
        missing = [k for k in HOST_KEYS if not isinstance(host, dict) or k not in host]
        missing += [f"peer.{k}" for k in PEER_KEYS if isinstance(host, dict) and k not in (host.get("peer") or {})]
        if missing:
            raise ValueError(f"{path}: host {host.get('name') if isinstance(host, dict) else host!r} lacks {', '.join(missing)}")
        if host["name"] in names:
            raise ValueError(f"{path}: duplicate host {host['name']}")
        names.add(host["name"])
    return spec


def ensure_all(spec: dict | None = None) -> dict:
    """Two passes: every host's link is in place BEFORE any peer port is judged, so hosts sharing a peer (H1-1 and H6 on
    S5) are covered by at most one peer restart."""
    spec = spec or load_spec()
    result, prepared = {}, {}
    for index, host in enumerate(spec["hosts"]):
        try:
            prepared[host["name"]] = prepare_host(host, spec["image"], index)
        except (EnsureError, subprocess.TimeoutExpired) as exc:
            result[host["name"]] = {"state": "FAILED", "reason": str(exc)[:300]}
    for host in spec["hosts"]:
        if host["name"] in result:
            continue
        if prepared[host["name"]] is None:
            result[host["name"]] = {"state": "PEER_ABSENT", "actions": []}
            continue
        try:
            result[host["name"]] = finish_host(host, *prepared[host["name"]])
        except (EnsureError, subprocess.TimeoutExpired) as exc:
            result[host["name"]] = {"state": "FAILED", "reason": str(exc)[:300]}
    return {name: result[name] for name in (h["name"] for h in spec["hosts"])}


def main() -> int:
    if os.path.exists(DISABLED):
        print(json.dumps({"ensure": "DISABLED"}))
        return 0
    with open(LOCK, "w", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        result = ensure_all()
    print(json.dumps(result, sort_keys=True))
    return 0 if all(r["state"] in OK_STATES for r in result.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
