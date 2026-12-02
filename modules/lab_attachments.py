"""Lab 8 / Lab 9 attachments after a (re)deploy of srlceos01: the post-deployment state containerlab cannot express.

containerlab (re)creates the veths into the Lab 8/9 containers (``ext-container`` links in srlceos01.clab.yml); this stage
restores what lives on the far side of those links and on the NMAS host, idempotently, from ``inventory.yml``
``lab_attachments``:

* host     -- NetworkManager leaves the lab-management interface alone; /32 routes over it to Lab 8/9 device addresses
* peers    -- addresses / routes on the Linux side of each attachment (the ZTP service namespace)
* ceos     -- an external cEOS whose port was re-created rediscovers it (in-place EOS restart, container + netns kept)
* hosts    -- NIC settings the Lab 9 hosts need (TX checksum offload off: HTTP over the veth otherwise stalls)
* services -- host services bound to the re-created management interface

Every step is a no-op when the state already holds, so running it against a healthy lab changes nothing.
"""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
NM_CONF = BASE / "deploy/network/99-nmas-mgmt-unmanaged.conf"
NM_TARGET = Path("/etc/NetworkManager/conf.d/99-nmas-mgmt-unmanaged.conf")


def _run(argv, check=True, timeout=120, data=None) -> subprocess.CompletedProcess:
    p = subprocess.run(argv, input=data, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(argv)} -> rc={p.returncode} {p.stderr.strip()[:300]}")
    return p


def _pid(container: str) -> str:
    return _run(["docker", "inspect", "-f", "{{.State.Pid}}", container]).stdout.strip()


def _ns(container: str, *argv, check=True):
    return _run(["sudo", "-n", "nsenter", "-t", _pid(container), "-n", *argv], check=check)


def exists(container: str) -> bool:
    return _run(["docker", "inspect", container], check=False).returncode == 0


def ensure_networkmanager_exclusion(interface: str) -> str:
    """Persist (conf.d) and apply (runtime) 'unmanaged' for exactly the lab-management interface."""
    if _run(["systemctl", "is-active", "--quiet", "NetworkManager"], check=False).returncode:
        return "NM_NOT_RUNNING"
    current = NM_TARGET.read_text() if NM_TARGET.exists() else None
    if current != NM_CONF.read_text():
        _run(["sudo", "-n", "install", "-m", "0644", "-o", "root", "-g", "root", str(NM_CONF), str(NM_TARGET)])
        _run(["sudo", "-n", "nmcli", "general", "reload", "conf"], check=False)
    _run(["sudo", "-n", "nmcli", "device", "set", interface, "managed", "no"], check=False)
    return "UNMANAGED"


def route_args(route: dict) -> list[str]:
    args = [route["to"], "via", route["via"]]
    if route.get("dev"):
        args += ["dev", route["dev"]]
    if route.get("src"):
        args += ["src", route["src"]]
    return args


def ensure_host_routes(spec: dict) -> list[str]:
    done = []
    for route in spec.get("host_routes", []):
        family = ["-6"] if ":" in route["to"] else []
        _run(["sudo", "-n", "ip", *family, "route", "replace", *route_args(route)])
        done.append(route["to"])
    return done


def ensure_peers(spec: dict) -> dict:
    out = {}
    for container, interfaces in (spec.get("peers") or {}).items():
        if not exists(container):
            out[container] = "ABSENT"
            continue
        for name, cfg in interfaces.items():
            if _ns(container, "ip", "link", "show", name, check=False).returncode:
                out[f"{container}:{name}"] = "NO_LINK"
                continue
            _ns(container, "ip", "link", "set", name, "up")
            for address in cfg.get("addresses", []):
                _ns(container, "ip", *(["-6"] if ":" in address else []), "addr", "replace", address, "dev", name)
            for route in cfg.get("routes", []):
                _ns(container, "ip", "route", "replace", *route_args({**route, "dev": name}))
            out[f"{container}:{name}"] = "OK"
    return out


def ceos_port_connected(container: str, interface: str) -> bool:
    p = _run(["docker", "exec", container, "Cli", "-p", "15", "-c", f"show interfaces {interface} status | json"], check=False)
    try:
        return json.loads(p.stdout)["interfaceStatuses"][interface]["linkStatus"] == "connected"
    except (ValueError, KeyError):
        return False


def ensure_ceos_ports(spec: dict, *, wait: int = 300) -> dict:
    """A port re-created under a running external cEOS is only seen after an in-place EOS restart (ProcMgr): the
    container, its netns and its other veths are kept.  Only done when the port is not already connected."""
    out = {}
    for item in spec.get("ceos", []):
        container, interface = item["container"], item["interface"]
        if not exists(container):
            out[container] = "ABSENT"
            continue
        if ceos_port_connected(container, interface):
            out[container] = "CONNECTED"
            continue
        _run(["docker", "exec", container, "systemctl", "restart", "ProcMgr"], timeout=60)
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline and not ceos_port_connected(container, interface):
            time.sleep(5)
        out[container] = "REDISCOVERED" if ceos_port_connected(container, interface) else "NOT_CONNECTED"
    return out


EOS_ERRORS = ("% Invalid input", "% Incomplete command", "% Ambiguous command", "% Error")


def eos_line_present(container: str, item: dict) -> bool:
    show = f"show running-config interfaces {item['interface']}" if item.get("interface") else "show running-config"
    text = _run(["docker", "exec", container, "Cli", "-p", "15", "-c", show]).stdout
    return any(line.strip() == item["line"] for line in text.splitlines())


def ensure_eos_config(spec: dict) -> dict:
    """Lines the Lab 8/9 cEOS devices need for the Lab 1 services they use (e.g. relaying their client LAN to the NMAS
    DHCP service).  Only a missing line is configured (then `write memory`); a present one is never touched."""
    out = {}
    for item in spec.get("eos_config", []):
        container, key = item["container"], f"{item['container']}:{item.get('interface', 'global')}:{item['line']}"
        if not exists(container):
            out[key] = "ABSENT"
            continue
        if eos_line_present(container, item):
            out[key] = "PRESENT"
            continue
        commands = ["configure", *([f"interface {item['interface']}"] if item.get("interface") else []), item["line"], "end",
                    "write memory"]
        result = _run(["docker", "exec", "-i", container, "Cli", "-p", "15"], data="\n".join(commands) + "\n")
        if any(marker in result.stdout for marker in EOS_ERRORS):
            out[key] = "FAILED"
            continue
        out[key] = "APPLIED" if eos_line_present(container, item) else "FAILED"
    return out


def ensure_host_nics(spec: dict) -> dict:
    out = {}
    for item in spec.get("nic_offload_off", []):
        container = item["container"]
        if not exists(container):
            out[container] = "ABSENT"
            continue
        _ns(container, "ethtool", "-K", item["interface"], "tx", "off")
        state = _ns(container, "ethtool", "-k", item["interface"]).stdout
        out[container] = "TX_OFF" if "tx-checksumming: off" in state else "TX_ON"
    return out


def ensure_services(spec: dict) -> dict:
    out = {}
    for unit in spec.get("restart_services", []):
        if _run(["systemctl", "cat", unit], check=False).returncode:
            out[unit] = "ABSENT"
            continue
        verb = "start" if unit.endswith(".service") and "ensure" in unit else "restart"
        out[unit] = "OK" if _run(["sudo", "-n", "systemctl", verb, unit], check=False).returncode == 0 else "FAILED"
    return out


LAB_HOSTS = BASE / "labs/lab-hosts/lab_hosts_ensure.py"


def ensure_end_hosts() -> dict:
    """Lab 8/9 end hosts (H5, H1-1, H6): holder namespace, link, addressing (labs/lab-hosts/lab_hosts_ensure.py, also run by
    nmas-lab-hosts-ensure.timer)."""
    import importlib.util  # pylint: disable=import-outside-toplevel
    spec = importlib.util.spec_from_file_location("lab_hosts_ensure", LAB_HOSTS)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.ensure_all()


def ensure_lab_attachments(inv: dict, log=print) -> dict:
    spec = inv.get("lab_attachments") or {}
    result = {
        "peers": ensure_peers(spec),
        "ceos": ensure_ceos_ports(spec),
        "eos_config": ensure_eos_config(spec),
        "end_hosts": ensure_end_hosts(),
        "host_routes": ensure_host_routes(spec),
        "nics": ensure_host_nics(spec),
        "services": ensure_services(spec),
    }
    log("LAB ATTACHMENTS", json.dumps(result, indent=2))
    bad = [k for k, v in {**result["peers"], **result["ceos"], **result["services"], **result["eos_config"]}.items()
           if v in ("NO_LINK", "NOT_CONNECTED", "FAILED")]
    bad += [k for k, v in result["end_hosts"].items() if v.get("state") == "FAILED"]
    if bad:
        raise RuntimeError(f"lab attachments did not converge: {bad}")
    return result
