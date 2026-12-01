"""Read real EOS telemetry over the admitted device's pinned commissioning SSH transport."""

from __future__ import annotations

import json
import os
import tempfile
import subprocess
from contextlib import suppress
from pathlib import Path

from django.utils import timezone

from ... import models
from ..commissioning import transport
from ..execution.executors.base import ExecutorError
from . import grafana

STANDARD = "gnmi_telemetry"          # the measurement the standard Resources / Link State dashboards and the live topology read
STANDARD_PLATFORM = {models.Platform.ARISTA_CEOS: "ceos"}   # the value the baseline gNMI collector tags cEOS devices with
COUNTERS = {"in_octets": "inOctets", "out_octets": "outOctets", "in_errors": "totalInErrors", "out_errors": "totalOutErrors",
            "in_discards": "inDiscards", "out_discards": "outDiscards"}


def _field(value) -> str:
    """Field encoding identical to the baseline gNMI collector: numbers as integers, text as strings (no type conflicts)."""
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise TypeError("FIELD_TYPE_UNSUPPORTED")
    if isinstance(value, (int, float)):
        return f"{int(value)}i"
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def standard_line(tags: dict, fields: dict, at) -> str:
    if not fields:
        raise ValueError("a point needs at least one field")
    tag_text = ",".join(f"{grafana._tag(k)}={grafana._tag(v)}" for k, v in sorted(tags.items()))
    field_text = ",".join(f"{grafana._tag(k)}={_field(v)}" for k, v in sorted(fields.items()))
    return f"{STANDARD},{tag_text} {field_text} {grafana._ns(at)}"


def cpu_percent(top: str) -> float:
    """Busy CPU from the device's own ``show processes top once`` summary line (100 - idle)."""
    for row in top.splitlines():
        if row.startswith("%Cpu(s):"):
            for part in row.split(":", 1)[1].split(","):
                value, _, label = part.strip().partition(" ")
                if label.strip() == "id":
                    idle = float(value)
                    if not 0.0 <= idle <= 100.0:
                        raise ValueError("CPU_COUNTER_INVALID")
                    return round(100.0 - idle, 2)
    raise ValueError("CPU_COUNTER_MISSING")


def interface_states(interfaces: dict) -> dict:
    """Per-interface admin / oper state and error / discard totals, as the standard schema reports them."""
    found = {}
    for name, interface in sorted(interfaces.items()):
        counters = interface.get("interfaceCounters") or {}
        found[name] = {"admin_status": "DOWN" if interface.get("interfaceStatus") == "disabled" else "UP",
                       "oper_status": "UP" if interface.get("lineProtocolStatus") == "up" else "DOWN",
                       "errors": int(counters.get("totalInErrors", 0)) + int(counters.get("totalOutErrors", 0)),
                       "discards": int(counters.get("inDiscards", 0)) + int(counters.get("outDiscards", 0))}
    return found


def standard_points(device: str, platform: str, *, hostname: str, cpu: float, mem_total_kb: int, mem_free_kb: int,
                    interfaces: dict, at) -> list[str]:
    """The same ``gnmi_telemetry`` schema the baseline gNMI collector writes, from observed values only."""
    tags = {"device": device, "platform": platform, "source_protocol": "pinned_ssh"}
    points = [standard_line({**tags, "category": "system_identity"}, {"hostname": hostname}, at),
              standard_line({**tags, "category": "system_cpu", "cpu_index": "0"}, {"cpu_total_pct": cpu}, at),
              standard_line({**tags, "category": "system_memory"},
                           {"mem_physical_bytes": mem_total_kb * 1024, "mem_used_bytes": (mem_total_kb - mem_free_kb) * 1024,
                            "mem_free_bytes": mem_free_kb * 1024}, at)]
    for name, interface in sorted(interfaces.items()):
        ports = {**tags, "interface": name}
        state = interface_states({name: interface})[name]
        points.append(standard_line({**ports, "category": "interface_state"},
                                    {"admin_status": state["admin_status"], "oper_status": state["oper_status"]}, at))
        counters = interface.get("interfaceCounters")
        if counters:
            points.append(standard_line({**ports, "category": "interface_counters"},
                                       {field: int(counters[key]) for field, key in COUNTERS.items() if key in counters}, at))
    return points


def ipv6_addresses(payload: dict) -> dict:
    """{interface: [active global IPv6 CIDRs]} from ``show ipv6 interface | json`` (link-local and inactive excluded)."""
    found = {}
    for name, interface in sorted(((payload or {}).get("interfaces") or {}).items()):
        cidrs = [f"{row['address']}/{str(row['subnet']).rsplit('/', 1)[1]}" for row in interface.get("addresses") or []
                 if row.get("active") and row.get("address") and "/" in str(row.get("subnet", ""))]
        if cidrs:
            found[name] = cidrs
    return found


def _eos_mac(mac: str) -> str:
    """A MAC in one comparable form whatever its notation: ``show mac address-table | json`` on cEOS 4.36.2F reports
    ``ca:dd:23:2d:10:ca`` while its text tables print ``cadd.232d.10ca``; both reduce to ``cadd232d10ca``."""
    return "".join(ch for ch in str(mac or "").lower() if ch in "0123456789abcdef")


def _ping_received(output: str) -> bool:
    return any(" 1 received" in row or " 1 packets received" in row for row in output.splitlines())


HOSTS_NAME = "hosts.json"


def declared_hosts(path=None) -> dict:
    """Disposable lab host attachments (identity only) from the demo runtime directory; {} when there are none."""
    from django.conf import settings  # noqa: PLC0415

    root = getattr(settings, "DEMO_RUNTIME", None)
    target = Path(path) if path else (Path(root) / HOSTS_NAME if root else None)
    try:
        return json.loads(target.read_text()).get("hosts", {}) if target else {}
    except (OSError, ValueError, AttributeError):
        return {}


def host_addresses(container: str, interface: str) -> dict:
    """The host's own configured global addresses, read from its network namespace (``ip -o addr``; read-only)."""
    result = subprocess.run(["docker", "exec", container, "ip", "-o", "addr", "show", "dev", interface],
                            capture_output=True, text=True, timeout=10, check=False)
    if result.returncode:
        raise RuntimeError("HOST_UNREADABLE")
    found = {"ipv4": [], "ipv6": []}
    for row in result.stdout.splitlines():
        words = row.split()
        if "scope" in words and words[words.index("scope") + 1] == "global" and words[2] in ("inet", "inet6"):
            found["ipv4" if words[2] == "inet" else "ipv6"].append(words[3])
    return found


def observe_host(connection, host: dict) -> dict:
    """What the attached router sees of one host right now: the host's own addresses, a one-packet reachability probe per
    family from the router, and the router's ARP / MAC-table proof of the access port the host sits on."""
    addresses = host_addresses(host["container"], host["interface"])
    seen = {"ipv4": addresses["ipv4"], "ipv6": addresses["ipv6"]}
    for family, command in (("ipv4", "ping {} repeat 1 timeout 1"), ("ipv6", "ping ipv6 {} repeat 1 timeout 1")):
        target = (addresses[family] or [""])[0].split("/")[0]
        seen[f"{family}_reachable"] = bool(target) and _ping_received(connection.send_command(command.format(target)))
    mac = _eos_mac(host["mac"])
    table = json.loads(connection.send_command("show mac address-table | json"))
    ports = [row.get("interface") for row in ((table.get("unicastTable") or {}).get("tableEntries") or [])
             if _eos_mac(row.get("macAddress")) == mac and int(row.get("vlanId", -1)) == int(host["vlan"])]
    seen["access_interface"] = ports[0] if ports else None
    seen["attachment_verified"] = seen["access_interface"] == host["access_interface"]
    return seen


def collect() -> tuple[list[str], list[dict]]:
    points: list[str] = []
    results: list[dict] = []
    targets = models.MonitoringTarget.objects.select_related("device").filter(state=models.MonitoringTargetState.ACTIVE)
    for target in targets:
        if not (target.collectors or {}).get("ssh", {}).get("enabled"):
            continue
        device = target.device
        if transport.problems(device, purpose="READ"):
            results.append({"device": device.name, "status": "TRANSPORT_NOT_AUTHORIZED"})
            continue
        connection = None
        try:
            connection = transport.read_connection({"name": device.name, "platform": "ceos"})
            version = json.loads(connection.send_command("show version | json"))
            interfaces = json.loads(connection.send_command("show interfaces | json"))["interfaces"]
            cpu = cpu_percent(connection.send_command("show processes top once"))
            hostname = str(json.loads(connection.send_command("show hostname | json"))["hostname"])
            try:
                ipv6 = ipv6_addresses(json.loads(connection.send_command("show ipv6 interface | json")))
            except ValueError:          # "% No IPv6 configured interfaces" is not JSON: no IPv6 address is configured
                ipv6 = {}
            hosts = {}
            for host_name, host in declared_hosts().items():
                if host.get("attached_to") == device.name:
                    try:
                        hosts[host_name] = observe_host(connection, host)
                    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as exc:
                        hosts[host_name] = {"error": type(exc).__name__.upper()}
            interface = interfaces["Ethernet1"]
            counters = interface["interfaceCounters"]
            total, free = int(version["memTotal"]), int(version["memFree"])
            if total <= 0 or free < 0 or free > total:
                raise ValueError("MEMORY_COUNTER_INVALID")
            at = timezone.now()  # acquisition finished; never stamp fabricated device data
            tags = {"device": device.name, "device_id": device.device_id, "platform": device.platform,
                    "collector": "pinned_ssh"}
            points.append(grafana.line("nmas_device_ssh", tags,
                                       {"uptime_seconds": int(float(version["uptime"])), "memory_total_kb": total,
                                        "memory_free_kb": free, "memory_used_percent_x100": int((total - free) * 10000 / total)}, at))
            points.append(grafana.line("nmas_device_ssh_interface", {**tags, "interface": "Ethernet1"},
                                       {"in_octets": int(counters["inOctets"]), "out_octets": int(counters["outOctets"]),
                                        "in_packets": int(counters["inTotalPkts"]), "out_packets": int(counters["outTotalPkts"]),
                                        "in_errors": int(counters["totalInErrors"]), "out_errors": int(counters["totalOutErrors"]),
                                        "link_up": int(interface.get("lineProtocolStatus") == "up")}, at))
            standard = standard_points(device.name, STANDARD_PLATFORM.get(device.platform, device.platform),
                                       hostname=hostname, cpu=cpu, mem_total_kb=total,
                                       mem_free_kb=free, interfaces=interfaces, at=at)
            points.extend(standard)
            results.append({"device": device.name, "status": "COLLECTED", "at": at.isoformat(), "points": 2 + len(standard),
                            "cpu_percent": int(cpu), "memory_percent": round(100.0 * (total - free) / total, 2),
                            "version": str(version.get("version", "")), "interfaces": interface_states(interfaces),
                            "ipv6": ipv6, "hosts": hosts})
        except (ExecutorError, OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
            results.append({"device": device.name, "status": type(exc).__name__.upper()})
        finally:
            if connection is not None:
                with suppress(Exception):
                    connection.disconnect()
    return points, results


STATUS_NAME = "ssh-telemetry-status.json"


def status_path() -> Path:
    from .monitoring import default_runtime_path  # noqa: PLC0415 - the same git-ignored runtime directory

    return default_runtime_path().parent / STATUS_NAME


def write_status(results: list[dict], path=None) -> Path:
    """Record, after a successful push, when each device's real samples were acquired (no secret, no address, no config)."""
    target = Path(path) if path else status_path()
    devices = {item["device"]: {key: item[key] for key in ("at", "cpu_percent", "memory_percent", "version", "interfaces", "ipv6", "hosts") if key in item}
               for item in results if item.get("status") == "COLLECTED"}
    try:
        previous = json.loads(target.read_text()).get("devices", {})
    except (OSError, ValueError, AttributeError):
        previous = {}
    body = json.dumps({"generated_at": timezone.now().isoformat(), "devices": {**previous, **devices}}, indent=2, sort_keys=True)
    handle, temp = tempfile.mkstemp(prefix=".nmas-ssh-status-", dir=str(target.parent))
    try:
        with os.fdopen(handle, "w") as stream:
            stream.write(body + "\n")
        os.chmod(temp, 0o644)
        os.replace(temp, target)
    except BaseException:
        with suppress(OSError):
            os.unlink(temp)
        raise
    return target


def read_status(path=None) -> dict:
    try:
        return json.loads((Path(path) if path else status_path()).read_text()).get("devices", {}) or {}
    except (OSError, ValueError, AttributeError):
        return {}
