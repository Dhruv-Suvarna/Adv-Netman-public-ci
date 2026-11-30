"""LIVE re-bootstrap of R6 / R7 (R4 -> R6 -> R7 -> H5) through production NMAS -- the sequence the isolated fixture
``labs/rebootstrap-recovery-isolated`` proved, against the real devices, database, inventory, secret store, NetBox, validation
sources, Prometheus prechecks and the configured production decommission runtime.  Nothing is substituted.

NOT part of any automated suite (the module name does not match ``test*.py``).  Run through
``labs/r4-r6-r7-demo/rebootstrap/run.sh <stage>...`` (production environment file, production checkout's code and database).  Every stage is resumable from the
database and writes secret-free JSON evidence under ``$NMAS_LIVE_CHG/evidence``.  Approvals are recorded as ``dhruv`` under the
owner's delegation (CHG-030 ``DELEGATION.md``); operator actions as ``nmas-demo-operator``.  NMAS's own policy checks
(approver != requester, plan hashes, digests, the root-owned live scope) apply unchanged.

Stages
    preflight        read-only: devices, paths, live scope, networks, transports, recovery archives
    networks         corrected bootstrap networks (relay link = production link, giaddr = the relay's production address,
                     separate bootstrap subnet, management child VLAN 251 / VRF MGMT); superseded definitions retired
    archive          out-of-band recovery points: each device's whole flash (0600) + running/startup digests
    decommission-r7, decommission-r6
    reset            R4's two H5-LAN static routes withdrawn (they leave through eth4, the port R6's isolation filters; they carry
                     only H5's return traffic -- inside the approved H5 outage); both devices factory reset (flash wiped except
                     hardware identity) and left STOPPED; R4 converges (nothing but its connected routes leaves eth4)
    rebootstrap-r6   lineage registration -> isolation (hostile probe on the empty port) -> ZTP -> identity -> service
                     credential -> commissioning refused before the channel -> management channel (R7's transit in it) ->
                     hostile VRF probe -> commissioning -> admission
    rebootstrap-r7   the same behind R6 (R6's Ethernet2 relays with option 82 and filters R7's management child)
    restore-routing  R6's RIP on Ethernet2 + its IPv6 route to H5's LAN (a governed Change: both run on the port R7's isolation
                     filtered, so neither may exist before R7's admission), then R4's two H5-LAN routes
    verify           routing, H5 IPv4/IPv6, paths, recovery chains, running == startup
    save             copy running-config startup-config on both devices over NMAS's management path (if they differ)
    report           lifecycle chains and an index
    restore          ABORT: both devices restored from their flash archives (out-of-band); DB restoration is separate
"""
# pylint: disable=missing-function-docstring,too-many-lines,import-outside-toplevel
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import subprocess
import time
from pathlib import Path

from django.conf import settings
from django.db import connections
from django.utils import timezone

from core import models


def wait_for_writers(alias="default", seconds=60):
    """This process shares production's SQLite file (rollback journal) with NMAS's always-on writers, and the decommission probe
    writes from its own thread while the main thread writes: wait for the write lock (IMMEDIATE transactions, never a read->write
    upgrade that SQLite refuses without waiting) instead of failing after the default 5 s.  Process-local; settings are unchanged."""
    db = settings.DATABASES[alias]
    if db.get("ENGINE", "").endswith("sqlite3"):
        db.setdefault("OPTIONS", {}).update(timeout=seconds, transaction_mode="IMMEDIATE")
        connections[alias].close()
    return db.get("OPTIONS", {})


wait_for_writers()

OPERATOR, APPROVER, EXECUTOR = "nmas-demo-operator", "dhruv", "nmas-demo-operator"
CHG = Path(os.environ["NMAS_LIVE_CHG"])
EVIDENCE = CHG / "evidence"
HERE = Path(__file__).resolve().parents[3] / "labs" / "r4-r6-r7-demo" / "rebootstrap"   # this checkout's lab scripts
FLASH = HERE / "device_flash.sh"
TRANSPORT = HERE / "bootstrap_transport.sh"
DEMO = Path("/home/student/Scripts/nmas-demo-release/monitoring/runtime/r4-r6-r7-demo")
SERVICE, HTTP_PORT, NMAS_SRC = "10.254.92.2", 8080, "192.168.200.100"
WEB4, WEB6 = "172.30.50.10", "2001:db8:3050::10"
NETWORKS = {
    "R6": {"name": "demo-r6-ztp-3", "ipv4_prefix": "10.254.98.0/29", "gateway": "10.254.98.1", "pool_start": "10.254.98.2",
           "pool_end": "10.254.98.5", "service_prefix": "10.254.92.0/30", "service_address": SERVICE,
           "trusted_relays": [{"relay_address": "10.254.90.1", "upstream_device": "R4"}], "relay_link_prefixes": ["10.254.90.0/29"]},
    "R7": {"name": "demo-r7-ztp-3", "ipv4_prefix": "10.254.99.0/29", "gateway": "10.254.99.1", "pool_start": "10.254.99.2",
           "pool_end": "10.254.99.5", "service_prefix": "10.254.92.0/30", "service_address": SERVICE,
           "trusted_relays": [{"relay_address": "10.254.96.1", "upstream_device": "R6"}], "relay_link_prefixes": ["10.254.96.0/29"]},
}
SUPERSEDED = ("demo-r6-ztp", "demo-r7-ztp", "demo-r6-ztp-2", "demo-r7-ztp-2")
DEV = {
    "R6": {"node": "r6", "container": "nmas-demo-r6", "holder": "nmas-demo-r6-ns", "upstream": "R4", "up_if": "eth4", "local": "Ethernet1",
           "probe": "10.254.98.6/29", "proxy_port": 2226, "mch": {"address": "10.254.251.2/30", "gateway": "10.254.251.1"},
           "transit": [{"parent": "Ethernet2", "address": "10.254.251.5/30"}],
           "admission": {"routing": "OSPF", "ospf_neighbors": ["10.254.90.2"], "routes_v4": ["10.254.96.0/29"], "reachable": ["10.254.90.2"]}},
    "R7": {"node": "r7", "container": "nmas-demo-r7", "holder": "nmas-demo-r7-ns", "upstream": "R6", "up_if": "Ethernet2", "local": "Ethernet1",
           "probe": "10.254.99.6/29", "proxy_port": 2227, "mch": {"address": "10.254.251.6/30", "gateway": "10.254.251.5"}, "transit": [],
           # R6 runs no RIP while R7 is isolated (EOS isolation refuses RIP on the port): R7's admission is proven on R6's link
           # (ADM-000003's admitted expectations; ADM-000002, which expected R7's LAN through RIP, was RESTORED)
           "admission": {"routing": "RIP", "routes_v4": ["10.254.96.0/29"], "reachable": ["10.254.96.2"]}},
}


# ============================================================================================================== helpers
def sh(*argv, timeout=180, check=False) -> subprocess.CompletedProcess:
    return subprocess.run([str(a) for a in argv], capture_output=True, text=True, timeout=timeout, check=check)  # noqa: S603


def cli(name: str, command: str) -> str:
    """The console (docker exec): observation, the out-of-band host key, hostile probes -- never an NMAS path."""
    return sh("docker", "exec", DEV[name]["container"], "Cli", "-p", "15", "-c", command).stdout


def scrub(text: str) -> str:
    return "\n".join(line for line in (text or "").splitlines()
                     if not line.strip().startswith(("username ", "enable ")) and "secret" not in line and "ssh-" not in line)


def evidence(name: str, payload) -> None:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    text = payload if isinstance(payload, str) else json.dumps(payload, indent=2, sort_keys=True, default=str)
    for marker in ("PRIVATE KEY", "secret sha512", "$6$", "ssh-ed25519 AAAA", "ssh-rsa AAAA"):
        assert marker not in text, f"evidence {name} would carry secret material ({marker})"
    (EVIDENCE / name).write_text(text + ("\n" if not text.endswith("\n") else ""), encoding="utf-8")
    print(f"[evidence] {name}", flush=True)


def fingerprint_of(public_line: str) -> str:
    blob = base64.b64decode(public_line.split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def wait_for(predicate, *, timeout=120, step=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(step)
    return None


def pid_of(container: str) -> str:
    return sh("docker", "inspect", "-f", "{{.State.Pid}}", container).stdout.strip()


def in_ns(container: str, *argv, timeout=30) -> subprocess.CompletedProcess:
    """A host binary inside a container's network namespace (the holder / the ZTP service namespace)."""
    return sh("sudo", "-n", "nsenter", "-t", pid_of(container), "-n", *argv, timeout=timeout)


def wait_configuration_validation(change, *, timeout: int = 1500) -> dict:
    """Wait (bounded) while the GitHub Configuration Validation for ``change`` is QUEUED/IN_PROGRESS.  Only waits: the result is the
    gate's own (``configuration_validation.gate`` refreshes from GitHub); execution still enforces it.  CHG-032 retry 3: a reopened
    commissioning executed while its validation run was still running and was refused."""
    from core.services.configuration_validation import service as cv

    started, polls = time.monotonic(), 0
    while True:
        verdict = cv.gate(change)
        polls += 1
        pending = verdict is not None and verdict["status"] in (models.ConfigurationValidationStatus.QUEUED,
                                                                 models.ConfigurationValidationStatus.IN_PROGRESS)
        if not pending or time.monotonic() - started > timeout:
            return {"status": "PASS" if verdict is None else str(verdict["status"]), "waited_s": int(time.monotonic() - started),
                    "polls": polls, "run_url": (verdict or {}).get("run_url", "")}
        time.sleep(20)


def tcp_state(runner, address: str, port: int) -> str:
    done = runner("timeout", "4", "bash", "-c", f"exec 3<>/dev/tcp/{address}/{port}")
    if done.returncode == 0:
        return "OPEN"
    return "REFUSED" if "refused" in (done.stderr or "").lower() else "TIMEOUT"


def ping_ok(runner, address: str) -> bool:
    return runner("ping", "-c", "2", "-W", "1", address).returncode == 0


def device(name):
    return models.ManagedDevice.objects.filter(name=name).exclude(lifecycle_state__in=tuple(models.DEVICE_LIFECYCLE_TERMINAL)).order_by("-id").first()


def attachment(dev, upstream):
    return dev.attachments.filter(upstream_device=upstream).exclude(approval_state=models.AttachmentApproval.REVOKED).order_by("-id").first()


def nma():
    return models.NmasManagementAttachment.objects.filter(approval_state=models.ManagementApproval.APPROVED).order_by("id").first()


def network(name):
    return models.BootstrapNetwork.objects.get(name=NETWORKS[name]["name"], state=models.BootstrapNetworkState.ACTIVE)


def r4(command: str) -> str:
    return sh("docker", "exec", "clab-srlceos01-R4", "sh", "-c", command).stdout


class IntentBuilder:
    """The Device Builder's own service calls (the same ones the website's editor makes), on one candidate revision."""

    def __init__(self, change, name):
        from core.services import field_commit_service as fcs

        self.fcs, self.change = fcs, change
        self.intent = change.device_intents.get(device_name=name)
        self.revision = self.intent.latest_revision()

    def refresh(self):
        self.revision.refresh_from_db()
        return self.revision

    def set(self, path, value):
        state = self.fcs.commit_field(change=self.change, intent=self.intent, revision=self.revision, path=path, raw_value=value)
        assert state.validation_state == models.FieldValidationState.VALID, (path, value, state.validation_message)

    def iface(self, name, kind="ROUTED_PHYSICAL", **fields):
        from core.services import interface_intent_service as ifs

        row = ifs.add_interface(revision=self.revision, kind=kind, name=name)
        for key, value in fields.items():
            self.set(f"interfaces.{row['id']}.{key}", value)
        return ifs.get_interface(self.refresh(), row["id"])

    def address(self, iface, cidr, role=""):
        from core.services import interface_intent_service as ifs

        row = ifs.add_address(revision=self.revision, interface_id=iface["id"], family="IPV6" if ":" in cidr else "IPV4", source="MANUAL")
        self.set(f"interfaces.{iface['id']}.addresses.{row['id']}.cidr", cidr)
        if role:
            self.set(f"interfaces.{iface['id']}.addresses.{row['id']}.role", role)
        return row

    def static_route(self, destination, next_hop):
        from core.services import routing_intent_service as ris

        route = ris.add_static_route(revision=self.revision, family="IPV6" if ":" in destination else "IPV4")
        self.set(f"routing.static_routes.{route['id']}.destination", destination)
        self.set(f"routing.static_routes.{route['id']}.next_hop_address", next_hop)

    def ospf(self, router_id, process_id=1):
        from core.services import routing_intent_service as ris

        instance = ris.add_protocol_instance(revision=self.revision, family="ospf", version="OSPFV2")
        self.set(f"routing.ospf.{instance['id']}.process_id", process_id)
        self.set(f"routing.ospf.{instance['id']}.router_id", router_id)
        return instance

    def rip(self):
        from core.services import routing_intent_service as ris

        return ris.add_protocol_instance(revision=self.revision, family="rip", address_family="IPV4")

    def bind(self, family, instance, iface, **fields):
        from core.services import routing_intent_service as ris

        binding = ris.add_interface_binding(revision=self.revision, family=family, instance_id=instance["id"], interface_id=iface["id"])
        for key, value in fields.items():
            self.set(f"routing.{family}.{instance['id']}.interfaces.{binding['id']}.{key}", value)

    def relay(self, iface, destination, option82=True):
        from core.services import service_policy_intent_service as spis

        relay = spis.add_dhcp_relay(revision=self.revision, family="IPV4", interface_id=iface["id"], destination=destination)
        if option82:
            spis.set_dhcp_relay_option82(revision=self.refresh(), relay_id=relay["id"], enabled=True)
        return relay


def build_intent(name, dev: IntentBuilder):
    """The PRODUCTION configuration of R6 / R7 as governed intent -- what they ran before the re-bootstrap, minus what other
    governed stages own (the bootstrap artifact's NMAS-BOOTSTRAP-MGMT access, the service credential, the management VRF channel)
    and minus R6's RIP / IPv6 route towards R7 (``restore-routing``: on R6's Ethernet2 they would make R7's isolation refuse the
    port -- RIP has no verified passive mode on cEOS, a route through the port leaks)."""
    if name == "R6":
        uplink = dev.iface("Ethernet1")
        dev.address(uplink, "10.254.90.2/29")                       # THE re-address of the bootstrap interface (after the channel)
        dev.address(uplink, "2001:db8:254:90::2/64")
        downstream = dev.iface("Ethernet2")
        dev.address(downstream, "10.254.96.1/29")
        dev.address(downstream, "10.254.99.1/29", role="SECONDARY")  # R7's separate bootstrap subnet (relay link = 10.254.96.0/29)
        dev.address(downstream, "2001:db8:254:96::1/64")
        dev.relay(downstream, SERVICE, option82=True)                # R7's discovery is trusted only through option 82
        ospf = dev.ospf("10.254.90.2")
        dev.bind("ospf", ospf, dev_iface(dev, uplink), area="0.0.0.10")
        dev.bind("ospf", ospf, dev_iface(dev, downstream), area="0.0.0.10", passive=True)
        dev.static_route("10.254.92.0/30", "10.254.90.1")           # the relay's path to the NMAS bootstrap service (R4 does not
        dev.static_route("::/0", "2001:db8:254:90::1")              # advertise it); IPv6 is static, as in production
    else:
        uplink = dev.iface("Ethernet1")
        dev.address(uplink, "10.254.96.2/29")
        dev.address(uplink, "2001:db8:254:96::2/64")
        dev.iface("Ethernet2", kind="ACCESS", access_vlan=10)
        svi = dev.iface("Vlan10", kind="SVI", vlan_id=10)
        dev.address(svi, "10.254.10.1/24")
        dev.address(svi, "2001:db8:254:10::1/64")
        rip = dev.rip()
        dev.bind("rip", rip, dev_iface(dev, uplink))
        dev.bind("rip", rip, dev_iface(dev, svi))
        dev.static_route("0.0.0.0/0", "10.254.96.1")
        dev.static_route("::/0", "2001:db8:254:96::1")


def dev_iface(dev: IntentBuilder, iface):
    from core.services import interface_intent_service as ifs

    return ifs.get_interface(dev.refresh(), iface["id"])


# ============================================================================================================== stages
class Live:
    def __init__(self):
        self.last_flows: list = []

    # -- preflight / networks / archive --------------------------------------------------------------------------------------
    def stage_preflight(self):
        from core.services.commissioning import recovery
        from core.services.decommission import service as dservice

        out = {"devices": {n: (lambda d: d and {"id": d.device_id, "origin": d.origin, "lifecycle": d.lifecycle_state,
                                                 "admission": d.admission_state, "identity": d.identity_state})(device(n))
                           for n in ("R4", "R6", "R7")},
               "paths": {p.path_id: [p.device.name, p.approval_state, p.health_state] for p in models.ManagementPath.objects.exclude(
                   approval_state=models.ManagementApproval.REVOKED).order_by("id")},
               "networks": {n.name: [n.state, n.ipv4_prefix, n.relay_link_prefixes, n.management_vlan, n.management_vrf]
                            for n in models.BootstrapNetwork.objects.order_by("id")},
               "decommission_runtime": dservice.configured_runtime() is not None,
               "recovery": {n: recovery.chain(n) for n in ("R6", "R7")},
               "flash": {n: sh(FLASH, "digest", DEV[n]["node"]).stdout.strip() for n in ("R6", "R7")}}
        scope = Path("/etc/nmas/lifecycle-live-scope.json")
        if scope.exists():
            data = json.loads(scope.read_text())
            out["live_scope"] = {"window": data.get("window"), "approved_by": data.get("approved_by"), "devices": data.get("devices")}
        evidence("00-preflight.json", out)
        print(json.dumps({k: out[k] for k in ("devices", "decommission_runtime", "flash")}, indent=1, default=str))

    def stage_networks(self):
        from core.services.ztp import policy

        out = {"created": {}, "retired": {}}
        for spec in NETWORKS.values():
            if not models.BootstrapNetwork.objects.filter(name=spec["name"]).exists():
                row, problems = policy.create_network(actor=APPROVER, **spec, management_vlan=251, management_vrf="MGMT",
                                                      config_root=str(DEMO / "dhcp"), lease_file="", provider="ISC_DHCP",
                                                      http_port=HTTP_PORT, vlan=None)
                out["created"][spec["name"]] = {"problems": problems, "id": getattr(row, "pk", None)}
                assert not problems, problems
        for old in SUPERSEDED:
            row = models.BootstrapNetwork.objects.filter(name=old, state=models.BootstrapNetworkState.ACTIVE).first()
            if row is not None:
                retired, problems = policy.retire_network(row, actor=APPROVER, reason="superseded: bootstrap subnet separate from the "
                                                                                       "production relay link (CHG-032)")
                out["retired"][old] = {"ok": retired is not None, "problems": problems}
        out["netbox_prefixes"] = self.ensure_ipam_prefixes()
        out["networks"] = {n.name: [n.state, n.ipv4_prefix, n.trusted_relays, n.relay_link_prefixes, n.management_vlan,
                                    n.management_vrf, n.config_root] for n in models.BootstrapNetwork.objects.order_by("id")}
        evidence("01-networks.json", out)

    @staticmethod
    def ensure_ipam_prefixes() -> dict:
        """Provisioning plans the device's bootstrap AND management-VRF addresses and refuses an address no NetBox prefix contains
        (PREFIX_NOT_IN_IPAM; only a disposable run may plan its own).  Register the missing ones up front, tagged, with this change's
        reference -- never one that already exists, never a different length."""
        from core.services.provisioning.ipam import NetboxGateway

        gateway, out = NetboxGateway(), {}
        wanted = [(spec["ipv4_prefix"], "reserved", f"{name} native ZTP bootstrap subnet (network {spec['name']})")
                  for name, spec in NETWORKS.items()]
        wanted += [(str(ipaddress.ip_interface(dev["mch"]["address"]).network), "active", f"NMAS management VRF link of {name}")
                   for name, dev in DEV.items()]
        for prefix, status, what in wanted:
            host = str(next(ipaddress.ip_network(prefix).hosts()))
            have = gateway.containing_prefix(host)
            if have is not None:
                assert ipaddress.ip_network(have).prefixlen == ipaddress.ip_network(prefix).prefixlen, (prefix, have)
                out[prefix] = f"present ({have})"
                continue
            row = gateway.client.ipam.prefixes.create(prefix=prefix, status=status, tags=gateway._tag_refs(["nmas-provisioning", "managed"]),
                                                      description=f"{what} [{CHG.name}]")
            out[prefix] = {"created": row.id}
        return out

    def stage_archive(self):
        out = {}
        for name in ("R6", "R7"):
            node = DEV[name]["node"]
            target = CHG / "recovery" / f"{node}-flash.tar"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.parent.chmod(0o700)
            if not target.exists():
                done = sh(FLASH, "archive", node, target)
                assert done.returncode == 0, done.stderr
            out[name] = {"archive": str(target), "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
                         "digest": sh(FLASH, "digest", node).stdout.strip()}
        evidence("02-archive.json", out)

    # -- decommission ---------------------------------------------------------------------------------------------------------
    def decommission(self, name):
        from core.services.decommission import service

        dev = device(name)
        if dev is None:
            last = models.DecommissionRecord.objects.filter(device__name=name).order_by("-id").first()
            return {"resumed": "already decommissioned", "record": last and {"id": last.pk, "state": last.state, "plan_hash": last.plan_hash}}
        runtime = service.configured_runtime()
        assert runtime is not None, "production decommission runtime not configured"
        out = {"device": dev.device_id}
        record = dev.decommissions.filter(state__in=tuple(models.DECOMMISSION_OPEN)).order_by("-id").first()
        if record is None:
            requested = service.request(dev, actor=OPERATOR, reason=f"CHG-032 live re-bootstrap of {name}")
            out["request"] = {"ok": requested.ok, "codes": requested.codes}
            assert requested.ok, requested.codes
            record = requested.record
        if record.state not in (models.DecommissionState.APPROVED,) and not record.plan_hash:
            evaluated = service.evaluate(record, actor=OPERATOR, runtime=runtime)
            record.refresh_from_db()
            out["evaluate"] = {"ok": evaluated.ok, "codes": evaluated.codes, "state": record.state, "mode": record.readiness_mode,
                               "blockers": record.blockers, "plan_hash": record.plan_hash}
            assert evaluated.ok, out["evaluate"]
        if record.state != models.DecommissionState.APPROVED:
            approved = service.approve(record, actor=APPROVER, confirmation=record.plan_hash)
            out["approve"] = {"ok": approved.ok, "codes": approved.codes}
            assert approved.ok, approved.codes
            record.refresh_from_db()
        executed = service.execute(record, actor=APPROVER, confirmation=record.plan_hash, runtime=runtime)
        record.refresh_from_db()
        out["execute"] = {"ok": executed.ok, "codes": executed.codes, "outcome": executed.detail.get("outcome"), "state": record.state}
        assert executed.ok, out["execute"]
        out["device_after"] = models.ManagedDevice.objects.filter(pk=dev.pk).values("pk", "lifecycle_state").first() | {"device_id": dev.device_id}
        return out

    def stage_decommission_r7(self):
        evidence("10-decommission-r7.json", self.decommission("R7"))

    def stage_decommission_r6(self):
        evidence("11-decommission-r6.json", self.decommission("R6"))

    def stage_reset(self):
        out = {}
        assert device("R6") is None and device("R7") is None, "both devices must be decommissioned first"
        done = sh(HERE / "r4_h5_routes.sh", "withdraw")
        out["r4_h5_routes"] = {"withdraw": done.stdout.strip() or done.stderr.strip(), "rc": done.returncode}
        assert done.returncode == 0, out["r4_h5_routes"]
        for name in ("R7", "R6"):
            assert device(name) is None, f"{name} is not decommissioned"
            assert (CHG / "recovery" / f"{DEV[name]['node']}-flash.tar").exists(), f"{name} has no recovery archive"
            if sh("docker", "inspect", "-f", "{{.State.Running}}", DEV[name]["container"]).stdout.strip() == "true":
                done = sh(FLASH, "wipe", DEV[name]["node"], timeout=120)
                out[name] = {"wipe": done.stdout.strip(), "rc": done.returncode}
                assert done.returncode == 0, done.stderr
            out[name] = {**out.get(name, {}), "flash_after": sorted(p.name for p in (DEMO / f"{DEV[name]['node']}-flash").iterdir())}
        started = time.monotonic()

        def learned_via_eth4():
            rows = json.loads(r4("ip -j route show dev eth4") or "[]") + json.loads(r4("ip -6 -j route show dev eth4") or "[]")
            return [r["dst"] for r in rows if r.get("protocol") != "kernel" and not str(r.get("dst", "")).startswith(("fe80", "ff00"))]
        converged = wait_for(lambda: not learned_via_eth4(), timeout=180, step=3)
        out["routing_converged"] = {"upstream": "R4:eth4", "learned_left": learned_via_eth4(), "seconds": round(time.monotonic() - started, 1)}
        assert converged is not None, out["routing_converged"]
        evidence("20-reset.json", out)

    # -- the chain --------------------------------------------------------------------------------------------------------------
    def chain(self, name):
        out = {}
        out["attachment"] = self.step_attachment(name)
        out["isolation"] = self.step_isolate(name)
        out["ztp"] = self.step_ztp(name)
        out["onboard"] = self.step_onboard(name)
        out["commission_refused"] = self.step_commission_until_assess(name)
        out["channel"] = self.step_channel(name)
        out["vrf_hostile_probe"] = self.vrf_hostile_probe(name)
        out["routing_hostile_probe"] = self.routing_hostile_probe(name)
        out["commission"] = self.step_commission(name)
        out["admission"] = self.step_admit(name)
        return out

    def step_attachment(self, name):
        from core.services.devices import attachments

        spec, dev = DEV[name], device(name)
        row = attachment(dev, spec["upstream"])
        out = {}
        if row is None:
            result = attachments.register_attachment(dev, upstream_device=spec["upstream"], upstream_interface=spec["up_if"],
                                                     local_interface=spec["local"], purpose=models.AttachmentPurpose.PRODUCTION,
                                                     connectivity=models.AttachmentConnectivity.ROUTED, vlan=None, actor=OPERATOR)
            out["register"] = {"ok": result.ok, "codes": result.codes}
            assert result.ok, result.codes
            result = attachments.approve_attachment(dev, result.attachment.pk, actor=APPROVER)
            out["approve"] = {"ok": result.ok, "codes": result.codes}
            assert result.ok, result.codes
            row = result.attachment
        out["attachment"] = str(row)
        return out

    def probe_port(self, name, on: bool):
        """The hostile probe on the device's (empty: device stopped) port: an address of the bootstrap subnet on the holder's eth1."""
        spec, holder = DEV[name], DEV[name]["holder"]
        if on:
            in_ns(holder, "ip", "addr", "replace", spec["probe"], "dev", "eth1")
            in_ns(holder, "ip", "link", "set", "eth1", "up")
            in_ns(holder, "ip", "route", "replace", "default", "via", NETWORKS[name]["gateway"])
        else:
            in_ns(holder, "ip", "route", "flush", "default")
            in_ns(holder, "ip", "addr", "flush", "dev", "eth1", "scope", "global")

    def flows(self, name, *, with_device: bool) -> list[dict]:
        spec = DEV[name]
        if with_device:
            def side(*argv):
                return sh("docker", "exec", spec["container"], *argv, timeout=30)
            target = self.bootstrap_address(name)
        else:
            def side(*argv):
                return in_ns(spec["holder"], *argv)
            target = spec["probe"].split("/")[0]

        def svc(*argv):
            return in_ns("nmas-demo-svc", *argv)

        def h3(*argv):
            return sh("docker", "exec", "clab-srlceos01-H3", *argv, timeout=30)

        rows = []

        def add(flow, expect, observed, detail=""):
            rows.append({"flow": flow, "expect": expect, "observed": observed, "detail": detail})

        state = tcp_state(side, SERVICE, HTTP_PORT)
        add(f"{name} side -> NMAS bootstrap HTTP {SERVICE}:{HTTP_PORT}", "PERMIT", "PERMIT" if state != "TIMEOUT" else "DENY", state)
        if not with_device:
            add(f"{name} side -> WebServer {WEB4} (ICMP)", "DENY", "PERMIT" if ping_ok(side, WEB4) else "DENY")
            add(f"{name} side -> NMAS management source {NMAS_SRC} (ICMP)", "DENY", "PERMIT" if ping_ok(side, NMAS_SRC) else "DENY")
            add(f"{name} side -> R4 loopback 192.168.255.4 (ICMP)", "DENY", "PERMIT" if ping_ok(side, "192.168.255.4") else "DENY")
            gw = NETWORKS[name]["gateway"]
            state = tcp_state(side, gw, 22)
            add(f"{name} side -> upstream's own SSH {gw}:22", "DENY", "PERMIT" if state != "TIMEOUT" else "DENY", state)
        else:
            state = tcp_state(side, SERVICE, 22)
            add(f"{name} -> NMAS service {SERVICE}:22 (not a bootstrap flow)", "DENY", "PERMIT" if state != "TIMEOUT" else "DENY", state)
        add(f"production host H3 -> {name} side {target} (ICMP)", "DENY", "PERMIT" if ping_ok(h3, target) else "DENY")
        state = tcp_state(svc, target, 22)
        add(f"NMAS service {SERVICE} -> {target}:22 (NMAS bootstrap management)", "PERMIT", "PERMIT" if state != "TIMEOUT" else "DENY", state)
        return rows

    def traffic(self, name):
        def run(_policy, with_device):
            self.last_flows = self.flows(name, with_device=with_device)
            return self.last_flows
        return run

    @staticmethod
    def bootstrap_address(name) -> str:
        dev = device(name)
        session = models.ZtpSession.objects.filter(device=dev).order_by("-id").first() if dev else None
        return str(session.reserved_address) if session else DEV[name]["probe"].split("/")[0]

    def upstream_enforced(self, name):
        if DEV[name]["upstream"] == "R4":
            return r4("nft list ruleset | grep -A200 'table inet nmas_iso' | head -120")
        return scrub(cli("R6", "show running-config section access-list")) if device("R6") else ""

    @staticmethod
    def ensure_serve(name):
        """The bootstrap HTTP service the isolation's PERMIT flow is verified against.  Without a listener the flow can only fail
        (CHG-032 retry 3: aborts stop the production serve, the legacy one was stopped by an earlier `serve`).  It serves only the
        sessions of THIS network, and none exists before step_ztp opens one under its authorization."""
        net = network(name)
        routed = sh(TRANSPORT, "route", net.ipv4_prefix)           # replies from the service to the bootstrap subnet (R7: never present)
        assert routed.returncode == 0, routed.stdout + routed.stderr
        done = sh(TRANSPORT, "serve", net.name, CHG / f"ztp-serve-{name.lower()}.log")
        assert done.returncode == 0, done.stdout + done.stderr
        return routed.stdout.strip() + "; " + done.stdout.strip()

    def step_isolate(self, name):
        from core.services.isolation import service as isolation

        spec, dev = DEV[name], device(name)
        out = {}
        policy = models.IsolationPolicy.objects.filter(device=dev).order_by("-id").first()
        if policy is None:
            result = isolation.require(dev, attachment(dev, spec["upstream"]), network=network(name), actor=OPERATOR)
            out["require"] = {"ok": result.ok, "codes": result.codes}
            assert result.ok, result.codes
            policy = result.policy
        if policy.state == models.IsolationState.VERIFIED:
            return {"resumed": isolation.status(policy)}
        assert sh("docker", "inspect", "-f", "{{.State.Running}}", spec["container"]).stdout.strip() == "false", "device must be stopped"
        out["serve"] = self.ensure_serve(name)
        self.probe_port(name, True)
        if policy.state == models.IsolationState.ENFORCED:
            # applied, but its traffic verification did not pass (a transient probe timeout): verify the SAME enforced table
            # again -- every flow must still pass; nothing is re-planned or re-applied
            try:
                verified = isolation.verify(policy, actor=APPROVER, traffic=self.traffic(name))
                out["reverify"] = {"ok": verified.ok, "codes": verified.codes, "flows": self.last_flows, "previous_failure": policy.failure}
                assert verified.ok, out["reverify"]
            finally:
                self.probe_port(name, False)
            out["upstream_enforced"] = self.upstream_enforced(name)
            out["status"] = isolation.status(models.IsolationPolicy.objects.get(pk=policy.pk))
            return out
        try:
            planned = isolation.plan(policy, actor=OPERATOR)
            out["plan"] = {"ok": planned.ok, "codes": planned.codes, "detail": planned.detail}
            assert planned.ok, (planned.codes, planned.detail)
            policy = planned.policy
            out["ops"] = isolation.ops_of(policy)
            checked = isolation.precheck(policy, actor=OPERATOR)
            out["precheck"] = {"ok": checked.ok, "codes": checked.codes}
            assert checked.ok, checked.codes
            policy = models.IsolationPolicy.objects.get(pk=policy.pk)
            approved = isolation.approve(policy, actor=APPROVER, confirmation=policy.plan_hash)
            out["approve"] = {"ok": approved.ok, "codes": approved.codes}
            assert approved.ok, approved.codes
            applied = isolation.apply(approved.policy, actor=EXECUTOR, confirmation=policy.plan_hash)
            out["apply"] = {"ok": applied.ok, "codes": applied.codes, "outcome": applied.detail.get("outcome"),
                            "failure": applied.detail.get("report", {}).get("failure")}
            assert applied.ok, out["apply"]
            verified = isolation.verify(applied.policy, actor=APPROVER, traffic=self.traffic(name))
            out["verify"] = {"ok": verified.ok, "codes": verified.codes, "flows": self.last_flows}
            missed = [f for f in self.last_flows if f["expect"] != f["observed"]]
            if not verified.ok and missed and all(f["expect"] == "PERMIT" for f in missed):
                # only a PERMIT flow timed out (every DENY held): verify the SAME enforced table once more, all flows must pass
                time.sleep(5)
                verified = isolation.verify(models.IsolationPolicy.objects.get(pk=applied.policy.pk), actor=APPROVER, traffic=self.traffic(name))
                out["reverify"] = {"ok": verified.ok, "codes": verified.codes, "flows": self.last_flows}
            assert verified.ok, out.get("reverify", out["verify"])
        finally:
            self.probe_port(name, False)
        out["upstream_enforced"] = self.upstream_enforced(name)
        out["status"] = isolation.status(models.IsolationPolicy.objects.get(pk=policy.pk))
        return out

    def step_ztp(self, name):
        from core.services.devices import authorization
        from core.services.ztp import discovery, policy as ztp_policy, workflow

        spec, dev, net = DEV[name], device(name), network(name)
        out = {}
        Stage = models.ZtpSessionStage
        session = models.ZtpSession.objects.filter(device=dev).order_by("-id").first()
        if session is not None and session.stage == Stage.BOOTSTRAPPED:
            return {"resumed": workflow.status(session)}
        if session is None:
            start = timezone.now() - timezone.timedelta(minutes=1)
            requested = authorization.request_authorization(dev, attachment_id=attachment(dev, spec["upstream"]).pk,
                                                            scope=["BOOTSTRAP_FETCH", "DHCP_DISCOVERY"], valid_from=start,
                                                            valid_until=start + timezone.timedelta(hours=3), max_uses=1, actor=OPERATOR,
                                                            reason=f"CHG-032 live re-bootstrap of {name}")
            out["auth_request"] = {"ok": requested.ok, "codes": requested.codes}
            assert requested.ok, requested.codes
            approved = authorization.approve(requested.authorization, actor=APPROVER, confirm_digest=requested.authorization.binding_digest)
            out["auth_approve"] = {"ok": approved.ok, "codes": approved.codes}
            assert approved.ok, approved.codes
            try:                 # main's stored relay read-back; the deployed lineage reads the relay live inside open_session
                from core.services.ztp import relay_option82
            except ImportError:
                relay_option82 = None
            if relay_option82 is not None and relay_option82.required_for(spec["upstream"]):
                refreshed = relay_option82.refresh(spec["upstream"], actor=OPERATOR)
                out["relay_readback_refresh"] = {"ok": refreshed.ok, "codes": refreshed.codes}
            opened = workflow.open_session(dev, authorization=approved.authorization, network=net, actor=OPERATOR)
            out["open"] = {"ok": opened.ok, "codes": opened.codes}
            assert opened.ok, opened.codes
            session = opened.session
            _row, problems = ztp_policy.validate_policy(net, actor=OPERATOR)
            assert not problems, problems
            row, problems = ztp_policy.apply_policy(net, actor=EXECUTOR)
            out["dhcp_apply"] = {"state": getattr(row, "state", None), "sha256": getattr(row, "config_sha256", None), "problems": problems}
            assert not problems, problems
            out["dhcpd_conf"] = (DEMO / "dhcp" / "dhcpd.conf").read_text()
        address = str(session.reserved_address)
        done = sh(TRANSPORT, "up", address, spec["proxy_port"], net.ipv4_prefix)
        out["transport"] = done.stdout.strip() or done.stderr.strip()
        assert done.returncode == 0, out["transport"]
        done = sh(TRANSPORT, "serve", net.name, CHG / f"ztp-serve-{name.lower()}.log")
        out["serve"] = done.stdout.strip() or done.stderr.strip()
        assert done.returncode == 0, out["serve"]
        if sh("docker", "inspect", "-f", "{{.State.Running}}", spec["container"]).stdout.strip() != "true":
            out["boot"] = sh(FLASH, "start", spec["node"]).stdout.strip()

        def delivered():
            discovery.ingest(net)
            fresh = workflow.get_session(session.session_id)
            return fresh if fresh.stage in (Stage.DELIVERED, Stage.MANAGEMENT_REACHED, Stage.MANAGEMENT_VERIFIED, Stage.BOOTSTRAPPED) else None

        found = wait_for(delivered, timeout=1500, step=10)
        assert found is not None, f"{name} did not complete native ZTP within 25 minutes: {workflow.status(workflow.get_session(session.session_id))}"
        session = found
        out["delivered"] = workflow.status(session)
        if session.stage == Stage.DELIVERED:
            wait_for(lambda: "username nmas-enroll" in cli(name, "show running-config section username"), timeout=600, step=5)
            contacted = wait_for(lambda: (lambda r: r if r.ok else None)(workflow.contact_management(workflow.get_session(session.session_id),
                                                                                                         actor=OPERATOR)), timeout=400, step=10)
            assert contacted is not None, "no management contact"
            session = workflow.get_session(session.session_id)
        if session.stage == Stage.MANAGEMENT_REACHED and not session.enrolled_host_key:
            public = [line for line in sh("docker", "exec", spec["container"], "Cli", "-A", "-p", "15", "-c",
                                          "show management ssh hostkey ed25519 public").stdout.splitlines() if "ssh-ed25519" in line]
            console = fingerprint_of(" ".join(public[0].split()[:2]))
            enrolled = workflow.enroll_host_key(session, fingerprint=console, actor=APPROVER, basis="console host key (docker exec, out of band)")
            out["enroll"] = {"ok": enrolled.ok, "codes": enrolled.codes, "fingerprint": console}
            assert enrolled.ok, enrolled.codes
            session = workflow.get_session(session.session_id)
        if session.stage == Stage.MANAGEMENT_REACHED:
            attempts = []

            def verified():
                result = workflow.verify_management(workflow.get_session(session.session_id), actor=EXECUTOR)
                attempts.append({"ok": result.ok, "codes": result.codes})
                return result if result.ok else None

            done = wait_for(verified, timeout=400, step=15)
            out["verify_attempts"] = attempts
            assert done is not None, attempts
        session = workflow.get_session(session.session_id)
        out["session"] = workflow.status(session)
        out["lease_in_bootstrap_subnet"] = str(session.reserved_address)
        return out

    def step_onboard(self, name):
        from core.services.commissioning import transport
        from core.services.devices import lifecycle
        from core.services.isolation import service as isolation
        from core.services.management import bootstrap_credentials as B

        dev = device(name)
        out = {}
        policy = models.IsolationPolicy.objects.filter(device=dev).order_by("-id").first()
        if dev.lifecycle_state == models.DeviceLifecycleState.BOOTSTRAPPED:
            verified = isolation.verify(policy, actor=APPROVER, traffic=self.traffic(name), with_device=True)
            out["verify_with_device"] = {"ok": verified.ok, "codes": verified.codes, "flows": self.last_flows}
            assert verified.ok, out["verify_with_device"]
            result = lifecycle.transition(dev, models.DeviceLifecycleState.ISOLATED, actor=APPROVER)
            assert result.ok, result.codes
        dev.refresh_from_db()
        if dev.identity_state != models.IdentityVerificationState.VERIFIED:
            session = models.ZtpSession.objects.filter(device=dev).order_by("-id").first()
            result = lifecycle.verify_identity(dev, (session.verification or {}).get("observation"), actor=APPROVER)
            out["identity"] = {"ok": result.ok, "codes": result.codes}
            assert result.ok, result.codes
        dev.refresh_from_db()
        out["identity_state"] = {"identity": dev.identity_state, "verified_serial_matches_expected": dev.verified_serial == dev.expected_serial,
                                 "predecessor": dev.predecessor.device_id if dev.predecessor else None}
        if not models.BootstrapCredentialTransition.objects.filter(device=dev, state=models.BootstrapCredentialState.COMPLETE).exists():
            previous = transport.credential_transition(dev.predecessor) if dev.predecessor else None
            credential = previous.replacement_credential if previous else None
            assert credential is not None, "the predecessor's service credential is unknown"
            planned = B.plan(dev, replacement_credential_id=credential.pk, actor=OPERATOR, reason="retire the ZTP enrollment credential (CHG-032)")
            out["bcred_plan"] = {"ok": planned.ok, "codes": planned.codes, "credential": credential.pk}
            assert planned.ok, planned.codes
            approved = B.approve(planned.transition, actor=APPROVER, digest=planned.transition.binding_digest)
            assert approved.ok, approved.codes
            result = B.execute(approved.transition, actor="nmas-automation")
            transition = models.BootstrapCredentialTransition.objects.get(pk=approved.transition.pk)
            out["bcred"] = {"ok": result.ok, "codes": result.codes, "status": B.status(transition)}
            assert result.ok, (result.codes, transition.steps)
        out["accounts"] = [line.split()[1] for line in cli(name, "show running-config section username").splitlines() if line.startswith("username ")]
        return out

    # -- commissioning ----------------------------------------------------------------------------------------------------------
    def _provision_until_precheck(self, name, run):
        from core.services.provisioning import lifecycle as pl

        steps = []

        def step(stage, result):
            steps.append({"stage": stage, "ok": result.ok, "codes": getattr(result, "codes", [])})
            assert result.ok, (stage, result.codes, getattr(getattr(result, "event", None), "evidence", None))
            run.refresh_from_db()

        S = models.ProvisioningStatus
        if run.status == S.IDENTIFIED:
            step("bootstrap", pl.classify_bootstrap(run, actor=OPERATOR))
        if run.status == S.BOOTSTRAP_CLASSIFIED:
            step("capability", pl.resolve_capabilities(run, actor=OPERATOR))
        if run.status == S.CAPABILITY_RESOLVED:
            step("ipam", pl.plan_ipam(run, actor=OPERATOR))
        if run.status == S.IPAM_PLANNED:
            step("candidate", pl.generate_candidate(run, actor=OPERATOR))
        if run.status == S.CANDIDATE_READY:
            dev = IntentBuilder(run.change, run.device_name)
            if not any((dev.refresh().sections or {}).get("interfaces") or {}):
                build_intent(name, dev)
            step("validate", pl.record_validation(run, actor=OPERATOR))
        if run.status == S.VALIDATED:
            step("plan", pl.build_plan(run, actor=OPERATOR))
        if run.status == S.PLANNED:
            step("precheck", pl.run_precheck(run, actor=OPERATOR))
        return steps

    def step_commission_until_assess(self, name):
        from core.services.commissioning import service as commissioning

        dev = device(name)
        out = {}
        row = models.CommissioningRecord.objects.filter(device=dev).order_by("-id").first()
        if row is not None and row.state == models.CommissioningState.ABORTED:
            row = None
        if row is None:
            opened = commissioning.open_commissioning(dev, actor=OPERATOR)
            out["open"] = {"ok": opened.ok, "codes": opened.codes}
            assert opened.ok, opened.codes
            row = opened.record
        run = models.ProvisioningRun.objects.get(pk=row.provisioning_run_id)
        out["provisioning_steps"] = self._provision_until_precheck(name, run)
        run.refresh_from_db()
        out["netbox"] = {"device_id": (run.netbox or {}).get("device_id"), "reuse": ((run.netbox or {}).get("plan") or {}).get("reuse")}
        out["configlets"] = [{"cfg_id": c.cfg_id, "lines": c.rendered_config.splitlines()} for c in run.plan.configlets.order_by("sequence")]
        row = models.CommissioningRecord.objects.get(pk=row.pk)
        if row.state == models.CommissioningState.OPEN and not models.ManagementChannel.objects.filter(
                device=dev, state=models.ManagementChannelState.COMPLETE).exists():
            assessed = commissioning.assess(row, actor=OPERATOR)
            out["assess_before_channel"] = {"ok": assessed.ok, "codes": assessed.codes}
            assert not assessed.ok and "COMMISSIONING_TRANSPORT_READDRESS" in assessed.codes, out["assess_before_channel"]
        return out

    @staticmethod
    def vrf_hostile_probe(name) -> dict:
        probe = sh("docker", "exec", DEV[name]["container"], "bash", "-c",
                   f"ip netns exec ns-MGMT timeout 4 bash -c '</dev/tcp/{NMAS_SRC}/9999' 2>/dev/null; echo $?")
        rc = ((probe.stdout or "").strip().splitlines() or ["?"])[-1]
        out = {"flow": f"{name} VRF MGMT -> {NMAS_SRC} tcp/9999", "rc": rc, "blocked": rc == "124", "admission": device(name).admission_state}
        assert out["blocked"], out
        return out

    @staticmethod
    def routing_hostile_probe(name) -> dict:
        """Before admission the untrusted device tries to JOIN routing: a temporary OSPFv2 + OSPFv3 process on its uplink (console,
        test only -- removed before commissioning).  The upstream must form no adjacency and learn nothing through the port."""
        spec = DEV[name]
        port = spec["local"]
        add = [f"interface {port}", "ipv6 enable", "ip ospf area 0.0.0.10", "ipv6 ospf 99 area 0.0.0.10", "exit", "router ospf 99",
               "router-id 10.254.250.99", "exit", "ipv6 router ospf 99", "router-id 10.254.250.98", "exit"]
        undo = [f"interface {port}", "no ipv6 ospf 99 area 0.0.0.10", "no ip ospf area 0.0.0.10", "no ipv6 enable", "exit",
                "no router ospf 99", "no ipv6 router ospf 99"]
        before = sh("docker", "exec", spec["container"], "Cli", "-p", "15", "-c", "show running-config").stdout
        lines = {line.strip() for line in before.splitlines()}
        for enable in ("ip routing", "ipv6 unicast-routing"):   # a device that cannot route never really attempts to join
            if enable not in lines:
                add.insert(0, enable)
                undo.append("no " + enable)
        sh("docker", "exec", spec["container"], "Cli", "-p", "15", "-c", "configure\n" + "\n".join(add) + "\nend")
        time.sleep(45)                                     # > 4 hello intervals and an OSPF dead interval's worth of attempts
        if spec["upstream"] == "R4":
            seen = {"ospf": r4("vtysh -c 'show ip ospf neighbor'"), "ospf6": r4("vtysh -c 'show ipv6 ospf6 neighbor'"),
                    "routes_via_port": r4("ip route show dev eth4 proto ospf; ip -6 route show dev eth4 proto ospf"),
                    "nft_drops": r4("nft list ruleset | grep -E 'counter packets [1-9]' | grep -i drop | head -20")}
            joined = "10.254.250.99" in seen["ospf"] or "10.254.250.98" in seen["ospf6"]
        else:
            seen = {"ospf": cli("R6", "show ip ospf neighbor"), "ospf6": cli("R6", "show ipv6 ospf neighbor"),
                    "routes": cli("R6", "show ip route 10.254.250.99")}
            joined = "10.254.250.99" in seen["ospf"] or "10.254.250.98" in seen["ospf6"]
        sh("docker", "exec", spec["container"], "Cli", "-p", "15", "-c", "configure\n" + "\n".join(undo) + "\nend")
        after = sh("docker", "exec", spec["container"], "Cli", "-p", "15", "-c", "show running-config").stdout
        restored = [line for line in after.splitlines() if not line.startswith("!")] == [line for line in before.splitlines() if not line.startswith("!")]
        out = {"device_side": "temporary OSPFv2 process 99 + OSPFv3 process 99 on the uplink (console)", "upstream_view": seen,
               "adjacency_or_route_formed": joined, "device_config_restored": restored}
        assert not joined and restored, out
        return out

    def step_channel(self, name):
        from core.services.management import channel as mch

        spec, dev = DEV[name], device(name)
        out = {}
        done = models.ManagementChannel.objects.filter(device=dev, state=models.ManagementChannelState.COMPLETE).first()
        if done is not None:
            return {"resumed": mch.status(done)}
        result = mch.plan(dev, attachment_id=attachment(dev, spec["upstream"]).pk, nmas_attachment_id=nma().pk, vrf="MGMT", vlan=251,
                          address=spec["mch"]["address"], gateway=spec["mch"]["gateway"], nmas_sources=[NMAS_SRC], actor=OPERATOR,
                          reason=f"{name} management channel (CHG-032)", transit=spec["transit"])
        out["plan"] = {"ok": result.ok, "codes": result.codes, "blockers": [b.get("details") for b in result.blockers]}
        assert result.ok, out["plan"]
        approved = mch.approve(result.channel, actor=APPROVER, confirmation=result.channel.binding_digest)
        assert approved.ok, approved.codes
        executed = mch.execute(approved.channel, actor=EXECUTOR)
        out["execute"] = {"ok": executed.ok, "codes": executed.codes, "status": mch.status(executed.channel)}
        assert executed.ok and executed.channel.state == models.ManagementChannelState.COMPLETE, out["execute"]
        out["transport"] = self.transport_check(name)
        out["device_channel_config"] = scrub(cli(name, "show running-config section Ethernet1.251"))
        return out

    @staticmethod
    def transport_check(name) -> dict:
        from core.services.commissioning import transport

        endpoint = transport.endpoint(device(name))
        return {"via": endpoint.get("via"), "address": endpoint.get("address"), "problems": transport.problems(device(name), purpose="READ")}

    def step_commission(self, name):
        from core.services.commissioning import service as commissioning
        from core.services.execution.engine import execute_change

        dev = device(name)
        out = {}
        row = models.CommissioningRecord.objects.filter(device=dev).order_by("-id").first()
        run = models.ProvisioningRun.objects.get(pk=row.provisioning_run_id)
        if row.state == models.CommissioningState.OPEN:
            assessed = commissioning.assess(row, actor=OPERATOR)
            out["assess"] = {"ok": assessed.ok, "codes": assessed.codes, "transport": (assessed.record.readiness or {}).get("transport")}
            if assessed.codes == ["COMMISSIONING_MANAGEMENT_STALE"]:
                aborted = commissioning.abort(assessed.record, actor=OPERATOR, reason="management binding stale: the channel manages the device")
                out["stale_binding_abort"] = {"ok": aborted.ok, "codes": aborted.codes}
                assert aborted.ok, aborted.codes
                out["reopened"] = self.step_commission_until_assess(name)
                return {**out, **self.step_commission(name)}
            assert assessed.ok, (assessed.codes, assessed.record.readiness)
            row = assessed.record
        if row.state == models.CommissioningState.READY:
            approved = commissioning.approve(row, actor=APPROVER, confirmation=row.evidence_digest, comment="CHG-032 (delegated)")
            out["approve"] = {"ok": approved.ok, "codes": approved.codes}
            assert approved.ok, approved.codes
        run.refresh_from_db()
        if run.status == models.ProvisioningStatus.APPROVED:
            out["configuration_validation"] = wait_configuration_validation(run.change)
            result = execute_change(run.change, actor=APPROVER, confirm_mode=run.change.execution_mode)
            run.refresh_from_db()
            out["execution"] = {"outcome": result.outcome, "blockers": result.blockers, "run_status": run.status,
                                "failure": (result.run.report or {}).get("failure") if result.run else None}
            assert run.status == models.ProvisioningStatus.POSTCHECKED, out["execution"]
        row = models.CommissioningRecord.objects.get(pk=row.pk)
        if row.state in (models.CommissioningState.APPROVED, models.CommissioningState.CONFIGURING):
            configured = commissioning.record_configuration(row, actor=APPROVER)
            out["configured"] = {"ok": configured.ok, "codes": configured.codes}
            assert configured.ok, configured.codes
        out["transport_after"] = self.transport_check(name)
        out["commissioning"] = commissioning.status(models.CommissioningRecord.objects.get(pk=row.pk))
        return out

    def step_admit(self, name):
        from core.services.commissioning import admission

        dev = device(name)
        out = {}
        if dev.admission_state == models.ProductionAdmissionState.ADMITTED:
            return {"resumed": dev.admission_state}
        row = models.CommissioningRecord.objects.filter(device=dev).order_by("-id").first()
        planned = admission.plan(row, actor=OPERATOR, expectations=DEV[name]["admission"])
        out["plan"] = {"ok": planned.ok, "codes": planned.codes}
        assert planned.ok, planned.codes
        checked = admission.precheck(planned.admission, actor=OPERATOR)
        out["precheck"] = {"ok": checked.ok, "codes": checked.codes}
        assert checked.ok, checked.codes
        approved = admission.approve(checked.admission, actor=APPROVER, confirmation=checked.admission.evidence_digest)
        assert approved.ok, approved.codes
        executed = admission.execute(approved.admission, actor=EXECUTOR)
        out["execute"] = {"ok": executed.ok, "codes": executed.codes,
                          "status": admission.status(models.ProductionAdmission.objects.get(pk=approved.admission.pk))}
        assert executed.ok, out["execute"]
        dev.refresh_from_db()
        out["device"] = {"lifecycle": dev.lifecycle_state, "admission": dev.admission_state}
        return out

    def rebootstrap(self, name):
        from core.services.devices import lifecycle

        out = {}
        if device(name) is None:
            # the last record that was IN PRODUCTION (admitted), not an aborted attempt retired since (CHG-032: DEV-000017 was retired
            # without ever being admitted; its successor must continue the admitted lineage DEV-000014 -> ...)
            predecessor = (models.ManagedDevice.objects.filter(name=name, lifecycle_state=models.DeviceLifecycleState.DECOMMISSIONED,
                                                               admission_state__in=(models.ProductionAdmissionState.ADMITTED,
                                                                                    models.ProductionAdmissionState.LEGACY_PREEXISTING))
                           .order_by("-pk").first())
            assert predecessor is not None, f"no admitted, decommissioned {name} record to re-bootstrap from"
            result = lifecycle.register_rebootstrap(predecessor, actor=OPERATOR, reason="factory reset: live re-bootstrap (CHG-032)")
            out["register"] = {"ok": result.ok, "codes": result.codes, "device": getattr(result.device, "device_id", ""),
                               "predecessor": predecessor.device_id}
            assert result.ok, result.codes
        try:
            out["chain"] = self.chain(name)
        finally:
            session = models.ZtpSession.objects.filter(device=device(name)).order_by("-id").first() if device(name) else None
            if session is not None and device(name).admission_state == models.ProductionAdmissionState.ADMITTED:
                out["transport_down"] = sh(TRANSPORT, "down", str(session.reserved_address), DEV[name]["proxy_port"]).stdout.strip()
        new = device(name)
        out["lineage"] = [(d.device_id, d.origin, d.lifecycle_state) for d in models.ManagedDevice.objects.filter(name=name).order_by("id")]
        out["identity_kept"] = {"expected_serial": new.expected_serial, "verified_serial": new.verified_serial,
                                "predecessor_verified_serial": new.predecessor.verified_serial if new.predecessor else None}
        return out

    def stage_rebootstrap_r6(self):
        evidence("30-rebootstrap-r6.json", self.rebootstrap("R6"))

    def stage_rebootstrap_r7(self):
        evidence("40-rebootstrap-r7.json", self.rebootstrap("R7"))

    # -- routing restore ------------------------------------------------------------------------------------------------------
    def stage_restore_routing(self):
        """R6's RIP on Ethernet2 and its IPv6 route to H5's LAN -- a governed Change on the admitted R6 (the Lab 8 pattern: an
        EXISTING_DEVICE intent, validated, planned, prechecked, executed by the generic engine) -- then R4's two H5-LAN routes."""
        from core.services import change_plan_service, change_service, change_validation_service as cvs, field_commit_service
        from core.services import health_service, intent_service, network_config_validation as ncv
        from core.services.execution.engine import execute_change

        assert all(device(n) and device(n).admission_state == models.ProductionAdmissionState.ADMITTED for n in ("R6", "R7")), \
            "R6 and R7 must both be admitted first"
        out = {}
        title = "CHG-032: R6 routing towards R7 / H5 restored after the live re-bootstrap"
        change = models.Change.objects.filter(title=title).order_by("-pk").first()
        if change is None:
            change = change_service.create_change(title=title, category=models.ChangeCategory.CONFIGURATION_CHANGE,
                                                  execution_mode=models.ExecutionMode.COMPLETE, created_by=OPERATOR,
                                                  metadata={"chg": "CHG-032", "scope": "R6 RIP on Ethernet2 + IPv6 route to H5's LAN"})
            change_service.add_target(change=change, device_name="R6")
            intent, _ = intent_service.create_or_get_device_intent(change=change, device_name="R6", platform=models.Platform.ARISTA_CEOS,
                                                                    target_type=models.DeviceIntentTargetType.EXISTING_DEVICE)
            revision = intent_service.create_candidate_revision(device_intent=intent, sections={}, created_by=OPERATOR)
            field_commit_service.seed_device_identity_field_states(intent=intent, revision=revision)
            dev = IntentBuilder(change, "R6")
            downstream = dev.iface("Ethernet2")
            dev.address(downstream, "10.254.96.1/29")
            dev.address(downstream, "10.254.99.1/29", role="SECONDARY")
            dev.address(downstream, "2001:db8:254:96::1/64")
            rip = dev.rip()
            dev.bind("rip", rip, dev_iface(dev, downstream))
            dev.static_route("2001:db8:254:10::/64", "2001:db8:254:96::2")
        out["change"] = change.change_id
        run = change.execution_runs.order_by("-id").first()
        if run is None or run.outcome not in ("SUCCEEDED", "SUCCESS", "COMPLETED"):
            network = ncv.validate_candidate(change, actor=OPERATOR)
            validation = cvs.validate_change(change, actor=OPERATOR, network_validated=network.status in ("PASS", "PASSED", "WARNING", "PASS_WITH_WARNINGS"))
            out["validation"] = {"network": network.status, "change": validation.status}
            plan, _created = change_plan_service.build_change_plan(change, actor=OPERATOR, check_sources=True)
            out["plan"] = {"plan": getattr(plan, "plan_id", ""), "configlets": [c.rendered_config.splitlines() for c in plan.configlets.order_by("sequence")]}
            checked = health_service.run_change_precheck(change, actor=OPERATOR)
            out["precheck"] = getattr(checked.run, "status", "")
            out["configuration_validation"] = wait_configuration_validation(change)
            result = execute_change(change, actor=APPROVER, confirm_mode=change.execution_mode)
            out["execution"] = {"outcome": result.outcome, "blockers": result.blockers,
                                "failure": (result.run.report or {}).get("failure") if result.run else None}
            assert str(result.outcome) == "SUCCEEDED", out["execution"]
        done = sh(HERE / "r4_h5_routes.sh", "restore")
        out["r4_h5_routes"] = done.stdout.strip() or done.stderr.strip()
        assert done.returncode == 0, out["r4_h5_routes"]
        out["r6_rip"] = cli("R6", "show ip rip database") or cli("R6", "show ip route rip")
        out["r6_route_h5_lan"] = cli("R6", "show ip route 10.254.10.0/24") + cli("R6", "show ipv6 route 2001:db8:254:10::/64")
        evidence("45-restore-routing.json", out)

    # -- verify / save / report / restore ----------------------------------------------------------------------------------------
    def stage_verify(self):
        from core.services.commissioning import recovery

        def h5(*argv):
            return sh("docker", "exec", "nmas-demo-h5", *argv, timeout=30)

        out = {"h5": {"web_icmp4": ping_ok(h5, WEB4), "web_icmp6": h5("ping", "-6", "-c", "2", "-W", "1", WEB6).returncode == 0,
                      "web_tcp4": h5("nc", "-z", "-w", "3", WEB4, "80").returncode == 0,
                      "web_tcp6": h5("nc", "-z", "-w", "3", WEB6, "80").returncode == 0},
               "devices": {n: (lambda d: d and {"id": d.device_id, "origin": d.origin, "lifecycle": d.lifecycle_state,
                                                 "admission": d.admission_state, "identity": d.identity_state,
                                                 "predecessor": d.predecessor.device_id if d.predecessor else None})(device(n)) for n in ("R6", "R7")},
               "paths": {p.path_id: [p.device.device_id, p.device.name, p.approval_state, p.health_state]
                         for p in models.ManagementPath.objects.exclude(approval_state=models.ManagementApproval.REVOKED).order_by("id")},
               "recovery": {n: recovery.chain(n) for n in ("R6", "R7")},
               "r4": {"ospf": r4("vtysh -c 'show ip ospf neighbor'"), "routes": r4("ip route | grep -E '10.254.(10|96|99)'; ip -6 route | grep 2001:db8:254")},
               "config": {n: sh(FLASH, "digest", DEV[n]["node"]).stdout.strip() for n in ("R6", "R7")}}
        evidence("50-verify.json", out)
        print(json.dumps({k: out[k] for k in ("h5", "devices", "config")}, indent=1, default=str))

    def stage_save(self):
        from core.services.execution.executors.ceos import CeosExecutor

        out = {}
        for name in ("R6", "R7"):
            before = sh(FLASH, "digest", DEV[name]["node"]).stdout.strip()
            out[name] = {"before": before}
            if "equal=yes" in before:
                continue
            out[name]["transport"] = self.transport_check(name)
            assert not out[name]["transport"]["problems"], out[name]["transport"]
            executor = CeosExecutor({"name": name, "platform": "ceos"})
            executor.connect()
            saved = executor.save_startup()
            out[name]["save"] = {"ok": getattr(saved, "ok", None), "detail": str(getattr(saved, "detail", ""))[:300]}
            out[name]["after"] = sh(FLASH, "digest", DEV[name]["node"]).stdout.strip()
        evidence("60-save.json", out)
        print(json.dumps(out, indent=1))

    def stage_report(self):
        rows = {}
        for dev in models.ManagedDevice.objects.filter(name__in=("R6", "R7")).order_by("id"):
            rows[dev.device_id] = {"name": dev.name, "origin": dev.origin, "lifecycle": dev.lifecycle_state, "admission": dev.admission_state,
                                   "predecessor": dev.predecessor.device_id if dev.predecessor else None,
                                   "events": list(dev.lifecycle_events.order_by("id").values_list("action", "outcome"))}
        index = {"devices": rows,
                 "channels": [{"id": c.channel_id, "device": c.device.device_id, "state": c.state} for c in models.ManagementChannel.objects.order_by("id")],
                 "paths": [{"id": p.path_id, "device": p.device.device_id, "approval": p.approval_state, "health": p.health_state}
                           for p in models.ManagementPath.objects.filter(device__name__in=("R6", "R7")).order_by("id")],
                 "evidence": sorted(p.name for p in EVIDENCE.glob("*.json"))}
        evidence("99-index.json", index)

    def stage_restore(self):
        out = {}
        for name in ("R6", "R7"):
            archive = CHG / "recovery" / f"{DEV[name]['node']}-flash.tar"
            done = sh(FLASH, "restore", DEV[name]["node"], archive, timeout=300)
            out[name] = {"rc": done.returncode, "out": done.stdout.strip(), "err": done.stderr.strip()[-300:]}
        done = sh(HERE / "r4_h5_routes.sh", "restore")
        out["r4_h5_routes"] = done.stdout.strip() or done.stderr.strip()
        evidence(f"90-restore-{int(time.time())}.json", out)
        print(json.dumps(out, indent=1))


def main(stages):
    live = Live()
    for stage in stages:
        print(f"=== {stage} {timezone.now().isoformat()}", flush=True)
        getattr(live, "stage_" + stage.replace("-", "_"))()


if __name__ == "__main__":
    main((os.environ.get("NMAS_LIVE_STAGES") or "").split())
