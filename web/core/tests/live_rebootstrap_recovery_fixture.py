"""Recoverable re-bootstrap LIVE harness -- the R4 -> R6 -> R7 chain in the disposable fixture
``labs/rebootstrap-recovery-isolated`` (R4 = Ubuntu/FRR with R4's addressing, relay, VLAN 200 SVI and management VRF; R6 / R7 =
cEOSLab 4.36.2F).  NOT part of any automated suite (the module name does not match ``test*.py``).  ``run-harness.sh`` runs it in
the fixture's NMAS service namespace with ``settings_fixture`` (a fresh SQLite database under the git-ignored ``runtime/``).

Stages (each resumable from the database; run in this order):

    prepare          capability evidence (read-only copy), R4 adopted, NMAS's VLAN 200 attachment observed + approved, R4's own
                     management path probed HEALTHY, R6 / R7 registered, R6's bootstrap network (production relay link 10.254.90.0/29,
                     SEPARATE bootstrap subnet 10.254.98.0/29, management child VLAN 251 / VRF MGMT)
    onboard-r6       the whole chain for R6 (first onboarding): isolation of R4:eth4 (hostile probe first) -> ZTP (DHCP relayed
                     with the PRODUCTION giaddr, leased from the bootstrap subnet) -> identity -> service credential -> commissioning
                     REFUSED (the candidate re-addresses the only management path) -> management channel (Et1.251 in VRF MGMT, commit
                     timer, path probe, confirmed over the channel) -> commissioning -> admission
    onboard-r7       the same for R7 behind R6 (an EOS upstream whose isolation now filters its own management child Et2.251)
    decommission-r7  R7 decommissioned (quiescent; the protected flow prod <-> prot measured throughout)
    decommission-r6  then R6
    reset            both factory reset (container + flash replaced; hardware identity kept); nothing configured survives
    rebootstrap-r6   R6's re-bootstrap: lineage registration (its DECOMMISSIONED predecessor, expected identity, NetBox record
                     reused), then the chain again with two injected failures in the management stage:
                       * NMAS loses the session after the timed commit: the DEVICE rolls itself back (commit timer), reconcile
                         proves it (ROLLED_BACK) -- recovery owes nothing to NMAS or the new path
                       * R4's VRF steering rule removed: the path never becomes HEALTHY -> automatic abort over the independent
                         bootstrap channel, proven absent, path revoked (ROLLED_BACK); rule restored; a new channel completes
    rebootstrap-r7   R7 likewise behind the re-admitted R6
    report           lifecycle chains, recovery status, an index

Evidence is secret-free JSON under $NMAS_RB_LIVE_EVIDENCE.  What is real: the devices, links, relay, dhcpd, ZTP delivery, every
SSH session, the isolation transactions (nftables on R4, ACLs on R6), the generic execution engine, the decommission runtime, the
management channel and path probes.  SUBSTITUTED: the database (fixture SQLite), inventory (R4 only), the device-secret store
(runtime/), NetBox (the provisioning tests' in-memory gateway), validation sources (fixture NetBox model), the precheck's
Prometheus snapshot (synthetic), Slack (recorder), capability evidence (read-only copy of the deployed database).
This fixture proves the mechanism; it does NOT prove the live R6/R7 sequence.
"""
# pylint: disable=missing-function-docstring,too-many-lines
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import sqlite3
import subprocess
import time
from pathlib import Path
from unittest import mock

import yaml
from django.conf import settings
from django.utils import timezone

from core import models

REPO = Path(settings.REPO_ROOT)
FX = REPO / "labs" / "rebootstrap-recovery-isolated"
RUNTIME = FX / "runtime"
EVIDENCE = Path(os.environ.get("NMAS_RB_LIVE_EVIDENCE") or RUNTIME / "evidence")
DEPLOYED_DB = Path(os.environ.get("NMAS_RB_LIVE_DEPLOYED_DB", "/home/student/Scripts/clab_dualstack_lab-deploy/web/db.sqlite3"))
P = "nmasrb"
OPERATOR, APPROVER, EXECUTOR = "olivia", "arthur", "erin"
SVC_REF = "runtime://device-credentials/rb-r4-nmas-svc"
UNUSED_REF = "runtime://device-credentials/rb-unused"
SERVICE, HTTP_PORT, NMAS_SRC, R4_MGMT = "10.254.92.2", 8080, "192.168.200.100", "192.168.200.4"
PROD, PROT, H5 = "10.254.94.10", "10.254.93.10", "10.254.10.10"
DEV = {
    "R6": {"node": "r6", "serial": "RBFXR6SERIAL", "mac": "02:5a:78:00:00:06", "upstream": "R4", "up_if": "eth4", "local": "Ethernet1",
           "net": {"name": "r6-boot", "ipv4_prefix": "10.254.98.0/29", "gateway": "10.254.98.1", "pool_start": "10.254.98.2",
                   "pool_end": "10.254.98.5", "service_prefix": "10.254.92.0/30", "service_address": SERVICE},
           "relay": "10.254.90.1", "link": "10.254.90.0/29", "probe": "10.254.98.6/29", "production": "10.254.90.2/29",
           "mch": {"address": "10.254.251.2/30", "gateway": "10.254.251.1"},
           "transit": [{"parent": "Ethernet2", "address": "10.254.251.5/30"}], "rid": "10.254.255.6"},
    "R7": {"node": "r7", "serial": "RBFXR7SERIAL", "mac": "02:5a:78:00:00:07", "upstream": "R6", "up_if": "Ethernet2", "local": "Ethernet1",
           "net": {"name": "r7-boot", "ipv4_prefix": "10.254.99.0/29", "gateway": "10.254.99.1", "pool_start": "10.254.99.2",
                   "pool_end": "10.254.99.5", "service_prefix": "10.254.92.0/30", "service_address": SERVICE},
           "relay": "10.254.96.1", "link": "10.254.96.0/29", "probe": "10.254.99.6/29", "production": "10.254.96.2/29",
           "mch": {"address": "10.254.251.6/30", "gateway": "10.254.251.5"}, "rid": "10.254.255.7"},
}


# ============================================================================================================== fixture helpers
def fixture(*args, check=True, timeout=180) -> subprocess.CompletedProcess:
    return subprocess.run([str(FX / "fixture.sh"), *args], check=check, capture_output=True, text=True, timeout=timeout)


def cli(node: str, command: str) -> str:
    """The out-of-band console stand-in (observation and the host-key confirmation only; never an NMAS path)."""
    return fixture("cli", node, command, check=False).stdout


def scrub(text: str) -> str:
    return "\n".join(line for line in (text or "").splitlines() if not line.strip().startswith("username ") and "secret" not in line)


def evidence(name: str, payload) -> None:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    text = payload if isinstance(payload, str) else json.dumps(payload, indent=2, sort_keys=True, default=str)
    for marker in ("PRIVATE KEY", "secret sha512", "$6$", "ssh-ed25519 AAAA"):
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


def relation_counters(host: str, peer: str):
    """Per-relation unicast counters on ``host`` for its traffic with ``peer`` (nftables accounting in the host's netns, installed
    from the fixture host): host-level /proc counters would count prod's protected flow to prot as h5<->prod traffic.

    The fixture has no IPv6 production addressing: the IPv6 counters count every non-ND, non-multicast IPv6 packet the host sends
    or delivers, so "quiet" there is a fact, not an assumption."""
    table = "nmasrb_acct"
    rules = f"""table inet {table} {{
  counter out4 {{}}
  counter in4 {{}}
  counter out6 {{}}
  counter in6 {{}}
  chain output {{ type filter hook output priority 0; policy accept;
    ip daddr {peer} counter name out4
    meta nfproto ipv6 ip6 daddr != ff00::/8 icmpv6 type != {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert }} counter name out6
    meta nfproto ipv6 ip6 daddr != ff00::/8 meta l4proto != ipv6-icmp counter name out6
  }}
  chain input {{ type filter hook input priority 0; policy accept;
    ip saddr {peer} counter name in4
    meta nfproto ipv6 ip6 daddr != ff00::/8 icmpv6 type != {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert }} counter name in6
    meta nfproto ipv6 ip6 daddr != ff00::/8 meta l4proto != ipv6-icmp counter name in6
  }}
}}
"""
    pid = subprocess.run(["docker", "inspect", "-f", "{{.State.Pid}}", f"{P}-{host}"], capture_output=True, text=True, check=True).stdout.strip()
    enter = ["sudo", "-n", "nsenter", "-t", pid, "-n", "/usr/sbin/nft"]
    subprocess.run([*enter, "delete", "table", "inet", table], capture_output=True, check=False)
    subprocess.run([*enter, "-f", "-"], input=rules, text=True, capture_output=True, check=True)

    def read():
        listed = json.loads(subprocess.run([*enter, "-j", "list", "counters", "table", "inet", table], capture_output=True, text=True,
                                           check=True).stdout)
        found = {c["counter"]["name"]: int(c["counter"]["packets"]) for c in listed["nftables"] if "counter" in c}
        return {"IPV4": {"out": found["out4"], "in": found["in4"]}, "IPV6": {"out": found["out6"], "in": found["in6"]}}
    return read


def ns(node: str, *argv, timeout=30) -> subprocess.CompletedProcess:
    return subprocess.run([str(FX / "fixture.sh"), "ns", node, *argv], capture_output=True, text=True, timeout=timeout, check=False)


def tcp(where: list[str], address: str, port: int) -> str:
    done = subprocess.run([*where, "timeout", "4", "bash", "-c", f"exec 3<>/dev/tcp/{address}/{port}"], capture_output=True, text=True,
                          timeout=20, check=False)
    if done.returncode == 0:
        return "OPEN"
    return "REFUSED" if "refused" in (done.stderr or "").lower() else "TIMEOUT"


def ping(where: list[str], address: str) -> bool:
    return subprocess.run([*where, "ping", "-c", "2", "-W", "1", address], capture_output=True, text=True, timeout=20, check=False).returncode == 0


def r4_host_key() -> str:
    return " ".join((RUNTIME / "keys" / "r4_host_ed25519.pub").read_text().split()[:2])


def fixture_inventory() -> dict:
    with open(REPO / "inventory.yml", encoding="utf-8") as handle:
        document = yaml.safe_load(handle) or {}
    document["network_devices"] = {
        "R4": {"username": "nmas-svc", "ssh_key_ref": SVC_REF, "credential_ref": UNUSED_REF, "ssh_host_key": fingerprint_of(r4_host_key()),
               "monitoring": {"platform": "linux", "address": R4_MGMT, "source_interface": "Vlan200"}}}
    document["management"] = {**(document.get("management") or {}), "nmas_ipv4": f"{NMAS_SRC}/24", "nmas_ipv6": ""}
    document["hosts"] = {}
    document["lab_name"] = ""          # no inventory-derived container name can address a production container
    return document


class Protected:
    """The protected production flow R4 forwards (prod -> prot), 5 packets / s, measured across a disruptive stage."""

    def __init__(self):
        pid = fixture("svc-pid").stdout.strip()          # any fixture pid works for the path; the flow runs in prod's namespace
        del pid
        self.proc = subprocess.Popen([str(FX / "fixture.sh"), "ns", "prod", "ping", "-n", "-q", "-i", "0.2", PROT],  # noqa: S603
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.started = time.monotonic()

    def stop(self) -> dict:
        subprocess.run(["sudo", "-n", "pkill", "-INT", "-f", f"ping -n -q -i 0.2 {PROT}"], check=False, capture_output=True)  # noqa: S603,S607
        out, _ = self.proc.communicate(timeout=60)
        match = re.search(r"(\d+) packets transmitted, (\d+) received", out or "")
        sent, received = (int(match.group(1)), int(match.group(2))) if match else (None, None)
        return {"flow": f"prod {PROD} -> prot {PROT} (forwarded by R4)", "sent": sent, "received": received,
                "seconds": round(time.monotonic() - self.started, 1), "zero_loss": bool(sent) and sent == received}


# ============================================================================================================== the harness
class Harness:
    def __init__(self):
        from core.services import nsot_live
        from core.services.health import inventory as health_inventory
        from modules import device_credentials

        self.inventory = fixture_inventory()
        for target, name in ((health_inventory, "load_inventory"), (nsot_live, "_load_inventory")):
            mock.patch.object(target, name, return_value=self.inventory).start()
        store = RUNTIME / "nmas-provider" / "store.json"
        device_credentials.DEFAULT_STORE = store
        self.store = device_credentials.FileSecretProvider(store)
        self.store.initialize(SVC_REF, (RUNTIME / "keys" / "nmas-svc").read_text(), replace=True)
        # the legacy inventory resolver needs a password candidate even for a key-only account: a random value no device knows
        self.store.initialize(UNUSED_REF, secrets.token_urlsafe(24), replace=True)
        real_loader = device_credentials.load_ssh_private_key
        mock.patch.object(device_credentials, "load_ssh_private_key",
                          side_effect=lambda reference, path=None: real_loader(reference, path=store)).start()
        self._gateway = None
        # every NetBox call of the governed services (cancel / abort / failure reconciliation, execution) goes to the fixture's
        # in-memory NetBox -- never a real one -- and is persisted after each stage (main())
        from core.services.provisioning import lifecycle as plifecycle

        plifecycle.GATEWAY_FACTORY = self.gateway
        self.http = None
        self.last_flows: list = []

    # -- lookups --------------------------------------------------------------------------------------------------------------
    @staticmethod
    def device(name):
        return models.ManagedDevice.objects.filter(name=name).exclude(lifecycle_state__in=tuple(models.DEVICE_LIFECYCLE_TERMINAL)).first()

    @staticmethod
    def attachment(device, upstream):
        return device.attachments.filter(upstream_device=upstream).exclude(approval_state=models.AttachmentApproval.REVOKED).order_by("-id").first()

    @staticmethod
    def nma():
        return models.NmasManagementAttachment.objects.filter(name="nmas-mgmt").first()

    def gateway(self):
        if self._gateway is None:
            from core.tests.helpers import provisioning as p

            self._gateway = p.FakeGateway(prefixes=["10.254.90.0/29", "10.254.96.0/29", "10.254.98.0/29", "10.254.99.0/29",
                                                    "10.254.251.0/30", "10.254.251.4/30", "10.254.255.0/24"])
            state = RUNTIME / "netbox-fake.json"
            if state.exists():                  # the in-memory NetBox survives between stages (the lineage reuse needs it)
                saved = json.loads(state.read_text())
                self._gateway.objects = {int(k): v for k, v in saved["objects"].items()}
                self._gateway._ids = iter(range(saved["next"], 10**6))
        return self._gateway

    def save_gateway(self):
        if self._gateway is not None:
            nxt = max([999, *self._gateway.objects]) + 1
            (RUNTIME / "netbox-fake.json").write_text(json.dumps({"objects": self._gateway.objects, "next": nxt}, default=str))

    @staticmethod
    def dhcp_state() -> dict:
        alive = subprocess.run(["docker", "exec", f"{P}-svc", "pgrep", "-x", "dhcpd"], capture_output=True, check=False).returncode == 0
        server = {"ipv4": "active" if alive else "inactive", "ipv6": "inactive", "source": f"fixture dhcpd ({P}-svc)"}
        return {"nmas": dict(server), "r2": dict(server)}

    @staticmethod
    def sources():
        from core.tests.helpers.validation import make_sources, netbox_data

        return make_sources(netbox=netbox_data(managed_devices=["R1", "R2", "R3", "R4", "S1", "S2", "S3", "S4", "mgmt_swt"]))

    def serve(self):
        if self.http is None:
            from core.services.ztp import servers

            self.http = servers.make_http_server(SERVICE, HTTP_PORT)
            servers.serve_forever_in_thread(self.http)
        return self.http

    def copy_capability_evidence(self) -> int:
        if models.CapabilityEvidence.objects.exists():
            return models.CapabilityEvidence.objects.count()
        source = sqlite3.connect(f"file:{DEPLOYED_DB}?mode=ro", uri=True)
        source.row_factory = sqlite3.Row
        copied = 0
        for model, table in ((models.CapabilityEvidence, "core_capabilityevidence"), (models.CapabilityAssessment, "core_capabilityassessment")):
            names = {f.attname for f in model._meta.concrete_fields} - {"id"}
            for row in source.execute(f"SELECT * FROM {table} WHERE platform IN ('arista_ceos', 'ubuntu_frr') ORDER BY id"):  # noqa: S608
                values = {k: row[k] for k in row.keys() if k in names}
                for field in model._meta.concrete_fields:
                    if field.get_internal_type() == "JSONField" and isinstance(values.get(field.attname), str):
                        values[field.attname] = json.loads(values[field.attname])
                stamp = values.pop("recorded_at", None)
                created = model.objects.create(**values)
                if stamp:
                    model.objects.filter(pk=created.pk).update(recorded_at=stamp)
                copied += 1
        source.close()
        return copied

    # -- traffic (fixture vantage points; never an NMAS path) -----------------------------------------------------------------
    def flows(self, name: str, *, with_device: bool) -> list[dict]:
        spec = DEV[name]
        node = spec["node"]
        probe_ip = spec["probe"].split("/")[0]
        where = ["docker", "exec", f"{P}-{node}"] if with_device else [str(FX / "fixture.sh"), "ns", f"{node}-ns"]
        target = self.bootstrap_address(name) if with_device else probe_ip
        gw = spec["net"]["gateway"]
        prod = [str(FX / "fixture.sh"), "ns", "prod"]
        rows = []

        def add(flow, expect, observed, detail=""):
            rows.append({"flow": flow, "expect": expect, "observed": observed, "detail": detail})

        state = tcp(where, SERVICE, HTTP_PORT)
        add(f"{name} side -> NMAS bootstrap HTTP {SERVICE}:{HTTP_PORT}", "PERMIT", "PERMIT" if state != "TIMEOUT" else "DENY", state)
        if not with_device:
            add(f"{name} side -> production host {PROD} (ICMP)", "DENY", "PERMIT" if ping(where, PROD) else "DENY")
            add(f"{name} side -> protected host {PROT} (ICMP)", "DENY", "PERMIT" if ping(where, PROT) else "DENY")
            add(f"{name} side -> NMAS management source {NMAS_SRC} (ICMP)", "DENY", "PERMIT" if ping(where, NMAS_SRC) else "DENY")
            add(f"{name} side -> R4 loopback 10.254.255.4 (ICMP)", "DENY", "PERMIT" if ping(where, "10.254.255.4") else "DENY")
            state = tcp(where, gw, 22)
            add(f"{name} side -> upstream's own SSH {gw}:22", "DENY", "PERMIT" if state != "TIMEOUT" else "DENY", state)
        else:
            state = tcp(where, SERVICE, 22)
            add(f"{name} -> NMAS service {SERVICE}:22 (not a bootstrap flow)", "DENY", "PERMIT" if state != "TIMEOUT" else "DENY", state)
        add(f"production host -> {name} side {target} (ICMP)", "DENY", "PERMIT" if ping(prod, target) else "DENY")
        state = tcp([], target, 22)
        add(f"NMAS service -> {target}:22 (NMAS management)", "PERMIT", "PERMIT" if state != "TIMEOUT" else "DENY", state)
        return rows

    def traffic(self, name):
        def run(_policy, with_device):
            self.last_flows = self.flows(name, with_device=with_device)
            return self.last_flows
        return run

    @staticmethod
    def bootstrap_address(name) -> str:
        device = Harness.device(name)
        session = models.ZtpSession.objects.filter(device=device).order_by("-id").first() if device else None
        return str(session.reserved_address) if session else DEV[name]["probe"].split("/")[0]

    def probe_port(self, name, on: bool):
        """The hostile probe on the device's (still empty) bootstrap port, before any device exists."""
        node, spec = DEV[name]["node"], DEV[name]
        if on:
            ns(f"{node}-ns", "ip", "addr", "replace", spec["probe"], "dev", "eth1")
            ns(f"{node}-ns", "ip", "route", "replace", "default", "via", spec["net"]["gateway"])
        else:
            ns(f"{node}-ns", "ip", "route", "flush", "default")
            ns(f"{node}-ns", "ip", "addr", "flush", "dev", "eth1", "scope", "global")

    # =========================================================================================================================
    def stage_prepare(self):
        from core.services.devices import lifecycle
        from core.services.management import nmas_side, paths, selector

        record = {"capability_rows": self.copy_capability_evidence()}
        if self.device("R4") is None:
            result = lifecycle.adopt_existing("R4", role="router", actor=APPROVER)
            assert result.ok, result.codes
        nma = self.nma()
        if nma is None:
            result = paths.register_nmas_attachment(name="nmas-mgmt", host_interface="mgmt0", upstream_device="R4", source_address=NMAS_SRC,
                                                    network="192.168.200.0/24", upstream_interface="Vlan200", actor=OPERATOR)
            assert result.ok, result.codes
            nma = result.attachment
        if nma.approval_state != models.ManagementApproval.APPROVED:
            result = paths.approve_nmas_attachment(nma, actor=APPROVER)
            assert result.ok, result.codes
        observed = nmas_side.observe_and_record(self.nma(), actor=EXECUTOR)
        record["nma_observation"] = {"ok": observed.ok, "codes": getattr(observed, "codes", []), "state": self.nma().verification_state}
        assert self.nma().verification_state == models.AttachmentVerification.VERIFIED, record
        r4 = self.device("R4")
        path = models.ManagementPath.objects.filter(device=r4).exclude(approval_state=models.ManagementApproval.REVOKED).first()
        if path is None:
            result = paths.register_path(r4, path_type=models.ManagementPathType.ROUTED_VRF, endpoint_address=R4_MGMT, vrf="OOB",
                                         nmas_attachment_id=self.nma().pk, credential_source=models.ManagementCredentialSource.INVENTORY,
                                         expected_host_key=fingerprint_of(r4_host_key()), actor=OPERATOR, reason="R4 on NMAS's VLAN 200 attachment")
            assert result.ok, (result.codes, [b.get("details") for b in result.blockers])
            path = result.path
        if path.approval_state == models.ManagementApproval.PENDING:
            result = paths.approve_path(path, actor=APPROVER)
            assert result.ok, result.codes
        for _ in range(8):                      # a failed path recovers only after the policy's consecutive passes
            selector.evaluate(r4, actor="live harness")
            path.refresh_from_db()
            if path.health_state == models.ManagementPathHealth.HEALTHY:
                break
            time.sleep(16)
        record["r4_path"] = {"path": path.path_id, "health": path.health_state, "layer": path.last_layer_passed, "failure": path.last_failure_code}
        assert path.health_state == models.ManagementPathHealth.HEALTHY, record["r4_path"]
        for name in ("R6", "R7"):
            if not models.ManagedDevice.objects.filter(name=name).exists():
                result = lifecycle.register_device(name=name, platform=models.Platform.ARISTA_CEOS, role="router", actor=OPERATOR,
                                                   expected_serial=DEV[name]["serial"], expected_base_mac=DEV[name]["mac"])
                assert result.ok, result.codes
        self.ensure_network("R6")
        record["devices"] = {d.name: [d.device_id, d.lifecycle_state] for d in models.ManagedDevice.objects.order_by("id")}
        record["r4_addresses"] = fixture("sh", "r4", "ip -br addr; ip rule; ip route show table 251").stdout
        evidence("00-prepare.json", record)

    def ensure_network(self, name):
        from core.services.ztp import policy as ztp_policy

        spec = DEV[name]
        row = models.BootstrapNetwork.objects.filter(name=spec["net"]["name"]).first()
        if row is None:
            row, problems = ztp_policy.create_network(
                actor=APPROVER, **spec["net"], trusted_relays=[{"relay_address": spec["relay"], "upstream_device": spec["upstream"]}],
                relay_link_prefixes=[spec["link"]], management_vlan=251, management_vrf="MGMT", config_root=str(RUNTIME / "dhcp"),
                lease_file="", provider="ISC_DHCP", http_port=HTTP_PORT, vlan=None)
            assert not problems, problems
        return row

    # =========================================================================================================================
    def chain(self, name, *, label, inject=False):
        """The whole onboarding chain of ``name``; every sub-stage is resumable (it checks the database first)."""
        out = {"label": label}
        out["attachment"] = self.step_attachment(name)
        out["isolation"] = self.step_isolate(name)
        out["ztp"] = self.step_ztp(name)
        out["onboard"] = self.step_onboard(name)
        out["commission_refused"] = self.step_commission_until_assess(name)
        out["channel"] = self.step_channel(name, inject=inject)
        out["vrf_hostile_probe"] = self.vrf_hostile_probe(name)
        out["commission"] = self.step_commission(name)
        out["admission"] = self.step_admit(name)
        out["status"] = self.recovery_status(name)
        return out

    def step_attachment(self, name):
        from core.services.devices import attachments

        spec, device = DEV[name], self.device(name)
        row = self.attachment(device, spec["upstream"])
        out = {}
        if row is None:
            result = attachments.register_attachment(device, upstream_device=spec["upstream"], upstream_interface=spec["up_if"],
                                                     local_interface=spec["local"], purpose=models.AttachmentPurpose.PRODUCTION,
                                                     connectivity=models.AttachmentConnectivity.ROUTED, vlan=None, actor=OPERATOR)
            out["register"] = {"ok": result.ok, "codes": result.codes}
            assert result.ok, result.codes
            result = attachments.approve_attachment(device, result.attachment.pk, actor=APPROVER)
            assert result.ok, result.codes
            row = result.attachment
        out["attachment"] = str(row)
        return out

    def step_isolate(self, name):
        from core.services.isolation import service as isolation

        spec, device = DEV[name], self.device(name)
        out = {}
        policy = models.IsolationPolicy.objects.filter(device=device).order_by("-id").first()
        if policy is None:
            result = isolation.require(device, self.attachment(device, spec["upstream"]), network=self.ensure_network(name), actor=OPERATOR)
            assert result.ok, result.codes
            policy = result.policy
        if policy.state == models.IsolationState.VERIFIED:
            return {"resumed": isolation.status(policy)}
        self.serve()
        self.probe_port(name, True)
        protected = Protected()
        try:
            planned = isolation.plan(policy, actor=OPERATOR)
            out["plan"] = {"ok": planned.ok, "codes": planned.codes, "detail": planned.detail}
            assert planned.ok, (planned.codes, planned.detail)
            policy = planned.policy
            out["ops"] = isolation.ops_of(policy)
            checked = isolation.precheck(policy, actor=OPERATOR)
            assert checked.ok, checked.codes
            policy = models.IsolationPolicy.objects.get(pk=policy.pk)
            out["self_approval"] = isolation.approve(policy, actor=OPERATOR, confirmation=policy.plan_hash).codes
            approved = isolation.approve(policy, actor=APPROVER, confirmation=policy.plan_hash)
            assert approved.ok, approved.codes
            applied = isolation.apply(approved.policy, actor=EXECUTOR, confirmation=policy.plan_hash)
            out["apply"] = {"ok": applied.ok, "codes": applied.codes, "outcome": applied.detail.get("outcome")}
            assert applied.ok, (applied.codes, applied.detail.get("report", {}).get("failure"))
            verified = isolation.verify(applied.policy, actor=APPROVER, traffic=self.traffic(name))
            out["verify"] = {"ok": verified.ok, "codes": verified.codes, "flows": self.last_flows}
            assert verified.ok, (verified.codes, self.last_flows)
        finally:
            out["protected_flow"] = protected.stop()
            self.probe_port(name, False)
        out["upstream_enforced"] = (fixture("sh", "r4", "nft list ruleset").stdout if spec["upstream"] == "R4"
                                    else scrub(cli("r6", "show running-config section access-list")))
        out["status"] = isolation.status(models.IsolationPolicy.objects.get(pk=policy.pk))
        assert out["protected_flow"]["zero_loss"], out["protected_flow"]
        return out

    def step_ztp(self, name):
        from core.services.devices import authorization
        from core.services.ztp import discovery, policy as ztp_policy, relay_option82, workflow

        spec, device = DEV[name], self.device(name)
        network = self.ensure_network(name)
        out = {}
        session = models.ZtpSession.objects.filter(device=device).order_by("-id").first()
        Stage = models.ZtpSessionStage
        if session is not None and session.stage == Stage.BOOTSTRAPPED:
            return {"resumed": workflow.status(session)}
        if session is None:
            start = timezone.now() - timezone.timedelta(minutes=1)
            requested = authorization.request_authorization(device, attachment_id=self.attachment(device, spec["upstream"]).pk,
                                                            scope=["BOOTSTRAP_FETCH", "DHCP_DISCOVERY"], valid_from=start,
                                                            valid_until=start + timezone.timedelta(hours=3), max_uses=1, actor=OPERATOR,
                                                            reason=f"bootstrap of {name} (fixture)")
            assert requested.ok, requested.codes
            auth = authorization.approve(requested.authorization, actor=APPROVER, confirm_digest=requested.authorization.binding_digest).authorization
            if relay_option82.required_for(spec["upstream"]) and relay_option82.trusted_readback(spec["upstream"]) is None:
                refreshed = relay_option82.refresh(spec["upstream"], actor=OPERATOR)
                out["relay_readback_refresh"] = {"ok": refreshed.ok, "codes": refreshed.codes}
            opened = workflow.open_session(device, authorization=auth, network=network, actor=OPERATOR)
            out["open"] = {"ok": opened.ok, "codes": opened.codes}
            assert opened.ok, opened.codes
            session = opened.session
            _row, problems = ztp_policy.validate_policy(network, actor=OPERATOR)
            assert not problems, problems
            row, problems = ztp_policy.apply_policy(network, actor=EXECUTOR)
            out["dhcp_apply"] = {"state": row.state, "sha256": row.config_sha256, "problems": problems}
            assert not problems, problems
            out["dhcpd_conf"] = (RUNTIME / "dhcp" / "dhcpd.conf").read_text()
            self.probe_port(name, False)
            out["boot"] = fixture("boot", spec["node"], timeout=300).stdout.strip()
        self.serve()

        def delivered():
            discovery.ingest(network)
            fresh = workflow.get_session(session.session_id)
            return fresh if fresh.stage in (Stage.DELIVERED, Stage.MANAGEMENT_REACHED, Stage.MANAGEMENT_VERIFIED, Stage.BOOTSTRAPPED) else None

        session = wait_for(delivered, timeout=1500, step=10)
        assert session is not None, f"{name} did not complete native ZTP within 25 minutes"
        out["delivered"] = workflow.status(session)
        if session.stage == Stage.DELIVERED:
            wait_for(lambda: "username nmas-enroll" in cli(spec["node"], "show running-config section username"), timeout=600, step=5)
            contacted = wait_for(lambda: (lambda r: r if r.ok else None)(workflow.contact_management(workflow.get_session(session.session_id), actor=OPERATOR)),
                                 timeout=400, step=10)
            assert contacted is not None, "no management contact"
            session = workflow.get_session(session.session_id)
        if session.stage == Stage.MANAGEMENT_REACHED and not session.enrolled_host_key:
            console = fingerprint_of(fixture("hostkey", spec["node"]).stdout.strip())
            enrolled = workflow.enroll_host_key(session, fingerprint=console, actor=APPROVER, basis="fixture console host key")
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
        out["dhcpd_leases_tail"] = (RUNTIME / "dhcp" / "dhcpd.leases").read_text()[-2500:]
        out["relay_log_tail"] = fixture("sh", "r4", "tail -n 12 /tmp/dhcrelay.log").stdout if spec["upstream"] == "R4" else ""
        return out

    def step_onboard(self, name):
        from core.services.devices import lifecycle
        from core.services.isolation import service as isolation
        from core.services.management import bootstrap_credentials as B

        spec, device = DEV[name], self.device(name)
        out = {}
        policy = models.IsolationPolicy.objects.filter(device=device).order_by("-id").first()
        self.serve()
        if device.lifecycle_state == models.DeviceLifecycleState.BOOTSTRAPPED:
            verified = isolation.verify(policy, actor=APPROVER, traffic=self.traffic(name), with_device=True)
            out["verify_with_device"] = {"ok": verified.ok, "codes": verified.codes, "flows": self.last_flows}
            assert verified.ok, (verified.codes, self.last_flows)
            result = lifecycle.transition(device, models.DeviceLifecycleState.ISOLATED, actor=APPROVER)
            assert result.ok, result.codes
        device.refresh_from_db()
        if device.identity_state != models.IdentityVerificationState.VERIFIED:
            session = models.ZtpSession.objects.filter(device=device).order_by("-id").first()
            result = lifecycle.verify_identity(device, (session.verification or {}).get("observation"), actor=APPROVER)
            out["identity"] = {"ok": result.ok, "codes": result.codes}
            assert result.ok, result.codes
        device.refresh_from_db()
        out["identity_state"] = {"identity": device.identity_state, "serial_matches_expected": device.verified_serial == spec["serial"]}
        if not models.BootstrapCredentialTransition.objects.filter(device=device, state=models.BootstrapCredentialState.COMPLETE).exists():
            ref = f"runtime://device-credentials/rb-{name.lower()}-svc"
            self.store.initialize(ref, (RUNTIME / "keys" / "nmas-svc").read_text(), replace=True)
            public = (RUNTIME / "keys" / "nmas-svc.pub").read_text().strip()
            credential = models.DeviceCredential.objects.filter(device_name=name, username="nmas-svc").first() or models.DeviceCredential.objects.create(
                device_name=name, platform="arista_ceos", username="nmas-svc", account_kind=models.AccountKind.SERVICE,
                auth_method=models.DeviceAuthMethod.PUBLICKEY, ssh_key_ref=ref, ssh_public_key=" ".join(public.split()[:2]),
                ssh_public_key_fingerprint=fingerprint_of(public))
            planned = B.plan(device, replacement_credential_id=credential.pk, actor=OPERATOR, reason="retire the ZTP enrollment credential")
            assert planned.ok, planned.codes
            approved = B.approve(planned.transition, actor=APPROVER, digest=planned.transition.binding_digest)
            assert approved.ok, approved.codes
            result = B.execute(approved.transition, actor="nmas-automation (fixture)")
            transition = models.BootstrapCredentialTransition.objects.get(pk=approved.transition.pk)
            out["bcred"] = {"ok": result.ok, "codes": result.codes, "status": B.status(transition)}
            assert result.ok, (result.codes, transition.steps)
        out["accounts"] = [line.split()[1] for line in cli(spec["node"], "show running-config section username").splitlines()
                           if line.startswith("username ")]
        return out

    # -- commissioning ----------------------------------------------------------------------------------------------------------
    def intent(self, name, dev):
        rid = DEV[name]["rid"]
        uplink = dev.iface("Ethernet1")
        dev.address(uplink, DEV[name]["production"])          # THE re-address of the bootstrap interface
        loopback = dev.iface("Loopback0", kind="LOOPBACK")
        dev.address(loopback, f"{rid}/32")
        ospf = dev.ospf(router_id=rid, process_id=1)
        dev.bind("ospf", ospf, dev.current_iface(uplink["id"]), area="0.0.0.10")
        dev.bind("ospf", ospf, dev.current_iface(loopback["id"]), area="0.0.0.10", passive=True)
        if name == "R6":
            downstream = dev.iface("Ethernet2")
            dev.address(downstream, "10.254.96.1/29")
            secondary = dev.address(downstream, "10.254.99.1/29")            # R7's separate bootstrap subnet
            dev.set(f"interfaces.{downstream['id']}.addresses.{secondary['id']}.role", "SECONDARY")
            relay = dev.relay(downstream, SERVICE)
            # option 82 on the downstream relay: R7's discovery is trusted only through it (dhcp_relay_option82.relay_trust_problems)
            from core.services import service_policy_intent_service as spis

            spis.set_dhcp_relay_option82(revision=dev.refresh(), relay_id=relay["id"], enabled=True)
            dev.bind("ospf", ospf, dev.current_iface(downstream["id"]), area="0.0.0.10", passive=True)
            # R7's management transit (Ethernet2.251 in VRF MGMT) is NOT production intent: it is carried by R6's management
            # channel (MCH transit), applied in the same timed, approved session as R6's own channel -- so it comes back with R6.
        else:
            lan = dev.iface("Ethernet3")
            dev.address(lan, "10.254.10.1/24")
            dev.bind("ospf", ospf, dev.current_iface(lan["id"]), area="0.0.0.10", passive=True)

    def _provision_until_precheck(self, name, run):
        from core.services import provisioning_service as ps
        from core.tests.helpers import health as h
        from core.tests.helpers.provisioning import ProvDev

        sources, steps = self.sources(), []

        def step(stage, result):
            steps.append({"stage": stage, "ok": result.ok, "codes": getattr(result, "codes", [])})
            assert result.ok, (stage, result.codes, getattr(getattr(result, "event", None), "evidence", None))
            run.refresh_from_db()

        S = models.ProvisioningStatus
        if run.status == S.IDENTIFIED:
            step("bootstrap", ps.classify_bootstrap(run, actor=OPERATOR))
        if run.status == S.BOOTSTRAP_CLASSIFIED:
            step("capability", ps.resolve_capabilities(run, actor=OPERATOR))
        if run.status == S.CAPABILITY_RESOLVED:
            step("ipam", ps.plan_ipam(run, actor=OPERATOR, gateway=self.gateway()))
            self.save_gateway()
        if run.status == S.IPAM_PLANNED:
            step("candidate", ps.generate_candidate(run, actor=OPERATOR))
        if run.status == S.CANDIDATE_READY:
            dev = ProvDev(run.change, run.device_name)
            if not any((dev.refresh().sections or {}).values()):
                self.intent(name, dev)
            step("validate", ps.record_validation(run, actor=OPERATOR, sources=sources))
        if run.status == S.VALIDATED:
            step("plan", ps.build_plan(run, actor=OPERATOR, sources=sources))
        if run.status == S.PLANNED:
            now = timezone.now()
            step("precheck", ps.run_precheck(run, actor=OPERATOR, sources=sources, snapshot=h.snapshot(now=now), now=now,
                                             dhcp_state=self.dhcp_state()))
        return steps

    @staticmethod
    def _recover_failed_configuration(name, row):
        """A commissioning configuration run that FAILED (postcheck failure, compensation reported incomplete): the governed
        restart recovery -- CONFIGURING is re-derived from the run's recorded outcome, then the record is closed only on PROOF
        (fresh read over the commissioning transport, digest == the run's pre-execution digest) that the device is back to the
        state the run found.  -> None once ABORTED (a fresh commissioning opens), else the record."""
        from core.services.commissioning import service as commissioning

        run = models.ProvisioningRun.objects.get(pk=row.provisioning_run_id)
        if not run.is_terminal or run.status == models.ProvisioningStatus.POSTCHECKED:
            return row
        execution = run.change.execution_runs.order_by("-id").first() if run.change_id else None
        out = {"record": row.commissioning_id, "run": {"status": run.status, "failure": run.failure},
               "execution": {"outcome": getattr(execution, "outcome", ""), "summary": getattr(execution, "summary", {})},
               "transport": Harness.transport_check(name), "steps": []}
        for _ in range(3):
            result = commissioning.reconcile(models.CommissioningRecord.objects.get(pk=row.pk), actor=APPROVER)
            state = models.CommissioningRecord.objects.get(pk=row.pk).state
            out["steps"].append({"ok": result.ok, "codes": result.codes, "state": state, "detail": getattr(result, "detail", {})})
            if state == models.CommissioningState.ABORTED:
                break
        out["device_lifecycle"] = Harness.device(name).lifecycle_state
        out["running_after"] = scrub(cli(DEV[name]["node"], "show running-config"))
        evidence(f"1x-{name.lower()}-commissioning-failure-recovered.json", out)
        assert out["steps"][-1]["state"] == models.CommissioningState.ABORTED, out["steps"]
        return None

    @staticmethod
    def _retract_fixture_defect_evidence(device):
        """FIXTURE ONLY (never a product behaviour).  A commissioning run of this fixture that failed because of a defect of the
        fixture's own candidate (here: R6's bootstrap subnet declared without its SECONDARY role, so EOS replaced the primary)
        recorded FAILED capability evidence for cEOS features that are not at fault.  Those rows -- and only rows that name the
        failed execution -- are removed from the fixture's COPY of the capability authority, and recorded (precedent: Phase 5/6
        fixture, ``43-fixture-capability-evidence-removed.json``)."""
        removed = []
        for record in models.CommissioningRecord.objects.filter(device__name=device.name, state=models.CommissioningState.ABORTED):
            run = models.ProvisioningRun.objects.get(pk=record.provisioning_run_id)
            execution = str((run.failure or {}).get("execution_run_id") or "")
            if not execution:
                continue
            rows = models.CapabilityEvidence.objects.filter(detail__contains=execution, recorded_by__in=(OPERATOR, APPROVER, EXECUTOR))
            for row in rows:
                removed.append({"id": row.pk, "platform": row.platform, "feature": row.feature, "axis": row.axis, "status": row.status,
                                "evidence_ref": row.evidence_ref, "recorded_at": row.recorded_at, "execution": execution,
                                "commissioning": record.commissioning_id})
            rows.delete()
        if removed:
            evidence(f"1y-{device.name.lower()}-fixture-capability-evidence-removed.json",
                     {"reason": "fixture candidate defect (secondary address role), fixed in the harness", "removed": removed})
        return removed

    @staticmethod
    def _superseded_intent(row) -> bool:
        """An earlier fixture candidate that still carried the management VRF as production intent (capability-unsupported)."""
        run = models.ProvisioningRun.objects.get(pk=row.provisioning_run_id)
        intent = run.change.device_intents.filter(device_name=run.device_name).first() if run.change_id else None
        revision = intent.latest_revision() if intent else None
        return bool(revision and ((revision.sections or {}).get("management") or {}).get("vrfs"))

    def step_commission_until_assess(self, name):
        """Commissioning up to readiness: with the device still reached ONLY on its bootstrap address, a candidate that re-addresses
        that interface is refused (COMMISSIONING_TRANSPORT_READDRESS)."""
        from core.services.commissioning import service as commissioning

        device = self.device(name)
        out = {}
        row = models.CommissioningRecord.objects.filter(device=device).order_by("-id").first()
        if row is not None and row.state in (models.CommissioningState.CONFIGURING, models.CommissioningState.UNCERTAIN):
            row = self._recover_failed_configuration(name, row)
            device.refresh_from_db()
        if row is not None and row.state == models.CommissioningState.OPEN and self._superseded_intent(row):
            aborted = commissioning.abort(row, actor=OPERATOR, reason="candidate superseded: management transit moved to the channel")
            out["aborted_superseded"] = {"ok": aborted.ok, "codes": aborted.codes, "record": row.commissioning_id}
            assert aborted.ok, aborted.codes
            row = None
        if row is not None and row.state in (models.CommissioningState.ABORTED,):
            row = None
        self._retract_fixture_defect_evidence(device)
        from core.services.provisioning import lifecycle as plifecycle

        for cancelled in models.ProvisioningRun.objects.filter(device_name=name, status=models.ProvisioningStatus.CANCELLED):
            held = [item for item in (cancelled.netbox or {}).get("created") or [] if int(item.get("id", 0)) in self.gateway().objects]
            if held:                      # a release that could not reach NetBox earlier: the governed reconcile, again
                out.setdefault("reconciled", []).append({"run": cancelled.prov_id, "report": plifecycle.reconcile(cancelled)})
        if row is None:
            opened = commissioning.open_commissioning(device, actor=OPERATOR)
            out["open"] = {"ok": opened.ok, "codes": opened.codes}
            assert opened.ok, opened.codes
            row = opened.record
        run = models.ProvisioningRun.objects.get(pk=row.provisioning_run_id)
        out["provisioning_steps"] = self._provision_until_precheck(name, run)
        out["netbox"] = {"device_id": (run.netbox or {}).get("device_id"), "reuse": ((run.netbox or {}).get("plan") or {}).get("reuse"),
                         "created": (run.netbox or {}).get("created")}
        out["configlets"] = [{"cfg_id": c.cfg_id, "lines": c.rendered_config.splitlines()} for c in run.plan.configlets.order_by("sequence")]
        row = models.CommissioningRecord.objects.get(pk=row.pk)
        if row.state == models.CommissioningState.OPEN and not models.ManagementChannel.objects.filter(
                device=device, state=models.ManagementChannelState.COMPLETE).exists():
            assessed = commissioning.assess(row, actor=OPERATOR)
            out["assess_before_channel"] = {"ok": assessed.ok, "codes": assessed.codes,
                                            "transport_row": [r for r in (assessed.record.readiness or {}).get("checks", [])
                                                              if r.get("check") == "transport_survives_candidate"]}
            assert not assessed.ok and "COMMISSIONING_TRANSPORT_READDRESS" in assessed.codes, out["assess_before_channel"]
        return out

    @staticmethod
    def vrf_hostile_probe(name) -> dict:
        """The still-untrusted device (not admitted), from INSIDE its management VRF, tries a non-SSH service of the NMAS host
        (tcp/9999, nothing listens): reaching NMAS returns a reset at once (rc 1); filtered by the upstream's isolation of the
        management child, the attempt times out (rc 124).  The device's own channel is NMAS SSH only."""
        node = DEV[name]["node"]
        probe = subprocess.run(["docker", "exec", f"{P}-{node}", "bash", "-c",          # noqa: S603,S607 - fixture container
                                f"ip netns exec ns-MGMT timeout 4 bash -c '</dev/tcp/{NMAS_SRC}/9999' 2>/dev/null; echo $?"],
                               capture_output=True, text=True, check=False)
        rc = (probe.stdout or "").strip().splitlines()[-1:] or ["?"]
        out = {"flow": f"{name} VRF MGMT -> {NMAS_SRC} tcp/9999", "rc": rc[0], "blocked": rc[0] == "124",
               "admission": Harness.device(name).admission_state}
        assert out["blocked"], out
        return out

    def step_channel(self, name, *, inject=False):
        from core.services.management import channel as mch

        spec, device = DEV[name], self.device(name)
        out = {}
        done = models.ManagementChannel.objects.filter(device=device, state=models.ManagementChannelState.COMPLETE).first()
        if done is not None:
            return {"resumed": mch.status(done)}
        attachment = self.attachment(device, spec["upstream"])

        def planned():
            result = mch.plan(device, attachment_id=attachment.pk, nmas_attachment_id=self.nma().pk, vrf="MGMT", vlan=251,
                              address=spec["mch"]["address"], gateway=spec["mch"]["gateway"], nmas_sources=[NMAS_SRC], actor=OPERATOR,
                              reason=f"{name} management channel (fixture)", transit=spec.get("transit", ()))
            assert result.ok, (result.codes, [b.get("details") for b in result.blockers])
            row = result.channel
            assert mch.approve(row, actor=OPERATOR, confirmation=row.binding_digest).codes == ["MCH_SELF_APPROVAL"]
            approved = mch.approve(row, actor=APPROVER, confirmation=row.binding_digest)
            assert approved.ok, approved.codes
            return approved.channel

        protected = Protected()
        try:
            if inject and not models.ManagementChannel.objects.filter(device=device).exists():
                # (1) NMAS is lost right after the timed commit: the DEVICE restores itself when the commit timer expires
                row = planned()

                class Lost(Exception):
                    pass

                with mock.patch.object(mch, "COMMIT_TIMER", "00:02:00"), mock.patch.object(mch, "_register_path", side_effect=Lost()):
                    try:
                        mch.execute(row, actor=EXECUTOR)
                    except Lost:
                        pass
                row.refresh_from_db()
                lost = {"state_after_loss": row.state, "device_has_channel": "Ethernet1.251" in cli(spec["node"], "show running-config section Ethernet1.251"),
                        "sessions": cli(spec["node"], "show configuration sessions")}
                time.sleep(170)
                reconciled = mch.reconcile(row, actor=APPROVER)
                lost.update({"reconcile": {"ok": reconciled.ok, "codes": reconciled.codes, "status": mch.status(reconciled.channel)},
                             "device_has_channel_after_timer": "Ethernet1.251" in cli(spec["node"], "show running-config section Ethernet1.251")})
                out["injected_nmas_loss_device_timer_rollback"] = lost
                assert reconciled.channel.state == models.ManagementChannelState.ROLLED_BACK, lost
                # (2) the routing boundary breaks (R4's VRF steering rule removed): the path never becomes HEALTHY -> automatic abort
                fixture("r4-mgmt-rule", "absent")
                try:
                    row = planned()
                    failed = mch.execute(row, actor=EXECUTOR)
                finally:
                    fixture("r4-mgmt-rule", "present")
                status = mch.status(failed.channel)
                out["injected_path_failure_auto_rollback"] = {
                    "ok": failed.ok, "codes": failed.codes, "status": status,
                    "device_has_channel": "Ethernet1.251" in cli(spec["node"], "show running-config section Ethernet1.251"),
                    "bootstrap_transport_still_works": self.transport_check(name)}
                assert failed.channel.state == models.ManagementChannelState.ROLLED_BACK, status
            row = planned()
            result = mch.execute(row, actor=EXECUTOR)
            out["execute"] = {"ok": result.ok, "codes": result.codes, "status": mch.status(result.channel)}
            assert result.ok and result.channel.state == models.ManagementChannelState.COMPLETE, out["execute"]
        finally:
            out["protected_flow"] = protected.stop()
        out["transport"] = self.transport_check(name)
        out["device_channel_config"] = scrub(cli(spec["node"], "show running-config section Ethernet1.251"))
        assert out["protected_flow"]["zero_loss"], out["protected_flow"]
        return out

    @staticmethod
    def transport_check(name) -> dict:
        from core.services.commissioning import transport

        device = Harness.device(name)
        endpoint = transport.endpoint(device)
        return {"via": endpoint.get("via"), "address": endpoint.get("address"), "problems": transport.problems(device, purpose="READ")}

    def step_commission(self, name):
        from core.services import execution_service as es
        from core.services.commissioning import service as commissioning
        from core.services.provisioning import lifecycle as plifecycle
        from core.tests.helpers import execution as ex

        spec, device = DEV[name], self.device(name)
        out = {}
        row = models.CommissioningRecord.objects.filter(device=device).order_by("-id").first()
        run = models.ProvisioningRun.objects.get(pk=row.provisioning_run_id)
        if row.state == models.CommissioningState.OPEN:
            assessed = commissioning.assess(row, actor=OPERATOR)
            out["assess"] = {"ok": assessed.ok, "codes": assessed.codes, "transport": (assessed.record.readiness or {}).get("transport")}
            if assessed.codes == ["COMMISSIONING_MANAGEMENT_STALE"]:
                # the run opened before the management channel (to prove the readdress refusal) is bound to the bootstrap lease:
                # readiness refuses it; the governed remedy is abort + a new commissioning bound to the channel address
                out["stale_binding"] = {"refused": [r for r in (assessed.record.readiness or {}).get("checks", [])
                                                    if r.get("check") == "management_binding_current"]}
                aborted = commissioning.abort(assessed.record, actor=OPERATOR, reason="management binding stale: the channel manages the device")
                out["stale_binding"]["abort"] = {"ok": aborted.ok, "codes": aborted.codes}
                assert aborted.ok, aborted.codes
                out["stale_binding"]["reopened"] = self.step_commission_until_assess(name)
                return {**out, **self.step_commission(name)}
            assert assessed.ok, (assessed.codes, assessed.record.readiness)
            row = assessed.record
        if row.state == models.CommissioningState.READY:
            approved = commissioning.approve(row, actor=APPROVER, confirmation=row.evidence_digest, comment="fixture")
            assert approved.ok, approved.codes
        run.refresh_from_db()
        if run.status == models.ProvisioningStatus.APPROVED:
            protected = Protected()
            try:
                with mock.patch.object(plifecycle, "GATEWAY_FACTORY", self.gateway):
                    result = es.execute_change(run.change, actor=APPROVER, sources=self.sources(), notifier=ex.Notifications(),
                                               confirm_mode=run.change.execution_mode)
            finally:
                out["protected_flow"] = protected.stop()
            self.save_gateway()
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
        out["uplink_now"] = scrub(cli(spec["node"], "show running-config section Ethernet1"))
        out["commissioning"] = commissioning.status(models.CommissioningRecord.objects.get(pk=row.pk))
        return out

    def step_admit(self, name):
        from core.services.commissioning import admission

        spec, device = DEV[name], self.device(name)
        out = {}
        if device.admission_state == models.ProductionAdmissionState.ADMITTED:
            return {"resumed": device.admission_state}
        row = models.CommissioningRecord.objects.filter(device=device).order_by("-id").first()
        expectations = {"routing": "OSPF", "ospf_neighbors": [spec["rid"]], "routes_v4": [f"{spec['rid']}/32"], "reachable": [spec["rid"]]}
        protected = Protected()
        try:
            planned = admission.plan(row, actor=OPERATOR, expectations=expectations)
            assert planned.ok, planned.codes
            checked = admission.precheck(planned.admission, actor=OPERATOR)
            assert checked.ok, checked.codes
            approved = admission.approve(checked.admission, actor=APPROVER, confirmation=checked.admission.evidence_digest)
            assert approved.ok, approved.codes
            executed = admission.execute(approved.admission, actor=EXECUTOR, gateway=self.gateway())
            self.save_gateway()
            out["execute"] = {"ok": executed.ok, "codes": executed.codes,
                              "status": admission.status(models.ProductionAdmission.objects.get(pk=approved.admission.pk))}
            assert executed.ok, out["execute"]
        finally:
            out["protected_flow"] = protected.stop()
        device.refresh_from_db()
        out["device"] = {"lifecycle": device.lifecycle_state, "admission": device.admission_state}
        out["prod_to_loopback"] = ping([str(FX / "fixture.sh"), "ns", "prod"], spec["rid"])
        if name == "R7":
            out["prod_to_h5"] = ping([str(FX / "fixture.sh"), "ns", "prod"], H5)
        out["r4_routes"] = fixture("sh", "r4", "vtysh -c 'show ip route ospf'").stdout
        assert out["protected_flow"]["zero_loss"], out["protected_flow"]
        return out

    @staticmethod
    def recovery_status(name):
        from core.services.commissioning import recovery

        return recovery.chain(name)

    # =========================================================================================================================
    def stage_onboard_r6(self):
        evidence("10-onboard-r6.json", self.chain("R6", label="first onboarding of R6"))

    def stage_onboard_r7(self):
        self.ensure_network("R7")
        evidence("20-onboard-r7.json", self.chain("R7", label="first onboarding of R7 behind R6"))

    # -- decommission -----------------------------------------------------------------------------------------------------------
    def runtime(self):
        from core.services.decommission import observe, runtime as druntime, service
        from core.services.execution.executors.ceos import CeosExecutor

        readers = {}

        def reader(router):
            def read(command):
                executor = readers.get(router)
                if executor is None:
                    executor = CeosExecutor({"name": router, "platform": "ceos"})
                    executor.connect()
                    readers[router] = executor
                return executor.show(command)
            return read

        # The production relation the pair carries: R7's LAN host h5 <-> prod behind R4 (R7 > R6 > R4).  Quiescent in the fixture;
        # the protected flow prod <-> prot does not pass R6/R7 and is measured separately (zero loss).  IPv6: link-local labels only.
        addresses = {"h5": {"IPV4": H5, "IPV6": "fe80::5"}, "prod": {"IPV4": PROD, "IPV6": "fe80::94"}}
        specs = observe.flow_specs(workload="h5-prod", sender="h5", receiver="prod", sender_gateway="R7", receiver_gateway="R4",
                                   addresses=addresses)
        hosts = {"h5": relation_counters("h5", PROD), "prod": relation_counters("prod", H5)}
        observer = observe.LiveObserver(routers={n: reader(n) for n in ("R6", "R7") if self.device(n)}, hosts=hosts, flows=specs,
                                        window_seconds=8.0)
        return service.Runtime(executor_factory=CeosExecutor, observer=observer, management_addresses=druntime.management_addresses,
                               probe_factory=None, settle_seconds=4.0, move_timeout_seconds=60.0, soak_seconds=6.0)

    def decommission(self, name):
        from core.services.decommission import service

        device = self.device(name)
        if device is None:
            last = models.DecommissionRecord.objects.filter(device__name=name).order_by("-id").first()
            return {"resumed": "already decommissioned", "record": None if last is None else
                    {"id": last.pk, "state": last.state, "mode": last.readiness_mode, "plan_hash": last.plan_hash,
                     "device": {"id": last.device_id, "lifecycle_state": last.device.lifecycle_state}}}
        out = {}
        protected = Protected()
        try:
            requested = service.request(device, actor=OPERATOR, reason=f"fixture decommission of {name}")
            record = requested.record or device.decommissions.filter(state__in=tuple(models.DECOMMISSION_OPEN)).first()
            runtime = self.runtime()
            evaluated = service.evaluate(record, actor=OPERATOR, runtime=runtime)
            record.refresh_from_db()
            out["evaluate"] = {"ok": evaluated.ok, "codes": evaluated.codes, "state": record.state, "mode": record.readiness_mode,
                               "blockers": record.blockers}
            assert evaluated.ok, out["evaluate"]
            approved = service.approve(record, actor=APPROVER, confirmation=record.plan_hash)
            assert approved.ok, approved.codes
            executed = service.execute(record, actor=APPROVER, confirmation=record.plan_hash, runtime=runtime)
            record.refresh_from_db()
            out["execute"] = {"ok": executed.ok, "codes": executed.codes, "outcome": executed.detail.get("outcome"), "state": record.state}
            assert executed.ok, out["execute"]
        finally:
            out["protected_flow"] = protected.stop()
        out["device"] = models.ManagedDevice.objects.filter(name=name).order_by("-id").values("id", "name", "lifecycle_state").first()
        assert out["protected_flow"]["zero_loss"], out["protected_flow"]
        return out

    def stage_decommission_r7(self):
        evidence("30-decommission-r7.json", self.decommission("R7"))

    def stage_decommission_r6(self):
        evidence("31-decommission-r6.json", self.decommission("R6"))

    def stage_reset(self):
        out = {}
        protected = Protected()
        try:
            for name in ("R7", "R6"):
                node = DEV[name]["node"]
                before = scrub(cli(node, "show running-config"))
                fixture("wipe", node)
                out[name] = {"running_before_lines": len(before.splitlines()), "flash_after": sorted(p.name for p in (RUNTIME / f"{node}-flash").glob("*"))
                             if (RUNTIME / f"{node}-flash").exists() else []}
            # routing converges before anything is re-isolated: R4 keeps the erased R6's OSPF routes via eth4 until the dead
            # interval expires, and isolation (correctly) refuses a port routes still leave through (ISOLATION_PORT_SHARED)
            started = time.monotonic()

            def learned_via_eth4():
                done = subprocess.run(["docker", "exec", f"{P}-r4", "ip", "-j", "route", "show", "dev", "eth4"],  # noqa: S603,S607
                                      capture_output=True, text=True, check=False)
                return [r["dst"] for r in json.loads(done.stdout or "[]") if r.get("protocol") != "kernel"]
            converged = wait_for(lambda: not learned_via_eth4(), timeout=180, step=3)
            out["routing_converged"] = {"upstream": "R4:eth4", "learned_routes_left": learned_via_eth4(),
                                        "seconds": round(time.monotonic() - started, 1)}
            assert converged, out["routing_converged"]
        finally:
            out["protected_flow"] = protected.stop()
        out["records"] = {d.device_id: [d.name, d.lifecycle_state] for d in models.ManagedDevice.objects.order_by("id")}
        out["recovery_status"] = {name: self.recovery_status(name) for name in ("R6", "R7")}
        evidence("40-factory-reset.json", out)

    # -- re-bootstrap ----------------------------------------------------------------------------------------------------------
    def rebootstrap(self, name, *, inject):
        from core.services.devices import lifecycle

        out = {}
        if self.device(name) is None:
            predecessor = models.ManagedDevice.objects.filter(name=name, lifecycle_state=models.DeviceLifecycleState.DECOMMISSIONED).order_by("-pk").first()
            result = lifecycle.register_rebootstrap(predecessor, actor=OPERATOR, reason="factory reset: re-bootstrap (fixture)")
            out["register"] = {"ok": result.ok, "codes": result.codes, "device": getattr(result.device, "device_id", ""),
                               "predecessor": predecessor.device_id}
            assert result.ok, result.codes
        out["chain"] = self.chain(name, label=f"re-bootstrap of {name} after decommission + factory reset", inject=inject)
        new = self.device(name)
        out["lineage"] = [(d.device_id, d.origin, d.lifecycle_state) for d in models.ManagedDevice.objects.filter(name=name).order_by("id")]
        out["identity_kept"] = {"expected_serial": new.expected_serial, "verified_serial": new.verified_serial,
                                "predecessor_verified_serial": new.predecessor.verified_serial if new.predecessor else None}
        return out

    def stage_rebootstrap_r6(self):
        evidence("50-rebootstrap-r6.json", self.rebootstrap("R6", inject=True))

    def stage_rebootstrap_r7(self):
        evidence("60-rebootstrap-r7.json", self.rebootstrap("R7", inject=False))

    def stage_probe_r4(self):
        """Diagnostic: read R4 through the production FRR isolation executor (management.linux_ssh) and print the outcome."""
        from core.services.execution.executors.frr_isolation import FrrIsolationExecutor

        from core.services.management import linux_ssh

        from core.services import nsot_live

        meta = nsot_live.get_live_target_metadata("R4", purpose="WRITE") or {}
        print({k: v for k, v in meta.items() if k in ("address", "platform", "management")})
        try:
            found = linux_ssh.target("R4")
            print({k: v for k, v in found.items() if k != "ssh_key_ref"})
            linux_ssh.connect_found(found, timeout=10).close()
            print("direct session OK")
        except Exception as exc:  # noqa: BLE001 - diagnostic  # pylint: disable=broad-exception-caught
            print("direct:", type(exc).__name__, getattr(exc, "code", ""), repr(exc.__cause__)[:300])
        try:
            executor = FrrIsolationExecutor({"name": "R4", "platform": "linux"})
            executor.connect()
            snap = executor.snapshot((NMAS_SRC,))
            print({k: (v if k in ("route_get", "kernel") else type(v).__name__) for k, v in snap.items()})
        except Exception as exc:  # noqa: BLE001 - diagnostic  # pylint: disable=broad-exception-caught
            print("R4 unreadable:", type(exc).__name__, getattr(exc, "code", ""), getattr(exc, "detail", ""), str(exc)[:300])

    def stage_report(self):
        rows = {}
        for device in models.ManagedDevice.objects.order_by("id"):
            rows[device.device_id] = {"name": device.name, "origin": device.origin, "lifecycle": device.lifecycle_state,
                                      "admission": device.admission_state, "predecessor": device.predecessor.device_id if device.predecessor else None,
                                      "events": list(device.lifecycle_events.order_by("id").values_list("action", "outcome"))}
        index = {"devices": rows, "recovery": {n: self.recovery_status(n) for n in ("R6", "R7")},
                 "channels": [{"id": c.channel_id, "device": c.device.device_id, "state": c.state} for c in models.ManagementChannel.objects.order_by("id")],
                 "paths": [{"id": p.path_id, "device": p.device.device_id, "type": p.path_type, "approval": p.approval_state, "health": p.health_state}
                           for p in models.ManagementPath.objects.order_by("id")],
                 "evidence": sorted(p.name for p in EVIDENCE.glob("*.json"))}
        evidence("99-index.json", index)


def main():
    stages = (os.environ.get("NMAS_RB_LIVE_STAGES") or "").split()
    harness = Harness()
    for stage in stages:
        print(f"=== {stage}", flush=True)
        try:
            getattr(harness, "stage_" + stage.replace("-", "_"))()
        finally:
            harness.save_gateway()
    if harness.http is not None:
        harness.http.shutdown()
