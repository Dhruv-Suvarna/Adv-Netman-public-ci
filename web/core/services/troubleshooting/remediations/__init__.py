"""The NMAS remediation-script library: which pre-existing script fixes which identified issue.

* ``SCRIPTS``  -- every registered script by id (``base.RemediationScript``).
* ``COVERAGE`` -- EVERY finding id a runbook can raise -> a script id, or a ``Manual`` disposition with its reason.  A runbook
  finding missing here fails CI (``core.tests.test_troubleshooting_remediation_library``), so identification and remediation
  cannot drift apart.

Remediation for a covered finding is produced by NMAS from the script (``proposals.propose_scripted``), never authored by the
investigating agent.  For an uncovered case the agent's job is a repository change: append the identification test to the runbook
and add or extend the script here (docs/troubleshooting/remediation-library.md).
"""

from __future__ import annotations

from .base import EXPECTED, EXTERNAL, JUDGEMENT, NOT_SCRIPTED, PHYSICAL, SYMPTOM, Manual, RemediationScript
from .interface_admin_enable import SCRIPT as _IFACE_ADMIN_ENABLE
from .interface_mtu_default import SCRIPT as _IFACE_MTU_DEFAULT

SCRIPTS: dict[str, RemediationScript] = {s.id: s for s in (_IFACE_ADMIN_ENABLE, _IFACE_MTU_DEFAULT)}


def _m(kind: str, reason: str) -> Manual:
    return Manual(kind, reason)


COVERAGE: dict[str, str | Manual] = {
    # ---- scripted ---------------------------------------------------------------------------------------------------------
    "F-admin-state": _IFACE_ADMIN_ENABLE.id,
    "F-mtu": _IFACE_MTU_DEFAULT.id,
    # ---- expected behaviour ---------------------------------------------------------------------------------------------------
    "F-planned": _m(EXPECTED, "planned administrative/maintenance transitions: observe until the work ends; never revert it"),
    "F-maintenance": _m(EXPECTED, "intentional maintenance or drain explains the disruption"),
    # ---- symptoms (fix the cause the runbook identifies) ---------------------------------------------------------------------
    "F-flow-loss": _m(SYMPTOM, "measured flow loss is the impact; remediate the causal finding"),
    "F-svc-impact": _m(SYMPTOM, "failing service handshake is the impact; remediate the causal finding"),
    "F-trace-break": _m(SYMPTOM, "where the path breaks localises the fault; the cause is a separate finding"),
    "F-size-dependent": _m(SYMPTOM, "size-dependent loss is the MTU signature; the MTU findings carry the cause"),
    "F-diag-unexplained": _m(SYMPTOM, "diagnostic protocol failure without service impact or recorded intent"),
    "F-storm": _m(SYMPTOM, "MAC flapping / broadcast storm is the loop symptom; F-loop / F-bpdu-filter carry the cause"),
    "F-reject": _m(SYMPTOM, "the device's rejection reason points at the parameter finding that must be fixed"),
    "F-tcn": _m(SYMPTOM, "topology-change storm follows a flapping edge port or link; fix that cause"),
    # ---- physical ---------------------------------------------------------------------------------------------------------------
    "F-phy": _m(PHYSICAL, "optics/PHY degradation needs physical inspection or replacement"),
    "F-optics": _m(PHYSICAL, "replace or clean the transceiver/cable (field work)"),
    "F-medium": _m(PHYSICAL, "swap optic/cable one end at a time (field work)"),
    "F-crc": _m(PHYSICAL, "CRC bursts with link drops point at the medium; inspect it"),
    "F-cabling": _m(PHYSICAL, "observed cabling differs from NetBox: re-cable or correct NetBox after a site check"),
    "F-cabling-loop": _m(PHYSICAL, "unrecorded cable creates an L2 path: remove it on site or record it"),
    "F-l1-signature": _m(PHYSICAL, "framing/signal errors above baseline need physical-layer inspection"),
    "F-transceiver": _m(PHYSICAL, "incompatible/unsupported transceiver must be replaced"),
    "F-dom": _m(PHYSICAL, "optical levels outside thresholds: clean/replace optic or patch"),
    "F-reach": _m(PHYSICAL, "cable longer than the optic supports: change optic or route"),
    "F-cable-class": _m(PHYSICAL, "cable category too low for the speed: replace the cable"),
    "F-fec-uncorrected": _m(PHYSICAL, "uncorrectable FEC errors on a matching configuration: medium or optic fault"),
    "F-direction": _m(PHYSICAL, "one-directional fault in a transmit path: optic/fibre strand"),
    "F-bidir": _m(PHYSICAL, "two-directional errors: shared medium fault"),
    "F-platform-alarm": _m(PHYSICAL, "platform/driver/power/thermal alarm needs hardware or vendor action"),
    # ---- outside NMAS-managed network devices ------------------------------------------------------------------------------------
    "F-src-nic": _m(EXTERNAL, "end-host NIC state is outside NMAS-managed devices"),
    "F-addr": _m(EXTERNAL, "host addressing/VRF is end-host configuration"),
    "F-dhcp": _m(EXTERNAL, "DHCP/RA service fault: the provisioning server is managed outside the network change engine"),
    "F-dns": _m(EXTERNAL, "name resolution is served by DNS infrastructure outside the network change engine"),
    "F-client-dns": _m(EXTERNAL, "client resolver configuration is end-host configuration"),
    "F-dns-transport": _m(EXTERNAL, "DNS server reachability on 53: fix the server or a separately identified network finding"),
    "F-resolver-refused": _m(EXTERNAL, "resolver policy/backend failure is DNS server configuration"),
    "F-resolver-nonsuccess": _m(EXTERNAL, "unexpected resolver response code is DNS server behaviour"),
    "F-resolver-unexpected-answer": _m(EXTERNAL, "intended-absent name resolving is DNS data"),
    "F-resolver-negative": _m(EXTERNAL, "NXDOMAIN/NODATA for an intended name is DNS data"),
    "F-resolver-stale": _m(EXTERNAL, "recursive answer differs from intent: DNS data or cache"),
    "F-auth-inconsistent": _m(EXTERNAL, "authoritative servers disagree: zone data/transfer"),
    "F-zone-propagation": _m(EXTERNAL, "zone transfer/propagation to secondaries"),
    "F-lame-delegation": _m(EXTERNAL, "delegation is held by the parent zone/registrar"),
    "F-cache-ttl": _m(EXTERNAL, "stale cached answer: wait for TTL or flush on the resolver"),
    "F-record": _m(EXTERNAL, "A/AAAA/CNAME/PTR records are DNS data"),
    "F-split-horizon": _m(EXTERNAL, "split-horizon view selection is DNS server configuration"),
    "F-dnssec": _m(EXTERNAL, "DNSSEC signing/trust anchors are DNS infrastructure"),
    "F-time": _m(EXTERNAL, "time synchronisation (NTP) on the affected system"),
    "F-dns-change": _m(EXTERNAL, "unapproved DNS change: revert or approve through DNS change control"),
    # ---- human judgement ---------------------------------------------------------------------------------------------------------
    "F-unapproved-change": _m(JUDGEMENT, "decide whether to revert or approve the unrecorded change; reverting blindly may undo intended work"),
    "F-flap": _m(JUDGEMENT, "a flapping link has a physical, peer or software cause: never bounce or shut it automatically"),
    "F-onesided": _m(JUDGEMENT, "local port/optic or local software: discriminate before acting"),
    "F-lacp": _m(JUDGEMENT, "LACP member churn: identify the failing member/peer first"),
    "F-system": _m(JUDGEMENT, "system-level event (reload, process restart) coincides: investigate the platform"),
    "F-loop": _m(JUDGEMENT, "live L2 loop: containment (which port to block) is a human decision"),
    "F-root": _m(JUDGEMENT, "root priority change must never be made during an active loop"),
    "F-lacp-loop": _m(JUDGEMENT, "LACP inconsistency: which side to correct needs inspection"),
    "F-evpn-dup": _m(JUDGEMENT, "duplicate MAC in the overlay: locate the attachment; never enable STP in the overlay"),
    "F-macflap": _m(JUDGEMENT, "MAC moves indicate a loop or duplicate MAC: locate the source"),
    "F-stp": _m(JUDGEMENT, "spanning-tree instability: RB04 identifies the specific cause"),
    "F-arp": _m(JUDGEMENT, "next-hop resolution failure or duplicate address: locate the conflicting host"),
    "F-fhrp": _m(JUDGEMENT, "FHRP split-brain: decide the forwarder; check the peer link first"),
    "F-adjacency": _m(JUDGEMENT, "adjacency down: RB03 identifies the parameter to fix"),
    "F-rib": _m(JUDGEMENT, "RIB divergence: correct the routing source (protocol/intent), not the table"),
    "F-fib": _m(JUDGEMENT, "FIB/RIB mismatch is a platform programming fault: vendor/process action"),
    "F-path": _m(JUDGEMENT, "unintended path: correct the routing intent that selects it"),
    "F-return": _m(JUDGEMENT, "return-path or stateful-session fault spans devices; locate the asymmetric hop"),
    "F-congestion": _m(JUDGEMENT, "congestion needs capacity or QoS policy decisions"),
    "F-ctrl-plane": _m(JUDGEMENT, "passive interface/CoPP/TTL/BFD: which knob is intended needs review"),
    "F-install": _m(JUDGEMENT, "adjacency up but routes not installed: route policy or platform"),
    "F-iface-l3": _m(JUDGEMENT, "interface/VRF/address-family reachability: the missing piece varies"),
    "F-transport": _m(JUDGEMENT, "BGP transport blocked: a filter or route finding carries the cause"),
    "F-ptb-lost": _m(JUDGEMENT, "too-big messages are generated but lost: locate the dropping hop"),
    "F-errors": _m(JUDGEMENT, "errors point at the medium, discards at congestion: RB07/RB01 discriminate; clearing counters is never a fix"),
    # ---- correctable toward intent, script not written yet (library extension required) ----------------------------------------
    "F-errdisable": _m(NOT_SCRIPTED, "correct the port-protection setting that toggles the port, toward intent"),
    "F-vlan": _m(NOT_SCRIPTED, "restore VLAN membership/port mode from intent"),
    "F-acl-deny": _m(NOT_SCRIPTED, "restore the ACL entry from intent so the production flow is permitted"),
    "F-qos-drop": _m(NOT_SCRIPTED, "restore the QoS policy from intent"),
    "F-pmtud": _m(NOT_SCRIPTED, "restore interface MTU from intent (PMTUD black hole)"),
    "F-pmtu-limit": _m(NOT_SCRIPTED, "raise the limiting hop's MTU or clamp MSS per intent"),
    "F-path-mtu": _m(NOT_SCRIPTED, "restore the limiting hop/tunnel MTU from intent"),
    "F-mss": _m(NOT_SCRIPTED, "apply the intended TCP MSS clamp"),
    "F-sub-mtu": _m(NOT_SCRIPTED, "align parent/child interface MTU with intent"),
    "F-mtu-drops": _m(NOT_SCRIPTED, "restore interface MTU from intent (frames dropped for size)"),
    "F-ptb-filter": _m(NOT_SCRIPTED, "permit ICMP packet-too-big per intent on the filtering hop"),
    "F-mtu-ospf": _m(NOT_SCRIPTED, "align OSPF interface MTU with intent on both ends"),
    "F-timers": _m(NOT_SCRIPTED, "restore hello/dead (hold) timers from intent"),
    "F-auth": _m(NOT_SCRIPTED, "restore the routing authentication key reference from intent (secret store)"),
    "F-proto-config": _m(NOT_SCRIPTED, "restore protocol parameters (area/AS/network type) from intent"),
    "F-bpdu-filter": _m(NOT_SCRIPTED, "remove the BPDU filter / restore the guard from intent"),
    "F-mst": _m(NOT_SCRIPTED, "restore the MST region configuration from intent"),
    "F-fec": _m(NOT_SCRIPTED, "restore FEC/speed/duplex from intent"),
}


def coverage_for(finding_id: str) -> RemediationScript | Manual | None:
    """The script that remediates ``finding_id``, its ``Manual`` disposition, or None when the finding is undocumented."""
    entry = COVERAGE.get(finding_id)
    return SCRIPTS[entry] if isinstance(entry, str) else entry


def script_for_operation(op: dict) -> RemediationScript | None:
    """The registered script that produces operations of ``op``'s kind (exactly one per kind), else None."""
    kind = op.get("kind") if isinstance(op, dict) else None
    return next((s for s in SCRIPTS.values() if s.kind == kind), None)


def script_for_category(category: str) -> RemediationScript | None:
    """The registered script for a deterministic fault category (faults.py), else None."""
    return next((s for s in SCRIPTS.values() if category in s.categories), None)
