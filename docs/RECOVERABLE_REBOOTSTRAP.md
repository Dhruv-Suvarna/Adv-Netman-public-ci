# Recoverable re-bootstrap of natively onboarded devices (R6 / R7)

Status: implemented and fixture-proven (`labs/rebootstrap-recovery-isolated`).  **Fixture acceptance does not prove the live
R6/R7 sequence**; the live prerequisites are listed at the end.

## The chain and what makes each stage recoverable

```
Isolation -> Bootstrap -> Service credential -> Management VRF channel -> ManagementPath -> Commissioning -> Admission
```

| Stage | Identity / authorization | Reachability | Routing kept blocked | Rollback route | Evidence |
| --- | --- | --- | --- | --- | --- |
| Isolation (upstream port) | second-operator approval of the plan hash | upstream over its own approved path (R4: MPATH, inventory account) | nftables / ACL table, verified with a hostile probe on the empty port | compensation to the digest-verified pre-state | `IsolationPolicy` checks |
| Bootstrap (ZTP) | time-bounded single-use authorization, enrolled host key (console) | DHCP via the trusted relay, **giaddr = the relay port's production address**, lease from the **separate bootstrap subnet** | isolation permits only DHCP, HTTP fetch and NMAS SSH | the bootstrap channel itself (needs nothing from the device's configuration) | `ZtpSession`, lease folding |
| Service credential | BCRED: plan, second-operator approval, pinned key | bootstrap transport | unchanged | enrollment credential until proven | `BootstrapCredentialTransition` |
| Management VRF channel | `ManagementChannel`: plan bound to the rendered lines, second-operator approval (digest) | applied over the bootstrap transport with `commit timer`, then probed L1-L6 | the upstream's isolation filters its VRF child to NMAS SSH only | **device-side** commit timer + NMAS abort over the bootstrap transport, proven absent | `MCH-*` steps + lifecycle events |
| ManagementPath | ROUTED_VRF path registered by the planner, approved by the approver | L1-L6 probe from NMAS's VLAN 200 attachment | routed hop chain must be registry-verified | path revoked on any rollback | `ManagementPath`, probes |
| Commissioning | readiness evidence digest | the transport prefers the HEALTHY path | `COMMISSIONING_TRANSPORT_READDRESS` refuses a candidate that re-addresses the only reachable interface | generic execution engine compensation | `CommissioningRecord` |
| Admission | evidence digest | path | release only after verification | isolation restored on failure | `ProductionAdmission` |

`manage.py nmas_recovery status --device R6` reports every stage, the transport in use (`BOOTSTRAP` or the path) and the
rollback routes that exist right now.

## Bootstrap addressing is separate from production

`BootstrapNetwork.relay_link_prefixes` declares the production link(s) the relay sits on.  The relay's giaddr is its production
address (R4 `eth4` 10.254.90.1); the ISC rendering puts the production link and the bootstrap subnet in one `shared-network`, so
the server selects the bootstrap pool (never leasing production addressing) without re-addressing the relay port.  The
bootstrap subnet's gateway is the port's **secondary** (R4 10.254.98.1/29); isolation accepts exactly that shape and exempts
only the declared links.  `management_vlan` / `management_vrf` declare the upstream's management child (`eth4.251` in VRF MGMT),
which isolation filters to NMAS SSH instead of refusing the port.

On an EOS transit upstream (R6 for R7) the child is filtered in both directions, and the filters are placed where cEOS 4.36.2F
actually enforces them (all live-verified in the fixture):

| Direction | Filter | Why there |
| --- | --- | --- |
| NMAS -> device | parent port egress ACL (`-V4-OUT`, entry 900: NMAS SSH to the child's subnet) and the child's own egress ACL (`-C4-OUT`) | the parent's egress ACL is applied to subinterface traffic; the subinterface ACL is accepted and "Active" but not enforced on cEOS (kept for platforms that do) |
| device -> NMAS | the exit's parent egress ACL (`-C4-X` on R6 Ethernet1: the child subnet's NMAS-SSH replies, deny the rest of that subnet, permit everything else) and the exit subinterface's egress ACL (`-C4`) | cEOS has no ingress ACL on a subinterface at all ("not supported on this hardware platform"), and the subinterface egress ACL is not enforced; an untrusted R7 reached NMAS tcp/9999 until `-C4-X` was attached |

The parent port's IPv4 ingress ACL gets the same 900 entry (harmless where not applied).  The management VRF must have exactly
one other member, and neither that member nor its parent may already carry an egress ACL (`ISOLATION_PORT_SHARED`).  The fixture
proves the result with a hostile probe from the not-yet-admitted device's VRF (`vrf_hostile_probe`: tcp/9999 must time out).

## Never re-address the only management interface first

Commissioning reaches the device on its bootstrap lease until a HEALTHY `ManagementPath` on the same service credential and
host key exists.  Until then, a candidate that changes or removes that interface's address is refused
(`COMMISSIONING_TRANSPORT_READDRESS`).  The management channel creates the alternate path first:

```
nmas_recovery channel-plan    --device R6 --actor <op> --attachment <id> --nmas-attachment NMA-000001 --vrf MGMT --vlan 251 \
                              --address 10.254.251.2/30 --gateway 10.254.251.1 --source 192.168.200.100
nmas_recovery channel-approve --channel MCH-000001 --actor <second op> --confirm <binding digest>
nmas_recovery channel-execute --channel MCH-000001 --actor <op>
```

A transit device carries its downstream's management VRF child in its **own** channel (`--transit Ethernet2=10.254.251.5/30`
on R6 for R7): the child (and `no switchport` on a factory-default parent) is rendered into the same timed, approved session,
so a re-bootstrapped R6 brings R7's management path back with its own.  The management VRF is deliberately not part of the
commissioning candidate: the capability catalogue does not classify the `management.*` Device Builder features, and the
channel already owns those lines.  The bootstrap classifier of a re-opened commissioning excuses exactly the rendered lines
of the device's COMPLETE channel (`commissioning.transport.prober`), nothing else.

`channel-execute` applies the lines in a configuration session with `commit timer 00:10:00`, registers / approves the path,
probes it, and confirms the commit **over the new channel** (proving it carries a write session).  If the path is not HEALTHY
it aborts over the bootstrap transport and proves the lines absent; if NMAS is lost, the device's own timer restores it and
`channel-reconcile` records the outcome.

## Recovery after decommission (lineage)

`nmas_recovery register --device R6` registers a re-bootstrap of the DECOMMISSIONED, identity-verified predecessor: a new
`REGISTERED_NEW` record with `predecessor` set and the predecessor's verified serial / MAC as its expected identity, the
lineage's provisioning registry rows retired (foreign ACTIVE rows refuse), and NetBox's existing device reused **by id**
(`ipam.plan(reuse_device_id=...)`; a rollback never deletes reused objects).  In the same transaction:

- the lineage's own synchronized provisioning run (POSTCHECKED / NSOT_SYNCED, bound to a lineage commissioning record) is
  closed as `DECOMMISSIONED` without releasing anything (it would otherwise hold the name: `NAME_COLLISION` /
  `PROVISIONING_REQUEST`, and the one-open-run-per-name constraint); an open run of any other lineage refuses
  (`REBOOTSTRAP_REGISTRY_FOREIGN`);
- the predecessor's attachments are revoked (kept as history, reason "superseded by re-bootstrap successor DEV-..."): a port
  carries one non-revoked attachment (DB constraint), and decommission deliberately keeps them APPROVED for a restoration.

## Upstream write transport (R4)

R4 has an approved read-only management path (MPATH-000009).  The FRR isolation transport (`management.linux_ssh`) previously
refused any device with a registered path, so isolation of R4:eth4 could not run in production.  It now follows the verified
route only when the selected path is APPROVED, HEALTHY and ends at the inventory's declared address, and it still uses only the
inventory account and pin (never the path's credential).

## Defects found and fixed by the fixture

- **Secondary-address ordering** (`planning.dependency_mapping`): a plan could order an IPv4 SECONDARY address before its
  interface's primary.  cEOS did not keep the secondary, the postcheck failed (`ADDRESS_MISSING`) and the run rolled back.
  A secondary now REQUIRES the same interface's primary.
- **Stale management binding** (`commissioning.readiness`): a commissioning opened before the management channel bound the
  bootstrap lease as the device's management address; after the re-address the provisioning registry (and NetBox) kept the
  dead address, which later made the bootstrap network itself look unsafe.  Readiness now refuses such a run
  (`COMMISSIONING_MANAGEMENT_STALE`); abort and reopen binds the channel address.
- **Secondaries are the port's own addresses** (`isolation.eos.port_ipv4`): the route-leak check, the management-plane denial
  and OSPF/RIP/BGP coverage now include the port's secondaries (the bootstrap gateway).
- **Declared management child accepted by the L2 checks** (FRR `undeclared_children`, EOS `eos_undeclared_children`).
- **Re-registration after decommission** (`devices.lifecycle.register_rebootstrap`): refused `NAME_COLLISION` by the
  predecessor's still-open provisioning run, then `UPSTREAM_PORT_TAKEN` by its approved attachment; both are now released
  by the re-bootstrap registration (above).
- **Re-discovery of the same hardware** (`ztp.discovery.fold`): a factory-reset device re-DHCPs with the same MAC, client id,
  relay, circuit and reserved address as its first bootstrap, so its lease had the idempotency key of the observation bound to
  the earlier, closed session; it was folded as a repeat, the new session never left `AWAITING_DISCOVERY` and the artifact
  server refused every fetch (`REQUESTER_NOT_BOUND`).  When the repeat belongs to a closed session and another session is open
  on that port, the binding is now folded afresh for that session (relay trust, forgery, authorization and identity decided
  again).  The live R6/R7 re-bootstrap would have hit this.
- **Monitoring of natively onboarded devices** (`infrastructure.monitoring`): the production-only hunk that monitors a
  REGISTERED_NEW / RESTORED device without a registered path over its pinned commissioning transport is now in source,
  with tests.  An adopted device without a path is still `MGMT_PATH_NOT_REGISTERED`.
