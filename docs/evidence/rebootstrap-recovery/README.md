# Recoverable re-bootstrap — isolated fixture evidence

**This is fixture evidence. It does not prove the live R6/R7 sequence.** The live devices were not reset, decommissioned or
interrupted for it. The live prerequisites are in `docs/RECOVERABLE_REBOOTSTRAP.md`.

Fixture: `labs/rebootstrap-recovery-isolated`. Every container's name starts with `nmasrb-` and runs with docker network `none`:
there is no Containerlab management bridge and no route to the production lab or the host. The nodes are:

- R4: Ubuntu/FRR 8.4.4 with nftables and ISC dhcrelay (R4's own builds);
- R6 and R7: cEOS 4.36.2F;
- `svc`: ISC dhcpd plus the NMAS harness;
- `prod` / `prot` / `h5`: Alpine hosts.

Regenerate it with `labs/rebootstrap-recovery-isolated/run-all.sh`. That rebuilds the fixture from nothing and runs every
stage in order.

## `clean-run/` — one uninterrupted run from an empty fixture

| File | Stage |
| --- | --- |
| `00-prepare.json` | capability evidence copy, R4 adopted, NMAS's VLAN 200 attachment, R4's path |
| `10-onboard-r6.json` | R6 first onboarding |
| `20-onboard-r7.json` | R7 first onboarding behind R6 (R6 relays with option 82; R7's management transit is in R6's channel) |
| `30-decommission-r7.json`, `31-decommission-r6.json` | R7 then R6 decommissioned (QUIESCENT readiness, measured with per-relation counters h5<->prod) |
| `40-factory-reset.json` | both devices erased back to factory default (flash archived, identity kept); then waits until R4 has no learned route left via eth4 (`routing_converged`): until then isolation correctly refuses the port |
| `50-rebootstrap-r6.json` | R6 re-registered as the successor of its decommissioned record, then the full chain run again with two injected failures |
| `60-rebootstrap-r7.json` | R7 likewise, behind the re-bootstrapped R6 |
| `99-index.json` | the run's summary |

Each onboarding and re-bootstrap file records every stage of the chain:

- isolation (with hostile probes on the empty port);
- ZTP: DHCP through the trusted relay, a lease from the separate bootstrap subnet, artifact delivery, management contact,
  the host key enrolled from the console, and identity verified;
- the service-credential transition;
- the management channel and its ManagementPath;
- the readdress refusal **before** the channel exists (`commission_refused`);
- commissioning over the path;
- admission;
- a hostile probe from inside the not-yet-admitted device's management VRF (`vrf_hostile_probe`: tcp/9999 must time out);
- the recovery status, with its rollback routes.

`protected_flow` is the prod -> prot flow that R4 forwards. It is measured through every disruptive step and must be zero-loss.

Injected failures in `50-rebootstrap-r6.json` → `chain.channel`:

- `injected_nmas_loss_device_timer_rollback`: the channel is applied and NMAS then "disappears". The device's own `commit
  timer` removes the lines, and `channel-reconcile` records ROLLED_BACK after proving they are absent.
- `injected_path_failure_auto_rollback`: the path probe fails. NMAS aborts over the bootstrap transport, proves the lines
  absent, and the bootstrap transport still works.

## `first-pass/` — defects found and rolled back on the way

These are the earlier, failing attempts, each rolled back cleanly. They are kept as evidence of the defects the fixture found
(listed in `docs/RECOVERABLE_REBOOTSTRAP.md`, "Defects found and fixed by the fixture"):

- `1x-r6-commissioning-failure-recovered.json`: the secondary address was ordered before the primary, so the postcheck
  failed and the run rolled back. The restoration was proven by digest.
- `1y-r6-fixture-capability-evidence-removed.json`: **fixture only.** The FAILED capability-evidence rows of that
  fixture-defect execution were retracted, so they would not poison the fixture's capability matrix.
- `2x-r7-isolation-first-apply-rolled-back.json`: R7 isolation on R6 failed three times, each rolled back:
  - an ingress ACL on a cEOS subinterface was rejected;
  - the L2 check refused the declared child;
  - the secondary address was not counted as the port's own.

Later findings (an unenforced cEOS subinterface egress ACL, a stale management binding, re-registration collisions, and
re-discovery of the same hardware) were fixed in source before `clean-run/`.

No file contains secret material. The harness refuses to write evidence that contains a private key or password hash.
