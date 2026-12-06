# Contributing and engineering rules

## Repository

- `Dhruv-Suvarna/Adv-Netman-public-ci` is the authoritative repository for all
  NMAS V2 development, pull requests, merges, CI and capability-ledger changes.
  The default branch is `main`. See `docs/AUTHORITATIVE_REPOSITORY.md`.
- `Dhruv-Suvarna/Adv-Netman` is a private legacy and security-remediation
  archive. It takes no new feature commits, branches or pull requests, and none
  of its Git history may be imported here.
- The active Containerlab runtime directory (`/home/student/clab-quickstart`)
  is not the source of truth; Git is.

Before changing anything, read `LAB_REQUIREMENTS.md`, `IMPLEMENTATION_PLAN.md`,
`GAP_ANALYSIS.md` and the relevant documentation under `docs/`, and check
`git status` and recent history.

## Frozen Lab 1 baseline

The deployed Lab 1 topology is authoritative for Labs 2 and 3.

| Platform | Devices |
| --- | --- |
| Arista cEOS 4.36.2F | R1, R2, R5, S1, S2, S3, S4, mgmt_swt |
| Ubuntu 24.04 + FRRouting 8.4.4 | R3, R4 |

There is no live Nokia SR Linux in the approved Labs 2/3 baseline.

Unless explicitly instructed, do not change the Containerlab topology, node
kinds, images, links, IPv4/IPv6 addressing, VLANs, RIP, OSPF, BGP, NAT, DHCP,
application connectivity or management addressing.

The H1 -> WebServer connectivity issue is pre-existing and out of scope.

## Containerlab safety

Do not run `containerlab deploy`, `containerlab destroy`, redeploy, cleanup or
equivalent topology lifecycle commands unless explicitly instructed. Assume the
topology is deployed and management connectivity exists. Do not recreate
containers to apply monitoring configuration.

## Infrastructure as code

Persistent desired state lives in Git: modules, Jinja2 templates, configuration
files, provisioning scripts, verification tests and documentation.

`master.py` is a thin orchestrator; platform-specific implementations belong in
`modules/`. Automation must be idempotent and safe to rerun.

## Monitoring baseline

NMAS runs at `192.168.200.100` with rsyslog, SNMP polling (including SNMPv3),
SNMP trap reception and ingestion, Syslog collection, InfluxDB, Grafana,
logrotate/retention and a Python monitoring environment. Reuse these instead of
adding duplicate collectors, databases, InfluxDB buckets, Grafana instances or
receivers.

## Platform rules

- Do not mix configuration syntax between platforms.
- cEOS configuration must use commands supported by the live EOS image.
- R3/R4 use Ubuntu/FRR mechanisms. They do not run systemd as PID 1.
- Do not introduce Nokia SR Linux configuration into the Labs 2/3
  implementation.

## Operational safety

Prefer read-only inspection before live modification. Do not shut or flap real
topology interfaces, alter routes for monitoring tests, break routing
adjacencies, restart routing daemons unnecessarily, reboot network containers,
or alter VLAN or forwarding behaviour for verification. Use synthetic events,
native test commands, deterministic markers or disposable dummy interfaces, and
remove temporary test artifacts afterwards.

## Secrets

Never commit runtime credentials, SNMP authentication/privacy passwords,
InfluxDB tokens, API keys or generated secret files. Runtime secrets belong in
the ignored `monitoring/runtime/` directory. Review `git status`, `git diff` and
`git grep` for accidental credentials before every push; see
`docs/SECRET_SCANNING.md`.

## Validation

Before declaring a change complete:

- validate modified Python, shell and configuration syntax;
- verify live device configuration and the end-to-end monitoring path where the
  change touches them;
- run change-specific verification and the relevant regression tests;
- confirm NMAS and monitoring services remain healthy and the topology and lab
  containers are unchanged;
- prove idempotency where appropriate.

Report PASS only when it was actually observed.

## Git workflow

1. Branch from the latest `main`.
2. Inspect, implement, verify and review the diff, one subsystem at a time.
3. Stage only reviewed files and scan them for credentials.
4. Open a pull request against `main`; merge by squash only, after Repository
   integrity, Secret scanning and Tier-3 validation pass.

Never force-push or rewrite published history, and never push, merge or
cherry-pick legacy-repository commits; port legacy work as reviewed source
changes.
