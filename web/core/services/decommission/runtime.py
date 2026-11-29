"""The production decommission runtime (``NMAS_DECOMMISSION_RUNTIME = "core.services.decommission.runtime.production_runtime"``).

    executor      the ordinary cEOS executor (``CeosExecutor``): ``nsot_live.get_live_target`` resolves inventory devices through
                  their management paths and natively onboarded devices through the pinned commissioning transport -- no second
                  engine and no inventory edit
    observer      ``StubObserver``: what can be PROVEN for a single-homed device without walking third-party RIBs
                  * its own OSPF processes and FULL adjacencies, read over the authenticated session
                  * flow activity from the traffic runner (bounded ICMP through the runner's IPC -- the website itself never starts a
                    process or touches a container runtime)
                  * a flow is on the device only as the owner-approved scope declares (``through``); a flow declared off the device is
                    accepted as off it ONLY when the device has exactly one live upstream attachment (a stub cannot be transit).
                    Anything else is ``on_device=None`` -> TRAFFIC_UNKNOWN -> BLOCKED
    management    the transport / approved-path addresses NMAS reaches the device on (never shut, never removed)
    probe         ``RunnerProbe``: during execution, round-robin bounded ICMP runs of every LOSSLESS flow until ``stop()``; any lost
                  packet fails the postcheck, which compensates the run (the traffic runner allows one active run, so the probe
                  and the observer share one lock)
    outage        ``decommission.outage.authorize``: the installed owner-approved scope, validated at evaluate, approve and execute

Without an installed outage authorization the runtime is the ordinary one: active traffic with no lossless alternative BLOCKS.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime, timezone

from ... import models
from ..maintenance_mode import model
from . import eos, outage
from .readiness import Observation

RUNNER_LOCK = threading.Lock()
PROBE_COUNT = 3


def _executor(device: dict):
    from ..execution.executors.ceos import CeosExecutor

    return CeosExecutor(device)


def management_addresses(device) -> list[str]:
    from ..commissioning import transport

    found = []
    try:
        address = (transport.endpoint(device) or {}).get("address")
    except Exception:  # pylint: disable=broad-exception-caught  # noqa: BLE001 - an inventory device has no commissioning endpoint
        address = None
    if address:
        found.append(str(address))
    for path in models.ManagementPath.objects.filter(device=device, approval_state=models.ManagementApproval.APPROVED):
        if path.endpoint_address:
            found.append(str(path.endpoint_address))
    return sorted(set(found))


def _icmp(source: str, destination: str, family: str, *, count: int = PROBE_COUNT) -> dict | None:
    """One bounded runner ICMP test -> {"sent", "received", "run"} or None when the runner refused / could not run it."""
    from ..traffic.service import request_run

    data = {"source": source, "destination": destination, "address_family": family, "family": "ICMP", "protocol": "ICMP",
            "count": count, "size": 56}
    with RUNNER_LOCK:
        run, errors = request_run(data, operator="nmas-decommission-runtime")
    if run is None or errors:
        return None
    result = getattr(run, "metrics", None) or {}
    sent, received = result.get("transmitted"), result.get("received")
    if not isinstance(sent, int) or not isinstance(received, int):
        return None
    return {"sent": sent, "received": received, "run": str(getattr(run, "run_id", ""))}


def single_homed(device) -> bool:
    """Exactly one live, approved upstream attachment and no commissioning dependency on a second upstream."""
    from . import dependencies

    return len(dependencies._upstreams(device)) == 1  # pylint: disable=protected-access


class StubObserver:
    def __init__(self, *, executor_factory=_executor, icmp=_icmp, authorization=None, sleep=time.sleep):
        self.executor_factory, self.icmp, self.authorization, self.sleep = executor_factory, icmp, authorization, sleep

    def _device_reads(self, name: str) -> tuple[str | None, dict]:
        """(running config, {family: [FULL peer router-ids]}) over one authenticated session; (None, {}) when unreadable."""
        import json

        executor = self.executor_factory({"name": name, "platform": "ceos"})
        try:
            executor.connect()
            config = executor.show("show running-config")
            peers = {}
            for family, (command, key) in {model.IPV4: ("show ip ospf neighbor | json", "ospfNeighborEntries"),
                                           model.IPV6: ("show ipv6 ospf neighbor | json", "ospf3NeighborEntries")}.items():
                try:
                    document = json.loads(executor.show(command) or "{}")
                except ValueError:
                    document = {}
                entries = []
                for inst in (((document.get("vrfs") or {}).get("default") or {}).get("instList") or {}).values():
                    entries += [str(e.get("routerId", "")) for e in inst.get(key) or [] if str(e.get("adjacencyState", "")).lower() == "full"]
                peers[family] = sorted(entries)
            return config, peers
        except Exception:  # pylint: disable=broad-exception-caught  # noqa: BLE001 - an unreadable device is a blind spot
            return None, {}
        finally:
            try:
                executor.close()
            except Exception:  # pylint: disable=broad-exception-caught  # noqa: BLE001
                pass

    def observe(self, device_name: str, *, window_seconds: float | None = None) -> Observation:
        started = datetime.now(timezone.utc)
        observation = Observation(device=device_name)
        device = models.ManagedDevice.objects.filter(name=device_name).exclude(
            lifecycle_state__in=tuple(models.DEVICE_LIFECYCLE_TERMINAL)).first()
        config, peers = self._device_reads(device_name)
        if config is None:
            observation.blind_spots.append(f"{device_name}: running configuration unreadable")
        observation.ospf = eos.ospf_processes(config or "")
        for family in model.FAMILIES:
            observation.adjacencies[family] = {"device": peers.get(family, []), "graph": []}
        auth = self.authorization
        if auth is None:
            observation.blind_spots.append("no owner-approved flow scope: production traffic on this device cannot be classified")
            return self._close(observation, started)
        stub = device is not None and single_homed(device)
        alternates = {}
        for kind, flows in (("OUTAGE", auth.outage_flows), ("LOSSLESS", auth.lossless_flows)):
            for flow in flows:
                declared_on = device_name in flow["through"]
                if declared_on:
                    on_device = True
                elif stub:
                    on_device = False
                else:
                    on_device = None   # a multi-homed device may be transit: not provable here
                measured = self.icmp(flow["source"], flow["destination"], flow["family"])
                if measured is None:
                    activity, evidence = model.UNKNOWN, "traffic runner could not measure the flow"
                elif measured["received"] > 0:
                    activity, evidence = model.ACTIVE, f"runner ICMP {measured['received']}/{measured['sent']} ({measured['run']})"
                elif kind == "OUTAGE":
                    activity, evidence = model.QUIESCED, f"runner ICMP 0/{measured['sent']}: already interrupted ({measured['run']})"
                else:
                    activity, evidence = model.UNKNOWN, f"lossless flow not delivering: 0/{measured['sent']} ({measured['run']})"
                workload = outage.relation(flow["source"], flow["destination"])
                basis = "declared in scope" if declared_on else ("single-homed stub: cannot be transit" if stub else "not provable")
                for direction, (src, dst) in ((model.NORTHBOUND, (flow["source"], flow["destination"])),
                                              (model.SOUTHBOUND, (flow["destination"], flow["source"]))):
                    label = f"{src}->{dst} {flow['family']} ({flow['protocol']})"
                    observation.flows.append(model.Flow(label, workload, flow["family"], direction, model.PRODUCTION, activity,
                                                        f"{evidence}; path: {basis}", on_device))
                    observation.paths[label] = {"path": " > ".join(flow["through"]), "complete": on_device is not None, "basis": basis}
                    if on_device is not False:
                        key = (flow["family"], direction)
                        alternates[key] = False if stub else None   # a stub has no path around itself
        observation.alternates = alternates
        return self._close(observation, started)

    @staticmethod
    def _close(observation: Observation, started) -> Observation:
        finished = datetime.now(timezone.utc)
        observation.window = {"started": started.isoformat(), "finished": finished.isoformat(),
                              "seconds": round((finished - started).total_seconds(), 3)}
        return observation


class RunnerProbe:
    """Round-robin bounded runner ICMP over ``flows`` on a background thread until ``stop()`` -> {label: {sent, received}}."""

    def __init__(self, flows, *, icmp=_icmp, start=True):
        self.flows, self.icmp = list(flows), icmp
        self.counts = {self.label(f): {"sent": 0, "received": 0, "runs": 0, "unmeasured": 0} for f in self.flows}
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="decommission-probe", daemon=True)
        self.started_at = time.time()
        if start and self.flows:
            self._thread.start()

    @staticmethod
    def label(flow) -> str:
        return f"{flow['source']}->{flow['destination']} {flow['family']}"

    def _loop(self):
        from django.db import close_old_connections

        try:
            while not self._stop.is_set():
                for flow in self.flows:
                    if self._stop.is_set():
                        break
                    self.sample(flow)
        finally:
            close_old_connections()

    def sample(self, flow) -> None:
        row = self.counts[self.label(flow)]
        measured = self.icmp(flow["source"], flow["destination"], flow["family"])
        if measured is None:
            row["unmeasured"] += 1
            return
        row["sent"] += measured["sent"]
        row["received"] += measured["received"]
        row["runs"] += 1

    def stop(self) -> dict:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=60)
        if self.flows and not any(row["runs"] for row in self.counts.values()):
            for flow in self.flows:      # the run was shorter than one round: take one sample of each flow now
                self.sample(flow)
        out = {label: {"sent": row["sent"], "received": row["received"]} for label, row in self.counts.items()}
        unmeasured = {label: row["unmeasured"] for label, row in self.counts.items() if row["unmeasured"]}
        for label, row in self.counts.items():
            if row["runs"] == 0:
                out[label] = {"sent": 0, "received": 0}        # never measured is never zero loss (loss_findings refuses it)
        out["_seconds"] = round(time.time() - self.started_at, 1)
        if unmeasured:
            out["_unmeasured"] = unmeasured
        return out


def production_runtime():
    from .service import Runtime

    return Runtime(executor_factory=_executor, observer=StubObserver(), management_addresses=management_addresses,
                   probe_factory=lambda flows=(): RunnerProbe(flows), outage=outage.authorize, settle_seconds=5.0,
                   soak_seconds=10.0)
