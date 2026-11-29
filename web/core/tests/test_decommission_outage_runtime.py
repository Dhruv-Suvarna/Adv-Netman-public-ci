"""Production decommission runtime + outage-aware readiness (``decommission.outage`` / ``runtime`` / ``readiness.APPROVED_OUTAGE``).

Each new behaviour has one accepting and one refusing test: an owner-approved, unexpired, root-installed outage scope may cover ONLY
the single-path workloads it names; a lossless workload, a blind spot or a stale authorization never is.
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import timedelta
from pathlib import Path
from unittest import mock

from django.contrib.auth.models import Group
from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from core import models
from core.services.commissioning import transport
from core.services.decommission import eos, outage, readiness, runtime as rt, service as svc
from core.services.maintenance_mode import model
from core.tests.helpers import decommission as H
from core.tests.helpers import lifecycle as L

OPERATOR, APPROVER = L.OPERATOR, L.APPROVER
OUTAGE_WORKLOAD, LOSSLESS_WORKLOAD = "H5<->WebServer", "H1<->H2"


def scope(device="R1", *, approved_by=APPROVER, prepared_by="nmas-demo-operator", start=None, end=None, operations=("DECOMMISSION",),
          mode="APPROVED_OUTAGE_WINDOW", lossless=None):
    now = timezone.now()
    flow = {"source": "H5", "destination": "WebServer", "protocol": "ICMP", "family": "IPV4", "through": ["R4", device]}
    return {"schema": "nmas.lifecycle.live-scope/1", "change": "CHG-TEST", "prepared_by": prepared_by, "approved_by": approved_by,
            "window": {"start": (start or now - timedelta(minutes=5)).isoformat(), "end": (end or now + timedelta(hours=1)).isoformat()},
            "devices": [{"name": device, "operations": list(operations)}],
            "traffic_continuity": {"mode": mode, "max_outage_seconds": 3600, "outage_flows": [flow],
                                   "lossless_flows": lossless if lossless is not None else
                                   [{"source": "H1", "destination": "H2", "protocol": "ICMP", "family": "IPV4", "through": []}]},
            "retain_management": True, "flows": [flow]}


def approver():
    user, _ = get_user_model().objects.get_or_create(username=APPROVER)
    user.groups.add(Group.objects.get(name="NMAS Approver"))
    return user


def outage_observation(*, lossless_on_device=False, blind=()):
    flows = [model.Flow(f"H5->WebServer {f} {d}", OUTAGE_WORKLOAD, f, d, model.PRODUCTION, model.ACTIVE, "t", True)
             for f in model.FAMILIES for d in model.DIRECTIONS]
    flows += [model.Flow(f"H1->H2 {f} {d}", LOSSLESS_WORKLOAD, f, d, model.PRODUCTION, model.ACTIVE, "t", lossless_on_device)
              for f in model.FAMILIES for d in model.DIRECTIONS]
    return readiness.Observation(device="R1", flows=flows, alternates={(f, d): False for f in model.FAMILIES for d in model.DIRECTIONS},
                                 adjacencies={f: {"device": ["E1"], "graph": []} for f in model.FAMILIES},
                                 ospf={"IPV4": "router ospf 1", "IPV6": "ipv6 router ospf 1"}, blind_spots=list(blind))


class ManagementParentInterfaceTests(SimpleTestCase):
    CONFIG = "\n".join(["interface Ethernet1", "   ip address 10.254.96.2/29", "!", "interface Ethernet1.251", "   vrf MGMT",
                        "   ip address 10.254.251.6/30", "!", "interface Ethernet2", "   switchport access vlan 10", "!",
                        "router rip", "   network 10.254.96.0/29", "!"]) + "\nend\n"

    def test_parent_of_management_subinterface_is_never_shut(self):
        self.assertIn("Ethernet1", eos.management_interfaces(self.CONFIG, ["10.254.251.6"]))
        plan = eos.render_decommission(self.CONFIG, management_addresses=["10.254.251.6"], transition=False)
        self.assertNotIn("shutdown-Ethernet1", [op["key"] for op in plan["removal"]])

    def test_ordinary_production_interface_is_still_shut_without_management(self):
        plan = eos.render_decommission(self.CONFIG, management_addresses=["10.254.251.6"], transition=False)
        self.assertIn("shutdown-Ethernet2", [op["key"] for op in plan["removal"]])
        self.assertIn("remove-router-rip", [op["key"] for op in plan["removal"]])


class OutageAuthorizationTests(TestCase):
    def setUp(self):
        approver()

    def test_valid_owner_scope_authorizes_named_workloads(self):
        auth, problems = outage.authorize("R1", requested_by=OPERATOR, document=scope())
        self.assertEqual(problems, [])
        self.assertEqual(auth.outage_workloads, (OUTAGE_WORKLOAD,))
        self.assertEqual(auth.lossless_workloads, (LOSSLESS_WORKLOAD,))
        self.assertEqual(auth.max_outage_seconds, 3600)

    def test_scope_without_decommission_operation_is_not_an_authorization(self):
        auth, problems = outage.authorize("R1", requested_by=OPERATOR, document=scope(operations=("ADMISSION",)))
        self.assertIsNone(auth)
        self.assertIn("OUTAGE_DEVICE_NOT_IN_SCOPE", [p["code"] for p in problems])

    def test_expired_window_is_not_an_authorization(self):
        now = timezone.now()
        auth, problems = outage.authorize("R1", requested_by=OPERATOR,
                                          document=scope(start=now - timedelta(hours=2), end=now - timedelta(hours=1)))
        self.assertIsNone(auth)
        self.assertIn("OUTAGE_SCOPE_INVALID", [p["code"] for p in problems])

    def test_requester_cannot_be_the_scope_approver(self):
        auth, problems = outage.authorize("R1", requested_by=APPROVER, document=scope())
        self.assertIsNone(auth)
        self.assertIn("OUTAGE_SELF_APPROVAL", [p["code"] for p in problems])

    def test_approver_without_approval_permission_is_refused(self):
        get_user_model().objects.create(username="nobody")
        auth, problems = outage.authorize("R1", requested_by=OPERATOR, document=scope(approved_by="nobody"))
        self.assertIsNone(auth)
        self.assertIn("OUTAGE_APPROVER_UNAUTHORIZED", [p["code"] for p in problems])

    def test_zero_loss_scope_is_not_an_outage(self):
        auth, problems = outage.authorize("R1", requested_by=OPERATOR, document=scope(mode="ZERO_LOSS"))
        self.assertIsNone(auth)
        self.assertIn("OUTAGE_SCOPE_INVALID", [p["code"] for p in problems])

    def test_flow_both_outage_and_lossless_is_refused(self):
        doc = scope(lossless=[{"source": "H5", "destination": "WebServer", "protocol": "ICMP", "family": "IPV6", "through": []}])
        auth, problems = outage.authorize("R1", requested_by=OPERATOR, document=doc)
        self.assertIsNone(auth)
        self.assertIn("FLOW_BOTH_OUTAGE_AND_LOSSLESS", json.dumps(problems))

    def test_absent_scope_file_is_no_authorization(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(outage.read(Path(tmp) / "absent.json")[1][0]["code"], "OUTAGE_SCOPE_ABSENT")

    def test_user_writable_scope_file_is_not_trusted(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump(scope(), handle)
        try:
            document, problems = outage.read(Path(handle.name))
            self.assertIsNone(document)
            self.assertEqual(problems[0]["code"], "OUTAGE_SCOPE_INSECURE" if os.getuid() != 0 else problems[0]["code"])
        finally:
            os.unlink(handle.name)


class OutageReadinessTests(TestCase):
    def setUp(self):
        approver()
        self.auth = outage.authorize("R1", requested_by=OPERATOR, document=scope())[0]

    def test_named_single_path_workload_is_covered_as_approved_outage(self):
        verdict = readiness.evaluate(outage_observation(), operator=OPERATOR, reason="t", now=timezone.now(), outage=self.auth)
        self.assertEqual(verdict["verdict"], readiness.APPROVED_OUTAGE)
        self.assertTrue(verdict["covered"])
        self.assertEqual(verdict["outage"]["digest"], self.auth.digest)

    def test_without_authorization_single_path_traffic_still_blocks(self):
        verdict = readiness.evaluate(outage_observation(), operator=OPERATOR, reason="t", now=timezone.now())
        self.assertEqual(verdict["verdict"], readiness.BLOCKED)

    def test_lossless_workload_on_device_is_never_covered(self):
        verdict = readiness.evaluate(outage_observation(lossless_on_device=True), operator=OPERATOR, reason="t", now=timezone.now(),
                                     outage=self.auth)
        self.assertEqual(verdict["verdict"], readiness.BLOCKED)
        self.assertIn("LOSSLESS_FLOW_ON_DEVICE", [b["code"] for b in verdict["blockers"]])

    def test_blind_spot_is_never_covered_by_an_outage(self):
        verdict = readiness.evaluate(outage_observation(blind=("R4 unreadable",)), operator=OPERATOR, reason="t", now=timezone.now(),
                                     outage=self.auth)
        self.assertEqual(verdict["verdict"], readiness.BLOCKED)

    def test_traffic_moved_excludes_only_outage_workloads(self):
        observation = outage_observation(lossless_on_device=True)
        still = readiness.traffic_moved(observation, outage_workloads=(OUTAGE_WORKLOAD,))
        self.assertTrue(still and all(label.startswith("H1->H2") for label in still))

    def test_traffic_moved_without_outage_reports_every_flow(self):
        self.assertTrue(any(label.startswith("H5->") for label in readiness.traffic_moved(outage_observation())))


class StubObserverTests(TestCase):
    def setUp(self):
        approver()
        self.auth = outage.authorize("R1", requested_by=OPERATOR, document=scope("R1"))[0]
        self.device = L.adopt("R1", role="router").device

    def observer(self, received=3):
        def icmp(source, destination, family, count=3):  # pylint: disable=unused-argument
            return {"sent": 3, "received": received if source == "H5" else 3, "run": "t"}

        reader = lambda device: SimpleExecutor()  # noqa: E731
        return rt.StubObserver(executor_factory=reader, icmp=icmp, authorization=self.auth)

    def test_single_homed_stub_proves_lossless_flows_off_the_device(self):
        with mock.patch.object(rt, "single_homed", return_value=True):
            observation = self.observer().observe("R1")
        lossless = [f for f in observation.flows if f.workload == LOSSLESS_WORKLOAD]
        self.assertTrue(lossless and all(f.on_device is False for f in lossless))
        self.assertTrue(all(f.on_device is True for f in observation.flows if f.workload == OUTAGE_WORKLOAD))

    def test_multi_homed_device_cannot_prove_lossless_flows_off_it(self):
        with mock.patch.object(rt, "single_homed", return_value=False):
            observation = self.observer().observe("R1")
        self.assertTrue(all(f.on_device is None for f in observation.flows if f.workload == LOSSLESS_WORKLOAD))

    def test_interrupted_outage_flow_reads_quiesced_not_unknown(self):
        with mock.patch.object(rt, "single_homed", return_value=True):
            observation = self.observer(received=0).observe("R1")
        self.assertTrue(all(f.activity == model.QUIESCED for f in observation.flows if f.workload == OUTAGE_WORKLOAD))

    def test_no_scope_is_a_blind_spot(self):
        observer = self.observer()
        observer.authorization = None
        self.assertTrue(observer.observe("R1").blind_spots)


class SimpleExecutor:
    def connect(self):
        return None

    def close(self):
        return None

    def show(self, command):
        if command == "show running-config":
            return "interface Ethernet1\n   ip address 10.254.96.2/29\n!\nend\n"
        return "{}"


class RunnerProbeTests(SimpleTestCase):
    FLOW = {"source": "H1", "destination": "H2", "family": "IPV4", "protocol": "ICMP", "through": []}

    def test_probe_aggregates_lossless_samples(self):
        probe = rt.RunnerProbe([self.FLOW], icmp=lambda *a, **k: {"sent": 3, "received": 3, "run": "t"}, start=False)
        probe.sample(self.FLOW)
        measurement = probe.stop()
        self.assertEqual(measurement["H1->H2 IPV4"], {"sent": 3, "received": 3})
        self.assertEqual(readiness.loss_findings(measurement), [])

    def test_unmeasured_probe_is_never_zero_loss(self):
        probe = rt.RunnerProbe([self.FLOW], icmp=lambda *a, **k: None, start=False)
        self.assertTrue(readiness.loss_findings(probe.stop()))

    def test_lost_packet_fails_the_postcheck(self):
        probe = rt.RunnerProbe([self.FLOW], icmp=lambda *a, **k: {"sent": 3, "received": 2, "run": "t"}, start=False)
        probe.sample(self.FLOW)
        self.assertTrue(readiness.loss_findings(probe.stop()))


class OutageServiceTests(TestCase):
    """The service binds the authorization into the approved readiness and re-checks it at approve and execute."""

    def setUp(self):
        approver()
        self.device = L.adopt("R1", role="router").device
        self.fake = H.session()
        self.document = scope()

    def runtime(self, probe=None, document=None):
        base = H.runtime(self.fake, H.FakeObserver(outage_observation()))
        base.outage = lambda name, requested_by: outage.authorize(name, requested_by=requested_by, document=document or self.document)
        base.probe_factory = (lambda flows=(): probe) if probe is not None else None
        return base

    def evaluated(self, runtime):
        record = svc.request(self.device, actor=OPERATOR, reason="re-onboard").record
        svc.evaluate(record, actor=OPERATOR, runtime=runtime)
        record.refresh_from_db()
        return record

    def installed(self, document=None):
        """Stand-in for the root-installed scope file (``outage.read``) that approve re-validates."""
        installed = document or self.document
        return mock.patch.object(outage, "authorize",
                                 lambda name, requested_by, **_: ORIGINAL(name, requested_by=requested_by, document=installed))

    def test_evaluate_with_authorization_is_ready_as_approved_outage(self):
        record = self.evaluated(self.runtime())
        self.assertEqual(record.state, models.DecommissionState.READY)
        self.assertEqual(record.readiness_mode, models.DecommissionReadiness.APPROVED_OUTAGE)
        self.assertFalse(record.plan["transition"])

    def test_evaluate_without_authorization_blocks(self):
        runtime = self.runtime()
        runtime.outage = None
        record = self.evaluated(runtime)
        self.assertEqual(record.state, models.DecommissionState.BLOCKED)

    def test_approve_accepts_the_same_installed_authorization(self):
        record = self.evaluated(self.runtime())
        with self.installed():
            result = svc.approve(record, actor=APPROVER, confirmation=record.plan_hash)
        self.assertTrue(result.ok, result.codes)

    def test_approve_refuses_when_the_installed_authorization_changed(self):
        record = self.evaluated(self.runtime())
        changed = scope()
        changed["change"] = "CHG-OTHER"
        with self.installed(changed):
            result = svc.approve(record, actor=APPROVER, confirmation=record.plan_hash)
        self.assertIn("DECOMMISSION_OUTAGE_UNAUTHORIZED", result.codes)

    def test_execute_with_lossless_probe_succeeds(self):
        runtime = self.runtime(probe=H.FakeProbe({"H1->H2 IPV4": {"sent": 9, "received": 9}}))
        record = self.evaluated(runtime)
        with self.installed():
            svc.approve(record, actor=APPROVER, confirmation=record.plan_hash)
        record.refresh_from_db()
        result = svc.execute(record, actor=OPERATOR, confirmation=record.plan_hash, runtime=runtime)
        self.assertTrue(result.ok, result.codes)
        self.assertEqual(result.record.transition["outage"]["digest"], record.readiness["outage"]["digest"])

    def test_execute_rolls_back_on_lossless_loss(self):
        runtime = self.runtime(probe=H.FakeProbe({"H1->H2 IPV4": {"sent": 9, "received": 8}}))
        record = self.evaluated(runtime)
        with self.installed():
            svc.approve(record, actor=APPROVER, confirmation=record.plan_hash)
        record.refresh_from_db()
        result = svc.execute(record, actor=OPERATOR, confirmation=record.plan_hash, runtime=runtime)
        self.assertFalse(result.ok)
        self.assertEqual(result.record.state, models.DecommissionState.ROLLED_BACK)

    def test_execute_refuses_when_authorization_no_longer_installed(self):
        runtime = self.runtime()
        record = self.evaluated(runtime)
        with self.installed():
            svc.approve(record, actor=APPROVER, confirmation=record.plan_hash)
        record.refresh_from_db()
        runtime.outage = lambda name, requested_by: (None, [])
        result = svc.execute(record, actor=OPERATOR, confirmation=record.plan_hash, runtime=runtime)
        self.assertIn("DECOMMISSION_OUTAGE_UNAUTHORIZED", result.codes)


ORIGINAL = outage.authorize


class DecommissionTransportTests(TestCase):
    """An executing, approved decommission keeps the pinned transport usable for its own run (and its compensation)."""

    def setUp(self):
        from core.services.devices import lifecycle

        self.device = L.adopt("R1", role="router").device
        self.record = models.DecommissionRecord.objects.create(device=self.device, reason="t", requested_by=OPERATOR, approved_by=APPROVER,
                                                               state=models.DecommissionState.APPROVED)
        result = lifecycle.transition(self.device, models.DeviceLifecycleState.DECOMMISSION_PENDING, actor=OPERATOR,
                                      evidence={"decommission": self.record.record_id})
        self.assertTrue(result.ok, result.codes)
        self.device.refresh_from_db()

    def test_executing_approved_decommission_keeps_transport(self):
        models.DecommissionRecord.objects.filter(pk=self.record.pk).update(state=models.DecommissionState.DECOMMISSIONING)
        self.assertTrue(transport._decommission_executing(self.device))  # pylint: disable=protected-access
        self.assertNotIn("LIFECYCLE_STATE", transport.problems(self.device))

    def test_pending_without_executing_approved_record_has_no_transport(self):
        self.assertFalse(transport._decommission_executing(self.device))  # pylint: disable=protected-access   (APPROVED, not running)
        self.assertIn("LIFECYCLE_STATE", transport.problems(self.device))


class DirectSymbolTests(TestCase):
    """One direct accepting and one direct refusing case for every new public symbol (Lab 7 governance)."""

    def setUp(self):
        approver()

    def test_scope_path_uses_the_configured_setting(self):
        with self.settings(NMAS_LIFECYCLE_LIVE_SCOPE_PATH="/etc/nmas/other-scope.json"):
            self.assertEqual(str(outage.scope_path()), "/etc/nmas/other-scope.json")

    def test_scope_path_without_setting_is_the_fixed_default(self):
        with self.settings(NMAS_LIFECYCLE_LIVE_SCOPE_PATH=""):
            self.assertEqual(str(outage.scope_path()), outage.DEFAULT_PATH)

    def test_relation_names_one_workload(self):
        self.assertEqual(outage.relation("H5", "WebServer"), OUTAGE_WORKLOAD)

    def test_relation_never_merges_distinct_endpoints(self):
        self.assertNotEqual(outage.relation("H5", "WebServer"), outage.relation("H1", "WebServer"))

    def test_authorization_summary_lists_workloads_and_ceiling(self):
        auth = outage.authorize("R1", requested_by=OPERATOR, document=scope())[0]
        summary = auth.summary()
        self.assertEqual(summary["outage_workloads"], [OUTAGE_WORKLOAD])
        self.assertEqual(summary["max_outage_seconds"], 3600)

    def test_authorization_without_lossless_flows_has_no_lossless_workloads(self):
        auth = outage.authorize("R1", requested_by=OPERATOR, document=scope(lossless=[]))[0]
        self.assertEqual(auth.lossless_workloads, ())
        self.assertEqual(auth.outage_workloads, (OUTAGE_WORKLOAD,))

    def test_read_accepts_a_root_owned_read_only_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump(scope(), handle)
        fake = mock.Mock(st_mode=0o100444, st_uid=0)
        try:
            with mock.patch.object(Path, "stat", return_value=fake):
                document, problems = outage.read(Path(handle.name))
            self.assertEqual(problems, [])
            self.assertEqual(document["change"], "CHG-TEST")
        finally:
            os.unlink(handle.name)

    def test_read_refuses_a_group_writable_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump(scope(), handle)
        try:
            with mock.patch.object(Path, "stat", return_value=mock.Mock(st_mode=0o100464, st_uid=0)):
                document, problems = outage.read(Path(handle.name))
            self.assertIsNone(document)
            self.assertEqual(problems[0]["code"], "OUTAGE_SCOPE_INSECURE")
        finally:
            os.unlink(handle.name)

    def test_management_interfaces_protects_the_vrf_parent(self):
        self.assertEqual(sorted(eos.management_interfaces(ManagementParentInterfaceTests.CONFIG, [])), ["Ethernet1", "Ethernet1.251"])

    def test_management_interfaces_without_management_vrf_is_empty(self):
        self.assertEqual(eos.management_interfaces("interface Ethernet2\n   ip address 10.0.0.1/31\n!\nend\n", ["10.9.9.9"]), [])

    def test_management_addresses_include_approved_path_endpoints(self):
        device = L.adopt("R1", role="router").device
        with mock.patch.object(models.ManagementPath.objects, "filter",
                               return_value=[mock.Mock(endpoint_address="10.254.251.2")]):
            self.assertIn("10.254.251.2", rt.management_addresses(device))

    def test_management_addresses_without_paths_or_transport_is_empty(self):
        device = L.adopt("R1", role="router").device
        self.assertEqual(rt.management_addresses(device), [])

    def test_single_homed_with_one_upstream(self):
        with mock.patch("core.services.decommission.dependencies._upstreams", return_value={"R4"}):
            self.assertTrue(rt.single_homed(object()))

    def test_single_homed_refuses_two_upstreams(self):
        with mock.patch("core.services.decommission.dependencies._upstreams", return_value={"R4", "R5"}):
            self.assertFalse(rt.single_homed(object()))

    def test_probe_label_names_source_destination_family(self):
        self.assertEqual(rt.RunnerProbe.label(RunnerProbeTests.FLOW), "H1->H2 IPV4")

    def test_probe_label_never_collides_across_families(self):
        v6 = {**RunnerProbeTests.FLOW, "family": "IPV6"}
        self.assertNotEqual(rt.RunnerProbe.label(RunnerProbeTests.FLOW), rt.RunnerProbe.label(v6))

    def test_probe_sample_records_one_measurement(self):
        probe = rt.RunnerProbe([RunnerProbeTests.FLOW], icmp=lambda *a, **k: {"sent": 3, "received": 3, "run": "t"}, start=False)
        probe.sample(RunnerProbeTests.FLOW)
        self.assertEqual(probe.counts["H1->H2 IPV4"]["runs"], 1)

    def test_probe_sample_refused_by_runner_is_unmeasured(self):
        probe = rt.RunnerProbe([RunnerProbeTests.FLOW], icmp=lambda *a, **k: None, start=False)
        probe.sample(RunnerProbeTests.FLOW)
        self.assertEqual(probe.counts["H1->H2 IPV4"]["unmeasured"], 1)

    def test_production_runtime_wires_outage_and_probe(self):
        runtime = rt.production_runtime()
        self.assertIs(runtime.outage, outage.authorize)
        self.assertIsInstance(runtime.observer, rt.StubObserver)
        self.assertIsInstance(runtime.probe_factory(()), rt.RunnerProbe)

    def test_production_runtime_probe_without_flows_is_not_started(self):
        probe = rt.production_runtime().probe_factory(())
        self.assertFalse(probe._thread.is_alive())  # pylint: disable=protected-access
        self.assertTrue(readiness.loss_findings(probe.stop()))

    def test_write_authorized_not_while_pending_without_nmas_admission(self):
        device = L.adopt("R1", role="router").device
        self.assertFalse(transport.write_authorized(device))


class DecommissionCommandTests(TestCase):
    def setUp(self):
        approver()
        self.device = L.adopt("R1", role="router").device

    def test_status_reports_the_device_records(self):
        from io import StringIO
        from django.core.management import call_command

        svc.request(self.device, actor=OPERATOR, reason="re-onboard")
        out = StringIO()
        call_command("nmas_decommission", "status", "--device", "R1", stdout=out)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["records"][0]["state"], models.DecommissionState.REQUESTED)

    def test_outage_without_installed_scope_is_refused(self):
        from io import StringIO
        from django.core.management import call_command

        out = StringIO()
        with self.settings(NMAS_LIFECYCLE_LIVE_SCOPE_PATH="/nonexistent/scope.json"), self.assertRaises(SystemExit):
            call_command("nmas_decommission", "outage", "--device", "R1", "--requested-by", OPERATOR, stdout=out)
        self.assertIn("OUTAGE_SCOPE_ABSENT", out.getvalue())

    def test_evaluate_without_runtime_is_blocked(self):
        from io import StringIO
        from django.core.management import call_command

        record = svc.request(self.device, actor=OPERATOR, reason="re-onboard").record
        out = StringIO()
        with self.settings(NMAS_DECOMMISSION_RUNTIME=""), self.assertRaises(SystemExit):
            call_command("nmas_decommission", "evaluate", "--record", record.record_id, "--actor", OPERATOR, stdout=out)
        self.assertIn("DECOMMISSION_RUNTIME_UNAVAILABLE", out.getvalue())

    def test_unknown_record_is_refused(self):
        from django.core.management import call_command
        from django.core.management.base import CommandError

        with self.assertRaises(CommandError):
            call_command("nmas_decommission", "evaluate", "--record", "DCM-999999", "--actor", OPERATOR)


class ConfiguredRuntimeTests(SimpleTestCase):
    def test_configured_runtime_from_the_deployment_environment(self):
        with self.settings(NMAS_DECOMMISSION_RUNTIME=""), mock.patch.dict(os.environ, {
                "NMAS_DECOMMISSION_RUNTIME": "core.services.decommission.runtime.production_runtime"}):
            self.assertIsInstance(svc.configured_runtime().observer, rt.StubObserver)

    def test_configured_runtime_without_setting_or_environment_is_none(self):
        with self.settings(NMAS_DECOMMISSION_RUNTIME=""), mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NMAS_DECOMMISSION_RUNTIME", None)
            self.assertIsNone(svc.configured_runtime())
