"""Direct positive / negative cases for the production-lineage reconciliation (Lab 8 overlay + RECONCILED_AS_ENFORCED).

Each public symbol the reconciliation brought from production into this repository is called directly from a test whose
name states the intended outcome: the governance tracer links a symbol only to the test frame that calls it.
"""

import importlib.util
import json
import subprocess
import tempfile
from datetime import datetime, timezone as tz
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from django.conf import settings
from django.test import SimpleTestCase, override_settings

from core.services.execution.codes import Outcome
from core.services.infrastructure import ssh_telemetry as t
from core.services.isolation import enforced_reconciliation as er

AT = datetime(2026, 12, 1, 12, 0, tzinfo=tz.utc)
UP = {"interfaceStatus": "connected", "lineProtocolStatus": "up",
      "interfaceCounters": {"inOctets": 10, "outOctets": 20, "inTotalPkts": 1, "outTotalPkts": 2, "totalInErrors": 1,
                            "totalOutErrors": 2, "inDiscards": 3, "outDiscards": 4}}


class StandardLineTests(SimpleTestCase):
    def test_standard_line_returns_the_gnmi_telemetry_point(self):
        line = t.standard_line({"device": "R6"}, {"cpu_total_pct": 12.7}, AT)
        self.assertTrue(line.startswith("gnmi_telemetry,device=R6 cpu_total_pct=12i "))

    def test_standard_line_without_fields_is_refused(self):
        with self.assertRaises(ValueError):
            t.standard_line({"device": "R6"}, {}, AT)


class InterfaceStateTests(SimpleTestCase):
    def test_interface_states_returns_admin_oper_and_error_totals(self):
        found = t.interface_states({"Ethernet1": UP, "Ethernet2": {"interfaceStatus": "disabled"}})
        self.assertEqual(found["Ethernet1"], {"admin_status": "UP", "oper_status": "UP", "errors": 3, "discards": 7})
        self.assertEqual(found["Ethernet2"]["admin_status"], "DOWN")

    def test_interface_states_missing_counters_report_zero_never_invented(self):
        self.assertEqual(t.interface_states({"Ethernet9": {}})["Ethernet9"],
                         {"admin_status": "UP", "oper_status": "DOWN", "errors": 0, "discards": 0})


class StandardPointsTests(SimpleTestCase):
    def test_standard_points_returns_identity_cpu_memory_and_interface_points(self):
        points = t.standard_points("R6", "ceos", hostname="r6", cpu=5.0, mem_total_kb=100, mem_free_kb=40,
                                   interfaces={"Ethernet1": UP}, at=AT)
        self.assertEqual(len(points), 5)
        self.assertIn("mem_used_bytes=61440i", points[2])

    def test_standard_points_rejects_a_non_text_hostname(self):
        with self.assertRaises(TypeError):
            t.standard_points("R6", "ceos", hostname=True, cpu=5.0, mem_total_kb=100, mem_free_kb=40, interfaces={}, at=AT)


class Ipv6AddressTests(SimpleTestCase):
    def test_ipv6_addresses_returns_active_global_cidrs(self):
        payload = {"interfaces": {"Ethernet1": {"addresses": [{"address": "2001:db8::2", "subnet": "2001:db8::/64", "active": True}]}}}
        self.assertEqual(t.ipv6_addresses(payload), {"Ethernet1": ["2001:db8::2/64"]})

    def test_ipv6_addresses_without_an_active_address_is_empty(self):
        payload = {"interfaces": {"Ethernet1": {"addresses": [{"address": "2001:db8::2", "subnet": "2001:db8::/64", "active": False}]}}}
        self.assertEqual(t.ipv6_addresses(payload), {})
        self.assertEqual(t.ipv6_addresses(None), {})


class DeclaredHostTests(SimpleTestCase):
    def test_declared_hosts_returns_the_runtime_host_document(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "hosts.json"
            path.write_text(json.dumps({"hosts": {"H5": {"attached_to": "R7"}}}))
            self.assertEqual(t.declared_hosts(path), {"H5": {"attached_to": "R7"}})

    def test_declared_hosts_missing_or_malformed_document_is_empty(self):
        with tempfile.TemporaryDirectory() as root:
            self.assertEqual(t.declared_hosts(Path(root) / "absent.json"), {})
            bad = Path(root) / "hosts.json"
            bad.write_text("{not json")
            self.assertEqual(t.declared_hosts(bad), {})


class HostAddressTests(SimpleTestCase):
    OUTPUT = ("2: eth1    inet 10.254.10.50/24 brd 10.254.10.255 scope global eth1\n"
              "2: eth1    inet6 2001:db8:254:10::50/64 scope global dynamic\n"
              "2: eth1    inet6 fe80::1/64 scope link\n")

    def test_host_addresses_returns_global_addresses_per_family(self):
        with mock.patch.object(t.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, self.OUTPUT, "")):
            self.assertEqual(t.host_addresses("nmas-demo-h5", "eth1"),
                             {"ipv4": ["10.254.10.50/24"], "ipv6": ["2001:db8:254:10::50/64"]})

    def test_host_addresses_unreadable_host_raises(self):
        with mock.patch.object(t.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "", "no such container")):
            with self.assertRaises(RuntimeError):
                t.host_addresses("nmas-demo-h5", "eth1")


class _Connection:
    OUTPUTS = {"show version | json": json.dumps({"memTotal": 1000, "memFree": 400, "uptime": 99.5, "version": "4.36.2F"}),
               "show interfaces | json": json.dumps({"interfaces": {"Ethernet1": UP}}),
               "show processes top once": "%Cpu(s):  3.0 us,  1.0 sy,  0.0 ni, 96.0 id,  0.0 wa",
               "show hostname | json": json.dumps({"hostname": "r6"}),
               "show ipv6 interface | json": "% No IPv6 configured interfaces"}

    def send_command(self, command):
        return self.OUTPUTS[command]

    def disconnect(self):
        return None


class CollectTests(SimpleTestCase):
    def test_collect_returns_real_points_for_an_authorized_ssh_target(self):
        device = SimpleNamespace(name="R6", device_id="DEV-000019", platform="arista_ceos")
        target = SimpleNamespace(device=device, collectors={"ssh": {"enabled": True}})
        query = mock.Mock()
        query.select_related.return_value.filter.return_value = [target]
        with mock.patch.object(t.models.MonitoringTarget, "objects", query), \
                mock.patch.object(t.transport, "problems", return_value=[]), \
                mock.patch.object(t.transport, "read_connection", return_value=_Connection()), \
                mock.patch.object(t, "declared_hosts", return_value={}):
            points, results = t.collect()
        self.assertEqual(results[0]["status"], "COLLECTED")
        self.assertEqual(results[0]["cpu_percent"], 4)
        self.assertEqual(results[0]["points"], len(points))


class StatusFileTests(SimpleTestCase):
    def test_status_path_returns_the_runtime_status_file(self):
        with mock.patch("core.services.infrastructure.monitoring.default_runtime_path", return_value=Path("/srv/rt/targets.json")):
            self.assertEqual(t.status_path(), Path("/srv/rt/ssh-telemetry-status.json"))

    def test_write_status_records_collected_devices_and_keeps_earlier_ones(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "status.json"
            t.write_status([{"device": "R6", "status": "COLLECTED", "at": "a", "cpu_percent": 3}], path)
            t.write_status([{"device": "R7", "status": "COLLECTED", "at": "b"}], path)
            self.assertEqual(set(t.read_status(path)), {"R6", "R7"})

    def test_write_status_never_records_a_failed_collection(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "status.json"
            t.write_status([{"device": "R6", "status": "TRANSPORT_NOT_AUTHORIZED"}], path)
            self.assertEqual(json.loads(path.read_text())["devices"], {})

    def test_read_status_returns_the_recorded_devices(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "status.json"
            path.write_text(json.dumps({"devices": {"R7": {"at": "x"}}}))
            self.assertEqual(t.read_status(path), {"R7": {"at": "x"}})

    def test_read_status_missing_or_malformed_file_is_empty(self):
        with tempfile.TemporaryDirectory() as root:
            self.assertEqual(t.read_status(Path(root) / "absent.json"), {})
            bad = Path(root) / "bad.json"
            bad.write_text("[")
            self.assertEqual(t.read_status(bad), {})


class _Runs:
    def __init__(self, runs):
        self.runs = runs

    def filter(self, **_kwargs):
        return self.runs


class InterruptedApplyRunTests(SimpleTestCase):
    def test_interrupted_apply_run_returns_the_single_interrupted_run(self):
        run = SimpleNamespace(outcome=Outcome.INTERRUPTED)
        policy = SimpleNamespace(apply_change_id=7, apply_change=SimpleNamespace(execution_runs=_Runs([run])))
        self.assertIs(er.interrupted_apply_run(policy), run)

    def test_interrupted_apply_run_without_a_single_interrupted_run_is_none(self):
        self.assertIsNone(er.interrupted_apply_run(SimpleNamespace(apply_change_id=None)))
        two = SimpleNamespace(apply_change_id=7, apply_change=SimpleNamespace(execution_runs=_Runs([object(), object()])))
        self.assertIsNone(er.interrupted_apply_run(two))


class ReconcileInterruptedApplyTests(SimpleTestCase):
    def test_reconcile_interrupted_apply_returns_an_already_reconciled_run(self):
        run = SimpleNamespace(run_id="5f0c", outcome=Outcome.INTERRUPTED)
        policy = SimpleNamespace(device=SimpleNamespace(device_id="DEV-000019"))
        with mock.patch.object(er, "interrupted_apply_run", return_value=run), \
                mock.patch.object(er, "is_reconciled_as_enforced", return_value=True):
            result = er.reconcile_interrupted_apply(policy, actor="dhruv", traffic=None)
        self.assertTrue(result.ok)
        self.assertEqual(result.detail, {"run_id": "5f0c", "already": True})

    def test_reconcile_interrupted_apply_refuses_without_an_interrupted_run(self):
        from core.services.isolation import service

        policy = SimpleNamespace(device=SimpleNamespace(device_id="DEV-000019"))
        refused = SimpleNamespace(ok=False)
        with mock.patch.object(er, "interrupted_apply_run", return_value=None), \
                mock.patch.object(service, "_refuse", return_value=refused) as refuse:
            self.assertIs(er.reconcile_interrupted_apply(policy, actor="dhruv", traffic=None), refused)
        self.assertEqual(refuse.call_args.args[2][0]["code"], "RECONCILE_RUN_NOT_INTERRUPTED")


def _collector_script():
    path = Path(settings.REPO_ROOT) / "labs" / "r4-r6-r7-demo" / "collect_lab8_telemetry.py"
    spec = importlib.util.spec_from_file_location("collect_lab8_telemetry", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Lab8CollectorScriptTests(SimpleTestCase):
    ENV = {"INFLUXDB_ORG": "nmas", "INFLUXDB_BUCKET": "network-monitoring", "INFLUXDB_TOKEN": "t0k"}

    def test_main_runs_collect_ssh_then_push_grafana_with_the_ingest_token(self):
        script = _collector_script()
        done = subprocess.CompletedProcess([], 0, "{}", "")
        with mock.patch.dict(script.os.environ, self.ENV, clear=True), \
                mock.patch.object(script.subprocess, "run", return_value=done) as run, \
                mock.patch("builtins.print"):
            script.main()
        actions = [call.args[0][3] for call in run.call_args_list]
        self.assertEqual(actions, ["collect-ssh", "push-grafana"])
        self.assertEqual(run.call_args_list[0].kwargs["env"]["NMAS_INFLUX_TOKEN"], "t0k")

    def test_main_runs_in_the_web_root_named_by_nmas_web_root(self):
        with mock.patch.dict("os.environ", {"NMAS_WEB_ROOT": "/srv/nmas/web"}):
            script = _collector_script()                                   # WEB is resolved at import
        self.assertEqual(script.WEB, Path("/srv/nmas/web"))
        done = subprocess.CompletedProcess([], 0, "{}", "")
        with mock.patch.dict(script.os.environ, self.ENV, clear=True), \
                mock.patch.object(script.subprocess, "run", return_value=done) as run, mock.patch("builtins.print"):
            script.main()
        self.assertEqual({call.kwargs["cwd"] for call in run.call_args_list}, {Path("/srv/nmas/web")})

    def test_main_without_nmas_web_root_uses_the_checkout_it_sits_in(self):
        with mock.patch.dict("os.environ", {"NMAS_WEB_ROOT": "  "}):
            script = _collector_script()
        self.assertEqual(script.WEB, Path(settings.REPO_ROOT) / "web")

    def test_main_missing_ingest_credentials_refuses_to_run(self):
        script = _collector_script()
        with mock.patch.dict(script.os.environ, {}, clear=True), mock.patch.object(script.subprocess, "run") as run:
            with self.assertRaises(SystemExit):
                script.main()
        run.assert_not_called()


@override_settings(DEMO_RUNTIME=None)
class DeclaredHostsDefaultTests(SimpleTestCase):
    def test_declared_hosts_without_a_runtime_directory_is_empty(self):
        self.assertEqual(t.declared_hosts(), {})
