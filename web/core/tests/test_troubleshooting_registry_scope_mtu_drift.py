"""Troubleshooter scope = every NMAS-managed device (re-resolved each pass) and deterministic MTU-drift intake.

* ``device_scope`` derives scope from the shared resolver minus devices the registry knows only as decommissioned / withdrawn, reads a
  device without a console through its commissioning transport (READ purpose) and takes a registry device's intent from NetBox.
* ``faults`` classifies an interface MTU below the platform default that intent requires as ``MTU_DRIFT`` and decides a human-approved
  ``mtu_change`` (never pre-authorizable); the intake opens one case and NMAS proposes REM-IFACE-MTU-DEFAULT itself.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest import mock

from django.test import SimpleTestCase, TestCase

from core import models
from core.services.devices import lifecycle
from core.services.troubleshooting import device_scope, faults, intake
from core.services.troubleshooting.runbooks import hc

T0 = datetime(2026, 12, 1, 9, 0, 0, tzinfo=timezone.utc)
CEOS_DOC = {"interfaces": {"Loopback0": {"interfaceStatus": "connected", "lineProtocolStatus": "up", "mtu": 1400},
                           "Ethernet1": {"interfaceStatus": "connected", "lineProtocolStatus": "up", "mtu": 1500},
                           "Management0": {"interfaceStatus": "connected", "lineProtocolStatus": "up", "mtu": 1500}}}


def sample(interface="Loopback0", mtu=1400, device="R1"):
    return faults.InterfaceSample(device=device, interface=interface, at=T0, admin="up", oper="up", link_status="connected",
                                  protocol="up", mtu=mtu)


class MtuClassificationTests(SimpleTestCase):
    def test_interface_samples_returns_the_observed_mtu(self):
        rows = {s.interface: s.mtu for s in faults.interface_samples("R1", CEOS_DOC, T0)}
        self.assertEqual(rows, {"Loopback0": 1400, "Ethernet1": 1500})                 # Management is skipped

    def test_default_mtu_returns_the_platform_default_per_interface_type(self):
        self.assertEqual((faults.default_mtu("Loopback0"), faults.default_mtu("Vlan30"), faults.default_mtu("Ethernet1")), (65535, 1500, 1500))

    def test_mtu_drift_returns_the_reason_for_an_override_below_the_default(self):
        self.assertIn("below the platform default 65535", faults.mtu_drift(sample(), "default"))
        self.assertIn("intent states mtu 9000", faults.mtu_drift(sample("Ethernet1", 1500), 9000))

    def test_mtu_drift_is_empty_without_evidence_or_when_matching_intent(self):
        for s, intended in ((sample(mtu=None), "default"), (sample(), None), (sample("Ethernet1", 9214), "default"),
                            (sample("Ethernet1", 1500), "default"), (sample("Ethernet1", 9000), 9000)):
            self.assertEqual(faults.mtu_drift(s, intended), "", (s.interface, s.mtu, intended))

    def test_classify_interface_returns_mtu_drift_confirmed(self):
        cl = faults.classify_interface(sample(), "up", None, now=T0, intended_mtu="default")
        self.assertEqual((cl.category, cl.condition_confirmed, cl.cause_status), (faults.MTU_DRIFT, True, faults.CAUSE_CONFIRMED))
        self.assertEqual((cl.evidence["observed_mtu"], cl.evidence["intended_mtu"]), (1400, "default"))

    def test_classify_interface_never_reports_mtu_drift_over_an_admin_mismatch(self):
        down = faults.InterfaceSample(device="R1", interface="Ethernet1", at=T0, admin="down", oper="down", link_status="disabled",
                                      protocol="down", mtu=1400)
        self.assertEqual(faults.classify_interface(down, "up", None, now=T0, intended_mtu="default").category, faults.ADMIN_STATE_MISMATCH)

    def test_decide_returns_a_human_approved_mtu_change_for_default_intent(self):
        decision = faults.decide(faults.classify_interface(sample(), "up", None, now=T0, intended_mtu="default"),
                                 policy_lookup=lambda op: {"id": "POL-ANY"})           # no standing policy may cover mtu_change
        self.assertEqual((decision["outcome"], decision["operation"]),
                         (faults.PROPOSE_FOR_APPROVAL, {"kind": "mtu_change", "device": "R1", "interface": "Loopback0", "intended_state": "mtu_default"}))
        self.assertTrue(decision["requires_human"])

    def test_decide_escalates_an_mtu_drift_against_explicit_intent_without_operation(self):
        decision = faults.decide(faults.classify_interface(sample("Ethernet1", 1500), "up", None, now=T0, intended_mtu=9000))
        self.assertEqual((decision["outcome"], decision["operation"]), (faults.DIAGNOSE_AND_ESCALATE, None))

    def test_decide_returns_the_drifted_end_of_a_link_classification(self):
        drift = faults.classify_interface(sample("Ethernet1", 1400), "up", None, now=T0, intended_mtu="default")
        healthy = faults.classify_interface(sample("Ethernet3", 1500, device="S4"), "up", None, now=T0, intended_mtu="default")
        decision = faults.decide(faults.classify_link([healthy, drift]))
        self.assertEqual(decision["operation"]["device"], "R1")


class ScopeTests(TestCase):
    MANAGED = {"R1": {"container": "clab-srlceos01-R1"}, "R6": {}, "R9": {}, "OLD": {"container": "clab-srlceos01-OLD"}}

    def register(self, name, *, withdrawn=False):
        device = lifecycle.register_device(name=name, platform="arista_ceos", role="router", actor="olivia").device
        if withdrawn:                                                   # removed through the lifecycle API (terminal WITHDRAWN)
            self.assertTrue(lifecycle.withdraw(device, actor="olivia", reason="removed from the network").ok)
        return device

    def test_devices_returns_every_managed_device_and_drops_removed_ones(self):
        self.register("R6")
        self.register("OLD", withdrawn=True)
        with mock.patch.object(device_scope, "managed", return_value=self.MANAGED):
            self.assertEqual(device_scope.devices(), ("R1", "R6", "R9"))
            self.register("OLD")                                                         # re-admitted under the same name
            self.assertEqual(device_scope.devices(), ("OLD", "R1", "R6", "R9"))

    def test_console_returns_the_resolver_container_or_empty(self):
        with mock.patch.object(device_scope, "managed", return_value=self.MANAGED):
            self.assertEqual((device_scope.console("R1"), device_scope.console("R6")), ("clab-srlceos01-R1", ""))

    def test_netbox_interfaces_returns_intent_of_a_registered_device(self):
        self.register("R6")
        rows = {"status": "available", "data": [{"device": "R6", "name": "Ethernet1", "enabled": True, "mtu": None},
                                                {"device": "R6", "name": "Ethernet2", "enabled": False, "mtu": 9000}]}
        with mock.patch("core.services.nsot_service.get_interfaces", return_value=rows), \
                mock.patch.object(device_scope, "in_inventory", return_value=False):
            self.assertEqual(hc._intended_mtus("R6"), {"Ethernet1": "default", "Ethernet2": 9000})          # pylint: disable=protected-access
            self.assertEqual(hc._intended_admin_states("R6"), {"Ethernet1": "up", "Ethernet2": "down"})      # pylint: disable=protected-access

    def test_netbox_interfaces_without_registration_or_source_is_none(self):
        unavailable = {"status": "unavailable", "data": []}
        with mock.patch("core.services.nsot_service.get_interfaces", return_value=unavailable) as source, \
                mock.patch.object(device_scope, "in_inventory", return_value=False):
            self.assertIsNone(device_scope.netbox_interfaces("R6"))                    # not registered: NetBox never asked
            source.assert_not_called()
            self.register("R6")
            self.assertIsNone(device_scope.netbox_interfaces("R6"))                    # source unavailable: unknown intent

    def test_transport_json_returns_the_document_and_closes_the_session(self):
        self.register("R6")
        conn = mock.Mock(send_command=mock.Mock(return_value='{"interfaces": {}}'))
        with mock.patch("core.services.commissioning.transport.problems", return_value=[]), \
                mock.patch("core.services.commissioning.transport.read_connection", return_value=conn) as read:
            self.assertEqual(device_scope.transport_json("R6", "show interfaces"), {"interfaces": {}})
        read.assert_called_once_with({"name": "R6", "platform": "ceos"})
        conn.send_command.assert_called_once_with("show interfaces | json")
        conn.disconnect.assert_called_once_with()

    def test_transport_json_refuses_an_unauthorized_or_failing_device(self):
        self.register("R6")
        with mock.patch("core.services.commissioning.transport.problems", return_value=["IDENTITY_UNVERIFIED"]), \
                mock.patch("core.services.commissioning.transport.read_connection") as read:
            self.assertIsNone(device_scope.transport_json("R6", "show interfaces"))
        read.assert_not_called()
        with mock.patch("core.services.commissioning.transport.problems", return_value=[]), \
                mock.patch("core.services.commissioning.transport.read_connection", side_effect=RuntimeError("CONNECTION_FAILED")):
            self.assertIsNone(device_scope.transport_json("R6", "show interfaces"))


class IntakeScopeTests(SimpleTestCase):
    def test_from_settings_returns_dynamic_scope_unless_a_list_is_pinned(self):
        with self.settings(NMAS_TS_INTAKE_DEVICES=None, NMAS_TS_INTAKE_ROUTING_DEVICES=None):
            cfg = intake.IntakeConfig.from_settings()
        self.assertEqual((cfg.dynamic_scope, cfg.routing_devices), (True, ()))
        with self.settings(NMAS_TS_INTAKE_DEVICES="R1,R2", NMAS_TS_INTAKE_ROUTING_DEVICES=None):
            cfg = intake.IntakeConfig.from_settings()
        self.assertEqual((cfg.dynamic_scope, cfg.devices, cfg.routing_devices), (False, ("R1", "R2"), intake.DEFAULT_ROUTING_DEVICES))

    def test_scope_devices_returns_the_registry_scope_each_pass(self):
        engine = intake.Intake(cfg=intake.IntakeConfig(dynamic_scope=True))
        with mock.patch.object(device_scope, "devices", side_effect=[("R1", "R6"), ("R1", "R6", "R9"), ("R1", "R9")]):
            self.assertEqual([engine.scope_devices() for _ in range(3)], [("R1", "R6"), ("R1", "R6", "R9"), ("R1", "R9")])

    def test_routing_scope_returns_lab_routers_and_transport_devices(self):
        engine = intake.Intake(cfg=intake.IntakeConfig(dynamic_scope=True))
        consoles = {"R1": "c-R1", "S3": "c-S3", "R6": ""}
        with mock.patch.object(device_scope, "devices", return_value=("R1", "R6", "S3")), \
                mock.patch.object(device_scope, "console", side_effect=consoles.get):
            self.assertEqual(engine.routing_scope(), ("R1", "R6"))

    def test_read_device_returns_samples_over_the_transport_without_a_console(self):
        cfg = intake.IntakeConfig(dynamic_scope=True)
        with mock.patch.object(device_scope, "console", return_value=""), \
                mock.patch.object(device_scope, "transport_json", return_value=CEOS_DOC) as read, \
                mock.patch.object(intake, "_cli_json") as console:
            rows = intake.read_device("R6", cfg)
        read.assert_called_once_with("R6", "show interfaces")
        console.assert_not_called()
        self.assertEqual({(s.interface, s.mtu) for s in rows}, {("Loopback0", 1400), ("Ethernet1", 1500)})
        self.assertTrue(all("commissioning transport" in s.source for s in rows))

    def test_read_config_admin_without_a_console_is_none(self):
        with mock.patch.object(device_scope, "console", return_value=""), mock.patch("subprocess.run") as run:
            self.assertIsNone(intake.read_config_admin("R6", "Ethernet1", intake.IntakeConfig(dynamic_scope=True)))
        run.assert_not_called()


class MtuIntakeTests(TestCase):
    def test_mtu_drift_is_confirmed_then_nmas_proposes_the_mtu_script(self):
        mtu = {"Loopback0": 65535}

        def read(device, cfg):
            return [sample("Loopback0", mtu["Loopback0"]), sample("Ethernet1", 1500)]

        deps = intake.IntakeDeps(run_case=lambda actor, cid, d: None, open_handoff=mock.Mock(), dispatch=mock.Mock(return_value=True),
                                 notify=lambda s, b: None)
        engine = intake.Intake(cfg=intake.IntakeConfig(devices=("R1",), confirm_seconds=30), reader=read, deps=deps, _peers={},
                               intent=lambda d: {"Loopback0": "up", "Ethernet1": "up"},
                               mtu_intent=lambda d: {"Loopback0": "default", "Ethernet1": "default"})
        self.assertEqual(engine.poll(T0), [])                                           # healthy
        mtu["Loopback0"] = 1400
        self.assertEqual(engine.poll(T0 + timedelta(seconds=10)), [])                   # not yet confirmed
        out = engine.poll(T0 + timedelta(seconds=45))
        self.assertEqual([(o["fingerprint"], o["category"], o["decision"]) for o in out],
                         [("IFACE:R1:Loopback0", faults.MTU_DRIFT, faults.PROPOSE_FOR_APPROVAL)])
        plan = models.TsRemediationPlan.objects.get(record_id=out[0]["scripted_plan"])
        self.assertEqual((plan.approval["script"]["id"], plan.approval["proposed_by"], plan.operations),
                         ("REM-IFACE-MTU-DEFAULT", "nmas-script:REM-IFACE-MTU-DEFAULT",
                          [{"kind": "mtu_change", "device": "R1", "interface": "Loopback0", "intended_state": "mtu_default"}]))
        deps.open_handoff.assert_not_called()                                           # a covered fault needs no AI
        case = models.TsCase.objects.get(case_id=out[0]["case"])
        self.assertIn("interface MTU contrary to intent", case.title)


class OpsStatusScopeTests(SimpleTestCase):
    def test_ops_status_returns_the_dynamic_intake_scope(self):
        with mock.patch.object(device_scope, "devices", return_value=("R1", "R6", "S5")):
            self.assertEqual(intake.Intake(cfg=intake.IntakeConfig(dynamic_scope=True)).scope_devices(), ("R1", "R6", "S5"))


class ScopeDirectCases(TestCase):
    """Single-polarity direct cases for the device_scope helpers and faults.default_mtu (test-governance)."""

    def register(self, name):
        return lifecycle.register_device(name=name, platform="arista_ceos", role="router", actor="olivia").device

    def test_managed_returns_the_resolver_view(self):
        with mock.patch("core.services.health.inventory.managed_devices", return_value={"R1": {}}):
            self.assertEqual(device_scope.managed(), {"R1": {}})

    def test_removed_returns_names_known_only_as_withdrawn(self):
        self.assertTrue(lifecycle.withdraw(self.register("OLD"), actor="olivia", reason="removed").ok)
        self.register("R6")
        self.assertEqual(device_scope.removed({"OLD", "R6", "R1"}), {"OLD"})

    def test_removed_is_empty_for_unknown_names(self):
        self.assertEqual(device_scope.removed({"R404"}), set())

    def test_console_of_an_unknown_device_is_empty(self):
        with mock.patch.object(device_scope, "managed", return_value={}):
            self.assertEqual(device_scope.console("R404"), "")

    def test_registry_device_returns_the_live_row(self):
        device = self.register("R6")
        self.assertEqual(device_scope.registry_device("R6").pk, device.pk)

    def test_registry_device_of_a_withdrawn_device_is_none(self):
        self.assertTrue(lifecycle.withdraw(self.register("OLD"), actor="olivia", reason="removed").ok)
        self.assertIsNone(device_scope.registry_device("OLD"))

    def test_transport_problems_returns_the_transport_answer(self):
        device = self.register("R6")
        with mock.patch("core.services.commissioning.transport.problems", return_value=[]) as problems:
            self.assertEqual(device_scope.transport_problems("R6"), [])
        self.assertEqual(problems.call_args.args[0].pk, device.pk)

    def test_transport_problems_of_an_unregistered_device_is_not_registered(self):
        self.assertEqual(device_scope.transport_problems("R404"), ["NOT_REGISTERED"])

    def test_in_inventory_returns_true_for_a_tracked_device(self):
        with mock.patch("core.services.health.inventory.load_inventory", return_value={"network_devices": {"R1": {}}}):
            self.assertTrue(device_scope.in_inventory("R1"))

    def test_in_inventory_is_false_for_an_unknown_device(self):
        with mock.patch("core.services.health.inventory.load_inventory", return_value={"network_devices": {"R1": {}}}):
            self.assertFalse(device_scope.in_inventory("R404"))

    def test_netbox_interfaces_returns_enabled_and_mtu(self):
        self.register("R6")
        rows = {"status": "available", "data": [{"device": "R6", "name": "Ethernet1", "enabled": True, "mtu": 9000}]}
        with mock.patch("core.services.nsot_service.get_interfaces", return_value=rows), \
                mock.patch.object(device_scope, "in_inventory", return_value=False):
            self.assertEqual(device_scope.netbox_interfaces("R6"), {"Ethernet1": {"enabled": True, "mtu": 9000}})

    def test_default_mtu_of_an_unknown_interface_type_is_1500(self):
        self.assertEqual(faults.default_mtu("Tunnel9"), 1500)
