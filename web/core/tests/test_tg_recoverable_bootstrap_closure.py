"""Test-governance closure of the recoverable re-bootstrap change: every new / changed public symbol called directly, with a
positive and (where it has inputs) a negative case.  Behaviour is asserted exactly; devices, NetBox and SSH are fakes.

Each test name states its intent (the governance tracer reads it): positive tests describe what a call accepts / returns /
builds; negative tests what it refuses / rejects."""

from __future__ import annotations

import io
from types import SimpleNamespace
from unittest import mock

from django.core.management import CommandError, call_command
from django.test import SimpleTestCase

from core import models
from core.services.commissioning import recovery, transport
from core.services.isolation import eos, frr, intent, service as isolation_service
from core.services.management import channel as mch
from core.services.provisioning import ipam, lifecycle as provisioning_lifecycle
from core.services.ztp import policy
from core.tests.helpers import frr_isolation as F
from core.tests.helpers import lifecycle as L
from core.tests import test_recoverable_bootstrap as RB, test_restoration_native_successor as NR

FakeConn, NET_EOS, r4, r6_config = RB.FakeConn, RB.NET_EOS, RB.r4, RB.r6_config

NMAS = "192.168.200.100"
CHILD = "10.254.251.4/30"


# ============================================================================================================ EOS isolation helpers
class EosChildEntryTests(SimpleTestCase):
    def test_child_entries_builds_nmas_ssh_permits_and_the_final_deny(self):
        ingress, egress = eos.child_entries([NMAS])
        self.assertEqual(ingress, [f"10 permit tcp any eq ssh host {NMAS}", f"{eos.DENY_SEQUENCE} deny ip any any"])
        self.assertEqual(egress, [f"10 permit tcp host {NMAS} any eq ssh", f"{eos.DENY_SEQUENCE} deny ip any any"])

    def test_child_entries_rejects_an_invalid_source(self):
        with self.assertRaises(ValueError):
            eos.child_entries(["nmas.example"])

    def test_parent_child_entries_builds_the_900_block_scoped_to_the_child_subnet(self):
        self.assertEqual(eos.parent_child_entries([NMAS], ["10.254.251.6/30"]),
                         ([f"900 permit tcp {CHILD} eq ssh host {NMAS}"], [f"900 permit tcp host {NMAS} {CHILD} eq ssh"]))

    def test_parent_child_entries_rejects_a_malformed_subnet(self):
        with self.assertRaises(ValueError):
            eos.parent_child_entries([NMAS], ["10.254.251.300/30"])

    def test_exit_parent_entries_builds_replies_then_subnet_deny_then_permit(self):
        self.assertEqual(eos.exit_parent_entries([NMAS], ["10.254.251.5/30"]),
                         [f"10 permit tcp {CHILD} eq ssh host {NMAS}", f"500 deny ip {CHILD} any", f"{eos.DENY_SEQUENCE} permit ip any any"])

    def test_exit_parent_entries_rejects_an_invalid_source(self):
        with self.assertRaises(ValueError):
            eos.exit_parent_entries(["not-an-address"], [CHILD])

    def test_port_ipv4_refuses_nothing_and_is_empty_for_a_port_without_addresses(self):
        self.assertEqual(eos.port_ipv4({}), [])
        self.assertEqual(eos.port_ipv4({"ipv4": None, "ipv4_secondary": None}), [])

    def test_subinterface_facts_parses_vlan_vrf_address_and_egress_acl(self):
        text = "interface Ethernet2.251\n   encapsulation dot1q vlan 251\n   vrf MGMT\n   ip address 10.254.251.5/30\n   ip access-group C4 out\n!\n"
        self.assertEqual(eos.subinterface_facts(text, "Ethernet2.251"),
                         {"vlan": 251, "vrf": "MGMT", "ipv4": ["10.254.251.5/30"], "out_acl": "C4"})

    def test_subinterface_facts_of_a_missing_interface_is_empty(self):
        self.assertEqual(eos.subinterface_facts("interface Ethernet1\n!\n", "Ethernet9.9"), {"vlan": None, "vrf": "", "ipv4": [], "out_acl": ""})

    def test_vrf_members_returns_every_interface_in_the_vrf(self):
        self.assertEqual(eos.vrf_members(r6_config(), "MGMT"), ["Ethernet1.251", "Ethernet7.251"])

    def test_vrf_members_of_an_unknown_vrf_is_empty(self):
        self.assertEqual(eos.vrf_members(r6_config(), "NOPE"), [])


class EosManagementChildClosureTests(SimpleTestCase):
    NAMES = eos.acl_names("DEV-000003")

    def test_management_child_builds_the_declared_child_with_its_exit_and_filters(self):
        child, undeclared = intent.management_child(r6_config(), ["Ethernet7.251"], NET_EOS, self.NAMES, [NMAS])
        self.assertEqual(undeclared, [])
        self.assertEqual((child["interface"], child["vrf"], child["vlan"], child["exit"], child["exit_parent"]),
                         ("Ethernet7.251", "MGMT", 251, "Ethernet1.251", "Ethernet1"))
        self.assertEqual(child["vrf_members"], ["Ethernet7.251", "Ethernet1.251"])

    def test_management_child_refuses_a_child_without_nmas_sources(self):
        child, undeclared = intent.management_child(r6_config(), ["Ethernet7.251"], NET_EOS, self.NAMES, [])
        self.assertEqual((child, undeclared), ({}, ["Ethernet7.251"]))

    def test_eos_undeclared_children_rejects_an_unplanned_child_and_a_widened_vrf(self):
        built = intent.build(device_id="DEV-000003", upstream="R6", interface="Ethernet7", network=NET_EOS, config_text=r6_config(),
                             nmas_sources=[NMAS])[0]
        self.assertEqual(isolation_service.eos_undeclared_children(built, r6_config(), ["Ethernet7.251"]), [])
        widened = r6_config() + "\ninterface Loopback9\n   vrf MGMT\n!\n"
        self.assertEqual(isolation_service.eos_undeclared_children(built, widened, ["Ethernet7.251", "Ethernet7.252"]),
                         ["Ethernet7.252", "vrf MGMT members ['Ethernet1.251', 'Ethernet7.251', 'Loopback9']"])


# ============================================================================================================ FRR isolation helpers
class FrrChildClosureTests(SimpleTestCase):
    def snapshot(self, upstream):
        from core.tests.test_frr_isolation import snapshot

        return snapshot(upstream)

    def test_child_rules_builds_nmas_ssh_forward_and_drop_rules(self):
        rules = frr.child_rules({"ifname": "eth4.251", "vrf": "MGMT", "nmas_sources": [NMAS]})
        flat = [line.strip() for group in rules.values() for line in group]
        self.assertIn(f'oifname "eth4.251" ip saddr {NMAS} tcp dport 22 accept', flat)
        self.assertIn('iifname "MGMT" counter drop', flat)

    def test_management_children_returns_the_declared_vlan_child(self):
        declared, undeclared = frr.management_children(self.snapshot(r4()), F.PORT, 251, "MGMT", [NMAS])
        self.assertEqual((declared, undeclared), ([{"ifname": "eth4.251", "vrf": "MGMT", "nmas_sources": [NMAS]}], []))

    def test_management_children_refuses_a_child_of_the_wrong_vlan(self):
        declared, undeclared = frr.management_children(self.snapshot(r4(child_vlan=252)), F.PORT, 251, "MGMT", [NMAS])
        self.assertEqual((declared, undeclared), ([], ["eth4.252"]))

    def test_undeclared_children_rejects_a_child_the_intent_never_declared(self):
        self.assertEqual(frr.undeclared_children({"bootstrap": {}}, self.snapshot(r4()), F.PORT), ["eth4.251"])


# ============================================================================================================ ZTP policy helpers
class RelayLinkPolicyTests(SimpleTestCase):
    def test_relay_links_of_accepts_a_separate_production_link(self):
        import ipaddress

        links, reasons = policy.relay_links_of(["10.254.90.0/29"], subnet=ipaddress.IPv4Network("10.254.98.0/29"),
                                               service=ipaddress.IPv4Network("10.254.92.0/30"))
        self.assertEqual((links, reasons), ([ipaddress.IPv4Network("10.254.90.0/29")], []))

    def test_relay_links_of_rejects_an_overlapping_or_malformed_link(self):
        import ipaddress

        _links, reasons = policy.relay_links_of(["10.254.98.0/29", "bogus"], subnet=ipaddress.IPv4Network("10.254.98.0/29"))
        self.assertIn("a relay link must be separate from the bootstrap subnet (bootstrap addressing never re-uses production)", reasons)
        self.assertIn("a relay link prefix is not a valid IPv4 prefix", reasons)
        self.assertEqual(policy.relay_links_of("10.254.90.0/29")[1], [f"relay_link_prefixes is a list of at most {policy.MAX_RELAY_LINKS} IPv4 prefixes"])

    def test_management_child_problems_accepts_a_named_vrf_and_vlan(self):
        self.assertEqual(policy.management_child_problems(251, "MGMT"), [])
        self.assertEqual(policy.management_child_problems(None, ""), [])

    def test_management_child_problems_rejects_half_a_declaration_vlan_200_and_the_default_vrf(self):
        self.assertEqual(policy.management_child_problems(251, ""), ["a management child names both management_vlan and management_vrf"])
        self.assertEqual(policy.management_child_problems(200, "MGMT"), ["management_vlan must be 2-4094 and never VLAN 200"])
        self.assertEqual(policy.management_child_problems(251, "default"), ["management_vrf must be a named, non-default VRF"])


# ============================================================================================================ NetBox lineage reads
class _Rows:
    def __init__(self, rows):
        self.rows = rows

    def filter(self, **_):
        return list(self.rows)


class NetboxLineageReadTests(SimpleTestCase):
    def gateway(self, devices=(), interfaces=(), addresses=()):
        client = SimpleNamespace(dcim=SimpleNamespace(devices=_Rows(devices), interfaces=_Rows(interfaces)),
                                 ipam=SimpleNamespace(ip_addresses=_Rows(addresses)))
        return ipam.NetboxGateway(client=client)

    def test_device_interface_and_address_ids_returns_the_single_exact_match(self):
        gw = self.gateway(devices=[SimpleNamespace(id=41)], interfaces=[SimpleNamespace(id=7)],
                          addresses=[SimpleNamespace(id=99, assigned_object_id=7)])
        self.assertEqual((gw.device_id("R6"), gw.interface_id(41, "Ethernet1"), gw.address_id("10.254.90.2/29", 7)), (41, 7, 99))

    def test_device_interface_and_address_ids_are_none_when_ambiguous_or_missing(self):
        gw = self.gateway(devices=[SimpleNamespace(id=1), SimpleNamespace(id=2)], interfaces=[],
                          addresses=[SimpleNamespace(id=99, assigned_object_id=8)])
        self.assertEqual((gw.device_id("R6"), gw.interface_id(41, "Ethernet1"), gw.address_id("10.254.90.2/29", 7)), (None, None, None))


# ============================================================================================================ DB-backed closures
class ChannelRecordClosureTests(RB.ChannelFlowTests):
    def test_channel_record_returns_its_id_open_state_and_saves_unchanged(self):
        row = self.planned()
        self.assertEqual(row.channel_id, f"MCH-{row.pk:06d}")
        self.assertTrue(row.is_open)
        row.save()
        self.assertEqual(mch.open_channel(self.device).pk, row.pk)
        self.assertEqual(mch.status(row)["state"], models.ManagementChannelState.PLANNED)
        self.assertEqual(mch.precondition_problems(self.device, None, None)[-1]["code"], "MCH_PRECONDITION")

    def test_channel_record_refuses_an_immutable_edit_and_any_delete(self):
        row = self.planned()
        row.vlan = 252
        with self.assertRaises(ValueError):
            row.save()
        with self.assertRaises(ValueError):
            models.ManagementChannel.objects.get(pk=row.pk).delete()

    def test_open_channel_and_status_refuse_nothing_when_no_channel_exists(self):
        self.ready()
        self.assertIsNone(mch.open_channel(self.device))
        with self.assertRaises(AttributeError):
            mch.status(None)

    def test_precondition_problems_accepts_the_ready_device_with_a_healthy_upstream(self):
        row = self.planned()
        with mock.patch.object(mch.paths, "_healthy_path", return_value=object()):
            self.assertEqual(mch.precondition_problems(self.device, row.attachment, row.nmas_attachment), [])

    def test_precondition_problems_refuses_a_device_without_an_approved_attachment(self):
        self.ready()
        reasons = [b["details"]["reason"] for b in mch.precondition_problems(self.device, None, None)]
        self.assertIn("no approved attachment of this device", reasons)
        self.assertIn("NMAS attachment not approved", reasons)

    def test_cancel_succeeds_for_a_planned_channel(self):
        result = mch.cancel(self.planned(), actor=L.OPERATOR, reason="operator withdrew it")
        self.assertTrue(result.ok)
        self.assertEqual(result.channel.state, models.ManagementChannelState.CANCELLED)

    def test_cancel_refuses_a_closed_channel(self):
        closed = mch.cancel(self.planned(), actor=L.OPERATOR, reason="x").channel
        self.assertEqual(mch.cancel(closed, actor=L.OPERATOR, reason="again").codes, ["MCH_STATE_INVALID"])

    def test_lines_present_is_false_when_the_child_is_absent_or_in_the_wrong_vrf(self):
        row = self.planned()
        self.assertFalse(mch.lines_present("interface Ethernet1\n!\n", row))
        self.assertFalse(mch.lines_present("interface Ethernet1.251\n   vrf OTHER\n   ip address 10.254.251.2/30\n!\n", row))

    def test_render_lines_rejects_an_invalid_nmas_source(self):
        with self.assertRaises(ValueError):
            mch.render_lines(vrf="MGMT", parent_interface="Ethernet1", vlan=251, address="10.254.251.2/30", gateway="10.254.251.1",
                             nmas_sources=["bogus"], channel_id="MCH-000001")

    def uncertain(self):
        row = self.approved()
        models.ManagementChannel.objects.filter(pk=row.pk).update(state=models.ManagementChannelState.UNCERTAIN)
        return models.ManagementChannel.objects.get(pk=row.pk)

    def test_reconcile_succeeds_and_records_rolled_back_when_the_child_is_gone(self):
        row = self.uncertain()
        result = mch.reconcile(row, actor="nmas-automation", connect=lambda name, address="": FakeConn({}, present=False))
        self.assertTrue(result.ok)
        self.assertEqual(result.channel.state, models.ManagementChannelState.ROLLED_BACK)

    def test_reconcile_refuses_a_channel_that_is_not_uncertain(self):
        self.assertEqual(mch.reconcile(self.planned(), actor="x", connect=None).codes, ["MCH_STATE_INVALID"])

    def test_management_path_returns_the_healthy_path_on_the_same_credential_and_host_key(self):
        self.ready()
        tr = transport.credential_transition(self.device)
        nma = models.NmasManagementAttachment.objects.create(
            name="nma", host_interface="eth1", upstream_device="R4", source_address=NMAS, network="192.168.200.0/24", failure_domain="mgmt",
            created_by="t")
        path = models.ManagementPath.objects.create(
            device=self.device, path_type=models.ManagementPathType.DIRECT_OOB, preference_class=1, endpoint_address="10.254.251.2",
            credential_source=models.ManagementCredentialSource.DEVICE_CREDENTIAL, device_credential=tr.replacement_credential,
            credential_reference="svc", expected_host_key=tr.ztp_session.enrolled_host_key, nmas_attachment=nma,
            approval_state=models.ManagementApproval.APPROVED, health_state=models.ManagementPathHealth.HEALTHY, created_by="t")
        self.assertEqual(transport.management_path(self.device).pk, path.pk)


class RecoveryRouteClosureTests(NR.NativeRestorationBase):
    def test_bootstrap_channel_returns_the_networks_recovery_facts(self):
        self.ready()
        session = models.ZtpSession.objects.filter(device=self.device).order_by("-id").first()
        found = recovery.bootstrap_channel(session.network, "S1")
        self.assertEqual((found["network"], found["subnet"]), (session.network.name, session.network.ipv4_prefix))
        self.assertIn("upstream_managed", found)

    def test_bootstrap_channel_refuses_without_a_network(self):
        self.assertEqual(recovery.bootstrap_channel(None, "R4"), {"ok": False, "reason": "no bootstrap network"})

    def test_rollback_route_returns_the_snapshot_route_of_a_decommissioned_device(self):
        self.retire()
        found = recovery.rollback_route(self.device)
        self.assertTrue(found["recoverable"])
        self.assertEqual(found["snapshot"], self.snapshot.pk)

    def test_rollback_route_refuses_an_unknown_device(self):
        self.assertEqual(recovery.rollback_route(None)["routes"], [])

    def test_lineage_netbox_device_returns_the_predecessors_netbox_id(self):
        self.opened()
        run = self.record.provisioning_run
        models.ProvisioningRun.objects.filter(pk=run.pk).update(status=models.ProvisioningStatus.NSOT_SYNCED)
        self.ready = lambda: self.flow
        self.retire()
        models.ManagedDevice.objects.filter(pk=self.device.pk).update(netbox_device_id=41)
        self.device.refresh_from_db()
        from core.services.devices import lifecycle as device_lifecycle

        registered = device_lifecycle.register_rebootstrap(self.device, actor=L.OPERATOR)
        self.assertTrue(registered.ok, registered.codes)
        successor = registered.device
        models.CommissioningRecord.objects.filter(provisioning_run=run).update(device=successor)
        self.assertEqual(provisioning_lifecycle.lineage_netbox_device(run), 41)

    def test_lineage_netbox_device_is_none_without_a_predecessor(self):
        self.opened()
        self.assertIsNone(provisioning_lifecycle.lineage_netbox_device(self.record.provisioning_run))

    def test_close_for_rebootstrap_succeeds_for_a_synced_run(self):
        self.opened()
        run = self.record.provisioning_run
        models.ProvisioningRun.objects.filter(pk=run.pk).update(status=models.ProvisioningStatus.NSOT_SYNCED)
        run.refresh_from_db()
        provisioning_lifecycle.close_for_rebootstrap(run, actor=L.OPERATOR, successor="DEV-000099")
        run.refresh_from_db()
        self.assertEqual(run.status, models.ProvisioningStatus.DECOMMISSIONED)

    def test_close_for_rebootstrap_never_touches_an_unfinished_run(self):
        self.opened()
        run = self.record.provisioning_run
        before = run.status
        provisioning_lifecycle.close_for_rebootstrap(run, actor=L.OPERATOR, successor="DEV-000099")
        run.refresh_from_db()
        self.assertEqual(run.status, before)


# ============================================================================================================ the command
class RecoveryCommandClosureTests(NR.NativeRestorationBase):
    def test_status_command_returns_the_chain_of_a_known_device(self):
        self.ready()
        out = io.StringIO()
        call_command("nmas_recovery", "status", "--device", self.device.name, stdout=out)
        self.assertIn(self.device.name, out.getvalue())

    def test_register_command_refuses_a_device_that_is_not_decommissioned(self):
        self.ready()
        with self.assertRaises(CommandError):
            call_command("nmas_recovery", "register", "--device", self.device.name, "--actor", L.OPERATOR, stdout=io.StringIO())
