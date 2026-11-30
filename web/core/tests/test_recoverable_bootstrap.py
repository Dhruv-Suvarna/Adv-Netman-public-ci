"""Recoverable (re)bootstrap: bootstrap addressing separate from production (relay links), the upstream's management-VRF child
under isolation (Ubuntu/FRR nftables and EOS ACLs), the lineage-preserving re-bootstrap registration, the governed management
channel (commit timer, path probe, confirm or proven rollback), the transport's preference for a HEALTHY path, commissioning's
refusal to re-address the only management path, and the read-only recovery chain."""

from __future__ import annotations

from types import SimpleNamespace
from unittest import mock

from django.test import SimpleTestCase, TestCase

from core import models
from core.services.commissioning import recovery, service as C, transport
from core.services.devices import attachments, lifecycle
from core.services.isolation import eos, frr, intent
from core.services.management import channel as mch
from core.services.ztp import dhcp, discovery, policy, workflow
from core.services.ztp.dhcp.isc import IscDhcpProvider
from core.tests.helpers import frr_isolation as F
from core.tests.helpers import isolation as I
from core.tests.helpers import lifecycle as L
from core.tests.helpers import ztp as Z
from core.tests.test_commissioning import Base
from core.tests.test_restoration_native_successor import NativeRestorationBase, force

MS = models.ManagementChannelState
# R4's bootstrap port: production 10.254.90.1/29 (the relay's giaddr) + the separate bootstrap gateway 10.254.98.1/29 + eth4.251
LINK, BOOT_NET, BOOT_GW = "10.254.90.0/29", "10.254.98.0/29", "10.254.98.1"
RELAY_NET = {"name": "r6-boot", "ipv4_prefix": BOOT_NET, "gateway": BOOT_GW, "pool_start": "10.254.98.2", "pool_end": "10.254.98.6",
             "service_prefix": "10.254.92.0/30", "service_address": "10.254.92.2"}


def relay_policy(**extra):
    reservation = dhcp.Reservation("ZTP-000001", "R6", "10.254.98.2", "10.254.90.1", "eth4", "", ())
    return dhcp.BootstrapPolicy("r6-boot", BOOT_NET, BOOT_GW, "10.254.92.0/30", (reservation,), **extra)


# ============================================================================================================ bootstrap network
class RelayLinkNetworkTests(Z.ZtpTestMixin, TestCase):
    def problems(self, **overrides):
        fields = {**RELAY_NET, "config_root": str(self.root / "dhcp"), "trusted_relays": [{"relay_address": "10.254.90.1", "upstream_device": "R4"}],
                  "relay_link_prefixes": [LINK], **overrides}
        return policy.network_problems(check_upstreams=False, **fields)

    def reasons(self, **overrides):
        return [(p.get("details") or {}).get("reason", p["code"]) for p in self.problems(**overrides)]

    def test_a_relay_on_its_production_link_is_valid_when_the_link_is_declared(self):
        self.assertEqual(self.problems(), [])

    def test_an_undeclared_relay_link_is_refused(self):
        self.assertIn("relay addresses are distinct hosts of the bootstrap subnet or of a declared relay link",
                      self.reasons(relay_link_prefixes=[]))

    def test_a_relay_link_overlapping_the_bootstrap_subnet_or_service_is_refused(self):
        self.assertTrue(any("separate from the bootstrap subnet" in r for r in self.reasons(relay_link_prefixes=["10.254.98.0/28"])))
        self.assertTrue(any("separate from the service link" in r for r in self.reasons(relay_link_prefixes=["10.254.92.0/29"])))
        self.assertTrue(any("protected" in r for r in self.reasons(relay_link_prefixes=["192.168.200.0/29"])))

    def test_a_declared_link_without_a_relay_and_a_network_address_relay_are_refused(self):
        self.assertTrue(any("carries a listed trusted relay" in r for r in self.reasons(relay_link_prefixes=[LINK, "10.254.91.0/29"])))
        self.assertIn("a relay link address must be a host address",
                      self.reasons(trusted_relays=[{"relay_address": "10.254.90.0", "upstream_device": "R4"}]))

    def test_the_management_child_names_vlan_and_vrf_together_and_never_vlan_200(self):
        self.assertEqual(self.problems(management_vlan=251, management_vrf="MGMT"), [])
        self.assertTrue(self.problems(management_vlan=251))
        self.assertTrue(self.problems(management_vlan=200, management_vrf="MGMT"))
        self.assertTrue(self.problems(management_vlan=251, management_vrf="default"))

    def test_create_network_records_links_and_child_and_the_policy_carries_the_links(self):
        L.adopt()
        row, problems = policy.create_network(actor=L.APPROVER, **RELAY_NET, config_root=str(self.root / "dhcp"),
                                              trusted_relays=[{"relay_address": "10.254.90.1", "upstream_device": "S1"}],
                                              relay_link_prefixes=[LINK], management_vlan=251, management_vrf="MGMT")
        self.assertEqual(problems, [], problems)
        self.assertEqual((row.relay_link_prefixes, row.management_vlan, row.management_vrf), ([LINK], 251, "MGMT"))
        self.assertEqual(policy.stored_network_problems(row), [])
        self.assertEqual(policy.build_policy(row).relay_links, (LINK,))


class IscRelayLinkRenderTests(SimpleTestCase):
    def test_relay_links_put_the_production_link_and_bootstrap_subnet_in_one_shared_network_and_lease_only_bootstrap(self):
        text = IscDhcpProvider("/nonexistent").render(relay_policy(relay_links=(LINK,)))
        self.assertIn('shared-network "nmas-r6-boot" {', text)
        self.assertIn("  subnet 10.254.90.0 netmask 255.255.255.248 { }  # relay link (production addressing; never leased)", text)
        self.assertIn("  subnet 10.254.98.0 netmask 255.255.255.248 {", text)
        self.assertIn(f"    option routers {BOOT_GW};", text)
        self.assertIn('    pool { allow members of "nmas-ZTP-000001"; range 10.254.98.2 10.254.98.2; }', text)
        self.assertIn("packet(24, 4) = 0a:fe:5a:01", text)                 # the class still matches the relay's real giaddr
        self.assertEqual(text.count("range "), 1)

    def test_without_relay_links_the_rendering_is_unchanged(self):
        text = IscDhcpProvider("/nonexistent").render(relay_policy())
        self.assertNotIn("shared-network", text)
        self.assertNotIn("relay_links", relay_policy().as_dict())
        self.assertIn("subnet 10.254.98.0 netmask 255.255.255.248 {", text)

    def test_an_overlapping_relay_link_is_refused_by_the_renderer(self):
        with self.assertRaises(dhcp.ProviderError):
            IscDhcpProvider("/nonexistent").render(relay_policy(relay_links=("10.254.98.0/29",)))


class BootstrapGatewayTests(SimpleTestCase):
    def test_a_relay_outside_the_bootstrap_subnet_is_never_the_device_gateway(self):
        network = SimpleNamespace(ipv4_prefix=BOOT_NET, gateway=BOOT_GW, service_address="10.254.92.2", service_prefix="10.254.92.0/30",
                                  trusted_relays=[{"relay_address": "10.254.90.1", "upstream_device": "R4"}])
        session = SimpleNamespace(network=network, authorization=SimpleNamespace(attachment=SimpleNamespace(upstream_device="R4", local_interface="Ethernet1"),
                                                                                 auth_id="BAUTH-000001"),
                                  device=SimpleNamespace(name="R6"), session_id="ZTP-000001", reserved_address="10.254.98.2",
                                  enrollment_public_key="ssh-ed25519 AAAA")
        context = workflow.context_for(session)
        self.assertEqual((context.gateway, context.address, context.prefixlen), (BOOT_GW, "10.254.98.2", 29))


# ============================================================================================================ FRR upstream (R4)
NET_FRR = SimpleNamespace(ipv4_prefix=BOOT_NET, gateway=BOOT_GW, service_address=F.SERVICE, http_port=8080, relay_link_prefixes=[LINK],
                          management_vlan=251, management_vrf="MGMT")


def r4(*, child_vlan=251, master="MGMT", other_slave=False, link_addr=True):
    links = [F.link("lo", "127.0.0.1/8"), F.link("Vlan102", "10.254.91.1/30", kind="bridge"),
             F.link(F.PORT, *(["10.254.90.1/29"] if link_addr else []), f"{BOOT_GW}/29"), F.link("eth2", "10.254.31.1/30"),
             F.link("MGMT", kind="vrf")]
    child = F.link(f"{F.PORT}.{child_vlan}", "10.254.251.1/30", kind="vlan", master=master, parent=F.PORT)
    child["linkinfo"]["info_data"] = {"id": child_vlan}
    links.append(child)
    if other_slave:
        links.append(F.link("eth9", "10.9.9.1/30", master="MGMT"))
    return F.FakeFrrUpstream(links=links, routes4=[{"dst": BOOT_NET, "dev": F.PORT, "protocol": "kernel"},
                                                   {"dst": LINK, "dev": F.PORT, "protocol": "kernel"},
                                                   {"dst": "default", "dev": "Vlan102", "protocol": "ospf"}])


def frr_build(upstream, network=NET_FRR):
    from core.tests.test_frr_isolation import snapshot

    return frr.build(device_id="DEV-000002", upstream="R4", interface=F.PORT, network=network, snapshot=snapshot(upstream),
                     nmas_sources=(F.NMAS_SOURCE,))


class FrrManagementChildTests(SimpleTestCase):
    def test_r4_with_its_production_address_and_declared_vrf_child_is_enforceable(self):
        intent_, ops, problems, facts = frr_build(r4())
        self.assertEqual(problems, [], problems)
        self.assertEqual(facts["management_children"], [{"ifname": "eth4.251", "vrf": "MGMT", "nmas_sources": [F.NMAS_SOURCE]}])
        lines = [line.strip() for line in ops[0]["lines"]]
        self.assertIn(f'oifname "eth4.251" ip saddr {F.NMAS_SOURCE} tcp dport 22 accept', lines)
        self.assertIn(f'iifname "MGMT" ip daddr {F.NMAS_SOURCE} tcp sport 22 ct state established,related accept', lines)
        self.assertIn('iifname "MGMT" counter drop', lines)
        self.assertIn('iifname "eth4.251" counter drop', lines)
        self.assertEqual(intent_["bootstrap"]["management_children"][0]["ifname"], "eth4.251")

    def test_the_child_table_round_trips_through_the_executor_parser(self):
        boot = {"prefix": BOOT_NET, "service_address": F.SERVICE, "http_port": 8080,
                "management_children": [{"ifname": "eth4.251", "vrf": "MGMT", "nmas_sources": [F.NMAS_SOURCE]}]}
        lines = frr.render_table("nmas_iso_dev000002", F.PORT, boot)
        self.assertEqual(frr.parse_table(lines), {"table": "nmas_iso_dev000002", "port": F.PORT, "bootstrap": boot})
        tampered = [line.replace('tcp dport 22 accept', 'accept') for line in lines]
        self.assertIsNone(frr.parse_table(tampered))

    def test_undeclared_children_other_vrf_slaves_and_undeclared_production_addresses_are_refused(self):
        def codes(u, n=NET_FRR):
            return [p["code"] for p in frr_build(u, n)[2]]

        self.assertIn("ISOLATION_PORT_SHARED", codes(r4(child_vlan=252)))
        self.assertIn("ISOLATION_PORT_SHARED", codes(r4(other_slave=True)))
        no_links = SimpleNamespace(**{**vars(NET_FRR), "relay_link_prefixes": []})
        self.assertIn("ISOLATION_PORT_SHARED", codes(r4(), no_links))
        no_child = SimpleNamespace(**{**vars(NET_FRR), "management_vlan": None, "management_vrf": ""})
        self.assertIn("ISOLATION_PORT_SHARED", codes(r4(), no_child))

    def test_the_enforced_l2_check_accepts_the_declared_child_and_flags_drift(self):
        from core.tests.test_frr_isolation import snapshot

        intent_, _ops, _problems, _facts = frr_build(r4())
        self.assertEqual(frr.undeclared_children(intent_, snapshot(r4()), F.PORT), [])
        self.assertEqual(frr.undeclared_children(intent_, snapshot(r4(other_slave=True)), F.PORT), ["eth4.251"])     # VRF widened
        self.assertEqual(frr.undeclared_children({"bootstrap": {}}, snapshot(r4()), F.PORT), ["eth4.251"])

    def test_a_child_without_nmas_sources_cannot_be_scoped(self):
        with self.assertRaises(frr.RenderError):
            frr.child_rules({"ifname": "eth4.251", "vrf": "MGMT", "nmas_sources": []})


# ============================================================================================================ EOS upstream (R6)
NET_EOS = SimpleNamespace(ipv4_prefix="10.254.99.0/29", gateway="10.254.99.1", service_address=I.SERVICE, http_port=8080,
                          relay_link_prefixes=["10.254.96.0/29"], management_vlan=251, management_vrf="MGMT")
R6_PORT_EXTRA = "ip address 10.254.99.1/29 secondary"
R6_CHILD = "\n".join(["!", f"interface {I.PORT}.251", "   encapsulation dot1q vlan 251", "   vrf MGMT", "   ip address 10.254.251.5/30", "!"])
R6_UPLINK_CHILD = "\n".join(["interface Ethernet1.251", "   encapsulation dot1q vlan 251", "   vrf MGMT", "   ip address 10.254.251.2/30", "!"])


def r6_config(child=R6_CHILD, uplink=R6_UPLINK_CHILD):
    return I.upstream_config(extra_port=R6_PORT_EXTRA, extra=child + ("\n" + uplink if child and uplink else "")).replace(f"ip address {I.GATEWAY}/24", "ip address 10.254.96.1/29")


def eos_build(text, network=NET_EOS):
    return intent.build(device_id="DEV-000003", upstream="R6", interface=I.PORT, network=network, config_text=text,
                        nmas_sources=["192.168.200.100"])


class EosManagementChildTests(SimpleTestCase):
    def test_secondaries_are_read_and_a_secondary_bootstrap_gateway_on_a_declared_link_is_accepted(self):
        facts = eos.interface_facts(r6_config(), I.PORT)
        self.assertEqual((facts["ipv4"], facts["ipv4_secondary"]), (["10.254.96.1/29"], ["10.254.99.1/29"]))
        intent_, ops, problems, _facts = eos_build(r6_config())
        self.assertEqual(problems, [], problems)
        child = intent_["elements"]["MANAGEMENT_CHILD"]
        self.assertEqual((child["interface"], child["entries"][0], child["out_entries"][0]),
                         (f"{I.PORT}.251", "10 permit tcp any eq ssh host 192.168.200.100", "10 permit tcp host 192.168.200.100 any eq ssh"))
        keys = [op["key"] for op in ops]
        self.assertTrue({"acl-child-v4", "acl-child-v4-out", "attach-child-v4", "attach-child-v4-out"} <= set(keys))
        released = [op["key"] for op in eos.render_release(intent_)]
        self.assertEqual(len(released), len(keys))

    def test_without_the_relay_link_the_secondary_gateway_is_not_accepted(self):
        network = SimpleNamespace(**{**vars(NET_EOS), "relay_link_prefixes": []})
        self.assertIn("ISOLATION_BOOTSTRAP_NETWORK_MISMATCH", [p["code"] for p in eos_build(r6_config(), network)[2]])

    def test_an_undeclared_subinterface_is_still_refused_and_no_child_keeps_the_old_intent(self):
        other = R6_CHILD.replace("vlan 251", "vlan 77")
        self.assertIn("ISOLATION_PORT_SHARED", [p["code"] for p in eos_build(r6_config(other))[2]])
        intent_, _ops, problems, _ = eos_build(r6_config(child=""))
        self.assertEqual(problems, [])
        self.assertNotIn("MANAGEMENT_CHILD", intent_["elements"])

    def test_the_devices_traffic_is_filtered_where_it_leaves_the_vrf(self):
        intent_, ops, problems, _ = eos_build(r6_config())
        self.assertEqual(problems, [])
        child = intent_["elements"]["MANAGEMENT_CHILD"]
        self.assertEqual(child["exit"], "Ethernet1.251")
        attach = next(op for op in ops if op["key"] == "attach-child-v4")
        self.assertEqual(attach["lines"], ["interface Ethernet1.251", f"   ip access-group {child['acl']} out"])
        self.assertEqual(next(op for op in ops if op["key"] == "attach-child-v4-out")["lines"],
                         [f"interface {I.PORT}.251", f"   ip access-group {child['out_acl']} out"])

    def test_the_parent_port_acls_admit_the_childs_nmas_ssh_before_their_deny(self):
        intent_, _ops, problems, _ = eos_build(r6_config())
        self.assertEqual(problems, [])
        v4 = intent_["elements"]["IPV4"]
        self.assertEqual(v4["entries"][-2:], ["900 permit tcp 10.254.251.4/30 eq ssh host 192.168.200.100", f"{eos.DENY_SEQUENCE} deny ip any any"])
        self.assertEqual(v4["out_entries"][-2:], ["900 permit tcp host 192.168.200.100 10.254.251.4/30 eq ssh",
                                                  f"{eos.DENY_SEQUENCE} deny ip any any"])
        plain, _ops, _problems, _ = eos_build(r6_config(child=""))
        self.assertFalse(any(e.startswith("900 ") for e in plain["elements"]["IPV4"]["entries"]))   # no child: the intent is unchanged

    def test_the_exits_parent_limits_the_child_subnet_and_passes_everything_else(self):
        intent_, ops, problems, _ = eos_build(r6_config())
        self.assertEqual(problems, [])
        child = intent_["elements"]["MANAGEMENT_CHILD"]
        self.assertEqual((child["exit_parent"], child["exit_entries"]),
                         ("Ethernet1", ["10 permit tcp 10.254.251.4/30 eq ssh host 192.168.200.100", "500 deny ip 10.254.251.4/30 any",
                                        f"{eos.DENY_SEQUENCE} permit ip any any"]))
        keys = [op["key"] for op in ops]
        self.assertIn("attach-child-v4-exit", keys)
        self.assertEqual(next(op for op in ops if op["key"] == "attach-child-v4-exit")["lines"],
                         ["interface Ethernet1", f"   ip access-group {child['exit_acl']} out"])
        self.assertEqual(len(eos.render_release(intent_)), len(ops))
        self.assertIn(child["exit_acl"], intent.acl_exact(r6_config(), intent_))      # not yet configured -> reported
        busy = r6_config().replace("interface Ethernet1\n", "interface Ethernet1\n   ip access-group PROD out\n", 1)
        self.assertIn("ISOLATION_PORT_SHARED", [p["code"] for p in eos_build(busy)[2]])

    def test_no_exit_a_second_exit_or_an_exit_with_its_own_egress_acl_refuses(self):
        third = "\n".join(["interface Ethernet9.251", "   encapsulation dot1q vlan 251", "   vrf MGMT", "!"])
        taken = R6_UPLINK_CHILD.replace("   ip address 10.254.251.2/30", "   ip address 10.254.251.2/30\n   ip access-group X out")
        for text in (r6_config(uplink=""), r6_config(uplink=R6_UPLINK_CHILD + "\n" + third), r6_config(uplink=taken)):
            self.assertIn("ISOLATION_PORT_SHARED", [p["code"] for p in eos_build(text)[2]])

    def test_l2_accepts_only_the_declared_child_with_its_planned_vrf_members(self):
        from core.services.isolation import service as iso_service

        intent_, _ops, _problems, _ = eos_build(r6_config())
        subs = [f"{I.PORT}.251"]
        self.assertEqual(iso_service.eos_undeclared_children(intent_, r6_config(), subs), [])
        moved = r6_config(child=R6_CHILD.replace("vlan 251", "vlan 252"))
        self.assertEqual(iso_service.eos_undeclared_children(intent_, moved, subs), [f"{I.PORT}.251"])
        third = "\n".join(["interface Ethernet9.251", "   encapsulation dot1q vlan 251", "   vrf MGMT", "!"])
        joined = r6_config(uplink=R6_UPLINK_CHILD + "\n" + third)
        self.assertEqual(len(iso_service.eos_undeclared_children(intent_, joined, subs)), 1)
        self.assertEqual(iso_service.eos_undeclared_children({"elements": {}}, r6_config(), subs), subs)

    def test_the_secondary_gateway_counts_as_the_ports_own_address(self):
        _intent, _ops, _problems, facts = eos_build(r6_config())
        self.assertEqual(facts["management"]["denied"]["v4"], ["10.254.96.0/29", "10.254.99.0/29"])
        routes = '{"vrfs": {"default": {"routes": {"10.254.99.0/29": {"vias": [{"interface": "%s"}]}, ' \
                 '"10.254.96.0/29": {"vias": [{"interface": "%s"}]}, "10.9.9.0/24": {"vias": [{"interface": "%s"}]}}}}}' % ((I.PORT,) * 3)
        port = eos.interface_facts(r6_config(), I.PORT)
        self.assertEqual(eos.routes_via(routes, I.PORT, eos.port_ipv4(port)), ["10.9.9.0/24"])

    def test_acl_exact_covers_the_child_acls(self):
        intent_, _ops, _problems, _ = eos_build(r6_config())
        self.assertIn(intent_["elements"]["MANAGEMENT_CHILD"]["acl"], intent.acl_exact(r6_config(), intent_))


# ============================================================================================================ lineage registration
class RebootstrapRegistrationTests(NativeRestorationBase):
    def test_a_decommissioned_verified_device_is_registered_again_with_its_lineage_and_expected_identity(self):
        self.retire()
        result = lifecycle.register_rebootstrap(self.device, actor=L.OPERATOR, reason="factory reset")
        self.assertTrue(result.ok, result.codes)
        new = result.device
        self.assertEqual((new.lifecycle_state, new.origin, new.predecessor_id, new.admission_state),
                         (models.DeviceLifecycleState.REGISTERED, models.DeviceOrigin.REGISTERED_NEW, self.device.pk,
                          models.ProductionAdmissionState.NOT_ADMITTED))
        self.assertEqual((new.expected_serial, new.expected_base_mac), (self.device.verified_serial, self.device.verified_base_mac))
        self.assertEqual(new.identity_state, models.IdentityVerificationState.UNVERIFIED)
        self.assertIsNone(transport.credential_transition(new))           # a factory reset destroyed the service account
        self.assertEqual(transport.device_for(new.name).pk, new.pk)
        self.assertEqual(self.device.lifecycle_events.filter(action="REBOOTSTRAP").count(), 1)

    def test_an_in_service_or_unverified_device_cannot_be_re_bootstrapped(self):
        self.ready()
        result = lifecycle.register_rebootstrap(self.device, actor=L.OPERATOR)
        self.assertEqual(result.codes, ["REBOOTSTRAP_PREDECESSOR_INVALID"])

    def synced_then_retired(self):
        """Commissioned through its own provisioning run (NSOT_SYNCED), then DECOMMISSIONED: the run still holds the name."""
        self.opened()
        run = self.record.provisioning_run
        models.ProvisioningRun.objects.filter(pk=run.pk).update(status=models.ProvisioningStatus.NSOT_SYNCED)
        self.ready = lambda: self.flow          # retire() must not build a second device
        self.retire()
        return run

    def test_the_lineages_own_synced_provisioning_run_is_closed_not_released(self):
        run = self.synced_then_retired()
        result = lifecycle.register_rebootstrap(self.device, actor=L.OPERATOR)
        self.assertTrue(result.ok, result.codes)
        run.refresh_from_db()
        self.assertEqual(run.status, models.ProvisioningStatus.DECOMMISSIONED)
        self.assertEqual(run.result["decommission"]["rebootstrap_successor"], result.device.device_id)
        self.assertEqual(run.events.order_by("-sequence").first().stage, "DECOMMISSION")
        self.assertEqual(result.event.evidence["closed_provisioning_runs"], [run.prov_id])

    def test_the_predecessors_upstream_port_is_released_for_the_successor(self):
        self.retire()
        ports = list(self.device.attachments.exclude(approval_state=models.AttachmentApproval.REVOKED)
                     .values_list("upstream_device", "upstream_interface"))
        self.assertTrue(ports)
        result = lifecycle.register_rebootstrap(self.device, actor=L.OPERATOR)
        self.assertTrue(result.ok, result.codes)
        self.assertFalse(self.device.attachments.exclude(approval_state=models.AttachmentApproval.REVOKED).exists())
        self.assertEqual(result.event.evidence["released_attachments"], [f"{u}:{i}" for u, i in ports])
        old = self.device.attachments.order_by("pk").first()
        again = attachments.register_attachment(result.device, upstream_device=old.upstream_device, upstream_interface=old.upstream_interface,
                                                purpose=old.purpose, connectivity=old.connectivity, vlan=old.vlan,
                                                local_interface=old.local_interface, actor=L.OPERATOR)
        self.assertTrue(again.ok, again.codes)

    def test_an_open_provisioning_run_of_another_lineage_refuses(self):
        run = self.synced_then_retired()
        models.CommissioningRecord.objects.filter(provisioning_run=run).update(provisioning_run=None) \
            if models.CommissioningRecord._meta.get_field("provisioning_run").null else \
            models.CommissioningRecord.objects.filter(provisioning_run=run).delete()
        result = lifecycle.register_rebootstrap(self.device, actor=L.OPERATOR)
        self.assertIn("REBOOTSTRAP_REGISTRY_FOREIGN", result.codes)
        run.refresh_from_db()
        self.assertEqual(run.status, models.ProvisioningStatus.NSOT_SYNCED)

    def test_a_second_live_registration_of_the_name_is_refused(self):
        self.retire()
        self.assertTrue(lifecycle.register_rebootstrap(self.device, actor=L.OPERATOR).ok)
        again = lifecycle.register_rebootstrap(self.device, actor=L.OPERATOR)
        self.assertFalse(again.ok)
        self.assertTrue({"NAME_COLLISION", "IDENTITY_CONFLICT"} & set(again.codes))


class RebootstrapDiscoveryTests(Z.ZtpTestMixin, TestCase):
    """A factory-reset device re-DHCPs with the same MAC, client id, relay, circuit and reserved address as its first bootstrap."""

    def test_the_repeat_of_a_closed_sessions_binding_correlates_the_newly_open_session(self):
        first = self.open_session()
        network = first.network
        discovery.ingest(network, text=Z.lease())
        first.refresh_from_db()
        self.assertEqual(first.stage, models.ZtpSessionStage.DISCOVERED)
        models.ZtpSession.objects.filter(pk=first.pk).update(stage=models.ZtpSessionStage.CANCELLED)
        second = models.ZtpSession.objects.get(pk=first.pk)
        second.pk = second.id = None
        second.stage, second.discovery, second.version = models.ZtpSessionStage.AWAITING_DISCOVERY, {}, 1
        second.save()
        summary = discovery.ingest(network, text=Z.lease())
        second.refresh_from_db()
        self.assertEqual((summary["new"], second.stage), (1, models.ZtpSessionStage.DISCOVERED))
        rows = list(models.DhcpLeaseObservation.objects.order_by("id").values_list("session_id", "outcome"))
        self.assertEqual(rows, [(first.pk, models.DhcpLeaseOutcome.CORRELATED), (second.pk, models.DhcpLeaseOutcome.CORRELATED)])
        again = discovery.ingest(network, text=Z.lease())                   # its own re-reads stay idempotent
        self.assertEqual((again["new"], again["repeat"]), (0, 1))

    def test_with_no_other_open_session_the_closed_binding_stays_a_repeat(self):
        first = self.open_session()
        discovery.ingest(first.network, text=Z.lease())
        models.ZtpSession.objects.filter(pk=first.pk).update(stage=models.ZtpSessionStage.CANCELLED)
        summary = discovery.ingest(first.network, text=Z.lease())
        self.assertEqual((summary["new"], summary["repeat"]), (0, 1))
        self.assertEqual(models.DhcpLeaseObservation.objects.count(), 1)


# ============================================================================================================ management channel
class ChannelRenderTests(SimpleTestCase):
    def test_render_lines_is_the_live_management_vrf_form(self):
        lines = mch.render_lines(vrf="MGMT", parent_interface="Ethernet1", vlan=251, address="10.254.251.2/30", gateway="10.254.251.1",
                                 nmas_sources=["192.168.200.100"], channel_id="MCH-000001")
        self.assertEqual(lines, ["vrf instance MGMT", "   description NMAS management VRF", "interface Ethernet1.251",
                                 "   description NMAS management channel MCH-000001", "   encapsulation dot1q vlan 251", "   vrf MGMT",
                                 "   ip address 10.254.251.2/30", "ip routing vrf MGMT", "ip access-list NMAS-MGMT-VRF",
                                 "   10 permit tcp host 192.168.200.100 any eq ssh", "ip route vrf MGMT 192.168.200.100/32 10.254.251.1",
                                 "management ssh", "   ip access-group NMAS-MGMT-VRF vrf MGMT in", "   vrf MGMT", "      no shutdown"])
        text = "interface Ethernet1.251\n   vrf MGMT\n   ip address 10.254.251.2/30\ninterface Ethernet2\n"
        row = SimpleNamespace(parent_interface="Ethernet1", vlan=251, vrf="MGMT", address="10.254.251.2/30")
        self.assertTrue(mch.lines_present(text, row))
        self.assertFalse(mch.lines_present("interface Ethernet1\n   ip address 10.254.98.2/29\n", row))

    def test_transit_children_render_in_the_same_session_and_are_validated(self):
        lines = mch.render_lines(vrf="MGMT", parent_interface="Ethernet1", vlan=251, address="10.254.251.2/30", gateway="10.254.251.1",
                                 nmas_sources=["192.168.200.100"], channel_id="MCH-000002",
                                 transit=[{"parent": "Ethernet2", "address": "10.254.251.5/30"}])
        self.assertEqual(lines[lines.index("interface Ethernet2") + 1], "   no switchport")
        start = lines.index("interface Ethernet2.251")
        self.assertEqual(lines[start:start + 5], ["interface Ethernet2.251", "   description NMAS management transit MCH-000002",
                                                  "   encapsulation dot1q vlan 251", "   vrf MGMT", "   ip address 10.254.251.5/30"])
        attachment = SimpleNamespace(local_interface="Ethernet1")
        clean, problems = mch._transit_problems([{"parent": "Ethernet2", "address": "10.254.251.5/30"}], attachment, "10.254.251.2/30")
        self.assertEqual((clean, problems), ([{"parent": "Ethernet2", "address": "10.254.251.5/30"}], []))
        for bad in ([{"parent": "Ethernet1", "address": "10.254.251.5/30"}], [{"parent": "Ethernet2", "address": "10.254.251.3/30"}],
                    [{"parent": "Ethernet2.7", "address": "10.254.251.5/30"}], [{"parent": "Ethernet2", "address": "x"}],
                    [{"parent": f"Ethernet{i}", "address": f"10.254.{i}.1/30"} for i in range(2, 8)]):
            self.assertEqual([p["code"] for p in mch._transit_problems(bad, attachment, "10.254.251.2/30")[1]], ["MCH_PRECONDITION"])

    def test_address_problems(self):
        self.assertEqual(mch._address_problems("MGMT", 251, "10.254.251.2/30", "10.254.251.1", ["192.168.200.100"]), [])
        for args in (("default", 251, "10.254.251.2/30", "10.254.251.1", ["192.168.200.100"]),
                     ("MGMT", 200, "10.254.251.2/30", "10.254.251.1", ["192.168.200.100"]),
                     ("MGMT", 251, "10.254.251.2/30", "10.254.252.1", ["192.168.200.100"]),
                     ("MGMT", 251, "10.254.251.2/30", "10.254.251.1", [])):
            self.assertEqual([p["code"] for p in mch._address_problems(*args)], ["MCH_PRECONDITION"])


class FakeConn:
    """A device session: records what was sent; ``running`` decides whether the child is present."""

    def __init__(self, device, *, errors_on=(), present=True):
        self.device, self.errors_on, self.sent = device, tuple(errors_on), []
        device.setdefault("present", present)

    def send_command_timing(self, line, **_):
        self.sent.append(line)
        if line.endswith("abort"):
            self.device["present"] = False
        if any(line.startswith(e) for e in self.errors_on):
            return "% Invalid input"
        return ""

    def send_command(self, command, **_):
        if command == "show running-config":
            return ("interface Ethernet1.251\n   vrf MGMT\n   ip address 10.254.251.2/30\n" if self.device["present"] else "interface Ethernet1\n")
        return ""

    def disconnect(self):
        pass


class ChannelFlowTests(Base):
    def planned(self):
        self.ready()
        nma = models.NmasManagementAttachment.objects.create(
            name="nmas-mgmt", host_interface="eth9", upstream_device=self.flow.attachment.upstream_device, source_address="192.168.200.100",
            network="192.168.200.0/24", failure_domain="mgmt", approval_state=models.ManagementApproval.APPROVED, created_by=L.OPERATOR,
            approved_by=L.APPROVER)
        self.nma = nma
        with mock.patch.object(mch.paths, "_healthy_path", return_value=object()):
            result = mch.plan(self.device, attachment_id=self.flow.attachment.pk, nmas_attachment_id=nma.pk, vrf="MGMT", vlan=251,
                              address="10.254.251.2/30", gateway="10.254.251.1", nmas_sources=["192.168.200.100"], actor=L.OPERATOR)
        self.assertTrue(result.ok, (result.codes, [b.get("details") for b in result.blockers]))
        return result.channel

    def approved(self):
        row = self.planned()
        self.assertEqual(mch.approve(row, actor=L.OPERATOR, confirmation=row.binding_digest).codes, ["MCH_SELF_APPROVAL"])
        self.assertEqual(mch.approve(row, actor=L.APPROVER, confirmation="0" * 64).codes, ["MCH_CONFIRMATION_MISMATCH"])
        result = mch.approve(row, actor=L.APPROVER, confirmation=row.binding_digest)
        self.assertTrue(result.ok, result.codes)
        return result.channel

    def execute_channel(self, row, *, healthy=True, errors_on=()):
        device_state, sessions = {}, []

        def connect(name, address=""):
            conn = FakeConn(device_state, errors_on=errors_on)
            sessions.append((address, conn))
            return conn

        health = models.ManagementPathHealth.HEALTHY if healthy else models.ManagementPathHealth.FAILED
        path = SimpleNamespace(path_id="MPATH-000099", health_state=health, last_layer_passed=6 if healthy else 3, last_failure_code="",
                               approval_state=models.ManagementApproval.APPROVED, refresh_from_db=lambda: None)
        with mock.patch.object(mch.paths, "_healthy_path", return_value=object()), \
                mock.patch.object(mch, "_register_path", return_value=(path, [])), \
                mock.patch.object(mch.paths, "revoke_path", return_value=SimpleNamespace(ok=True)) as revoke:
            result = mch.execute(row, actor="nmas-automation", connect=connect, evaluate=lambda d: None, sleep=lambda s: None)
        return result, sessions, revoke

    def test_plan_binds_the_rendered_lines_and_requires_a_second_operator(self):
        row = self.approved()
        self.assertEqual(row.state, MS.APPROVED)
        self.assertIn("interface Ethernet1.251", row.lines)

    def test_a_healthy_path_confirms_the_timed_commit_over_the_channel_and_saves(self):
        result, sessions, _ = self.execute_channel(self.approved())
        self.assertTrue(result.ok, result.codes)
        self.assertEqual(result.channel.state, MS.COMPLETE)
        first, confirm = sessions[0][1].sent, sessions[1]
        self.assertTrue(first[0].startswith("configure session nmas-mch") and first[-1] == f"commit timer {mch.COMMIT_TIMER}")
        self.assertEqual(confirm[0], "10.254.251.2")                     # confirmed OVER the new channel
        self.assertEqual(confirm[1].sent, [f"configure session {result.channel.session_name} commit", "copy running-config startup-config"])

    def test_an_unhealthy_path_aborts_over_the_bootstrap_session_and_proves_the_rollback(self):
        result, sessions, revoke = self.execute_channel(self.approved(), healthy=False)
        self.assertEqual(result.channel.state, MS.ROLLED_BACK)
        self.assertEqual(sessions[-1][0], "")                            # the bootstrap transport
        self.assertTrue(sessions[-1][1].sent[0].endswith("abort"))
        revoke.assert_called_once()
        self.assertEqual(result.channel.failure["code"], "MCH_PATH_UNHEALTHY")

    def test_a_refused_line_fails_before_anything_is_committed(self):
        result, sessions, _ = self.execute_channel(self.approved(), errors_on=("   ip address",))
        self.assertEqual((result.ok, result.channel.state), (False, MS.FAILED))
        self.assertEqual(sessions[0][1].sent[-1], "abort")
        self.assertNotIn(f"commit timer {mch.COMMIT_TIMER}", sessions[0][1].sent)

    def test_a_second_open_channel_and_an_unapproved_execute_are_refused(self):
        row = self.planned()
        with mock.patch.object(mch.paths, "_healthy_path", return_value=object()):
            again = mch.plan(self.device, attachment_id=self.flow.attachment.pk, nmas_attachment_id=self.nma.pk, vrf="MGMT", vlan=251,
                             address="10.254.251.2/30", gateway="10.254.251.1", nmas_sources=["192.168.200.100"], actor=L.OPERATOR)
        self.assertIn("MCH_OPEN_EXISTS", again.codes)
        self.assertEqual(mch.execute(row, actor="x", connect=None, evaluate=lambda d: None).codes, ["MCH_STATE_INVALID"])

    def test_no_upstream_path_means_no_rollback_route_and_refuses_the_plan(self):
        self.ready()
        nma = models.NmasManagementAttachment.objects.first()
        result = mch.plan(self.device, attachment_id=self.flow.attachment.pk, nmas_attachment_id=getattr(nma, "pk", None), vrf="MGMT",
                          vlan=251, address="10.254.251.2/30", gateway="10.254.251.1", nmas_sources=["192.168.200.100"], actor=L.OPERATOR)
        self.assertIn("MCH_PRECONDITION", result.codes)


# ============================================================================================================ transport + commissioning
class TransportPreferenceTests(Base):
    def test_without_a_path_the_device_is_reached_on_its_bootstrap_address(self):
        self.ready()
        self.assertEqual(transport.endpoint(self.device)["via"], "BOOTSTRAP")
        self.assertIsNone(transport.management_path(self.device))

    def test_a_healthy_path_on_the_same_credential_and_host_key_is_preferred(self):
        self.ready()
        tr = transport.credential_transition(self.device)
        fake = SimpleNamespace(endpoint_address="10.254.251.2", port=22, path_id="MPATH-000077")
        with mock.patch.object(transport, "management_path", return_value=fake):
            found = transport.endpoint(self.device)
        self.assertEqual((found["address"], found["via"], found["transition"]), ("10.254.251.2", "MPATH-000077", tr.transition_id))


class ReaddressGateTests(SimpleTestCase):
    def session(self):
        return SimpleNamespace(reserved_address="10.254.98.2", authorization=SimpleNamespace(attachment=SimpleNamespace(local_interface="Ethernet1")))

    def run_with(self, *texts):
        configlets = [SimpleNamespace(cfg_id=f"CFG-{i:03d}", rendered_config=t) for i, t in enumerate(texts, 1)]
        plan = SimpleNamespace(configlets=SimpleNamespace(order_by=lambda *_: configlets))
        return SimpleNamespace(plan=plan)

    def check(self, run, path=None):
        with mock.patch.object(transport, "credential_transition", return_value=object()), \
                mock.patch.object(transport, "management_path", return_value=path):
            return C.transport_survives(SimpleNamespace(), self.session(), run)

    def test_readdressing_the_bootstrap_interface_without_another_path_is_refused(self):
        ok, via, detail = self.check(self.run_with("interface Ethernet1\n   ip address 10.254.90.2/29\n"))
        self.assertEqual((ok, via), (False, "BOOTSTRAP"))
        self.assertIn("management channel first", detail)

    def test_keeping_the_lease_or_touching_other_interfaces_is_allowed(self):
        self.assertTrue(self.check(self.run_with("interface Ethernet1\n   ip address 10.254.98.2/29\n",
                                                 "interface Ethernet2\n   ip address 10.254.96.1/29\n"))[0])

    def test_with_a_healthy_management_path_the_readdress_is_allowed(self):
        path = SimpleNamespace(path_id="MPATH-000012", vrf="MGMT", path_type="ROUTED_VRF")
        ok, via, _ = self.check(self.run_with("interface Ethernet1\n   ip address 10.254.90.2/29\n"), path=path)
        self.assertEqual((ok, via), (True, "MPATH-000012"))

    def test_removing_the_address_is_a_readdress(self):
        self.assertFalse(self.check(self.run_with("interface Ethernet1\n   no ip address\n"))[0])


class RecoveryChainTests(NativeRestorationBase):
    def test_chain_reports_lineage_stages_and_the_rollback_route(self):
        self.retire()
        new = lifecycle.register_rebootstrap(self.device, actor=L.OPERATOR).device
        report = recovery.chain(new.name)
        self.assertEqual(report["record"], new.device_id)
        self.assertIn(self.device.device_id, report["stages"][0]["detail"])
        self.assertEqual(report["next"], "ISOLATION")
        self.assertIn(self.snapshot.pk, [report["rollback"]["snapshot"]])
        self.assertTrue(report["rollback"]["recoverable"])

    def test_unknown_device(self):
        self.assertEqual(recovery.chain("NOPE9"), {"device": "NOPE9", "found": False})


_ = force


# ============================================================================================================ NetBox lineage reuse
class NetboxLineageReuseTests(SimpleTestCase):
    def run_(self):
        return SimpleNamespace(management={"interface": "Ethernet1.251", "ipv4": "10.254.251.2/30", "assignment": "static"},
                               disposable=True, device_name="R6", platform="arista_ceos", role="router", site="")

    def gateway(self):
        from core.services.provisioning import ipam
        from core.tests.helpers.provisioning import FakeGateway

        gw = FakeGateway(prefixes=["10.254.251.0/30"])
        first, _ = ipam.plan(self.run_(), gw)
        refs = ipam.reserve(first, gw, provenance={})
        return gw, refs

    def test_the_predecessors_netbox_device_is_reused_by_id_and_never_deleted_on_rollback(self):
        from core.services.provisioning import ipam

        gw, refs = self.gateway()
        self.assertEqual([b["code"] for b in ipam.plan(self.run_(), gw)[1]], ["NAME_CONFLICT"])     # no lineage: still a conflict
        document, blockers = ipam.plan(self.run_(), gw, reuse_device_id=refs["device_id"])
        self.assertEqual(blockers, [])
        self.assertEqual(document["reuse"], {"device_id": refs["device_id"]})
        again = ipam.reserve(document, gw, provenance={})
        self.assertEqual(again["device_id"], refs["device_id"])
        self.assertTrue(all(item.get("reused") for item in again["created"]))
        before = dict(gw.objects)
        report = ipam.release(gw, again["created"])
        self.assertTrue(all(r["kept"] for r in report))
        self.assertEqual(gw.objects, before)

    def test_a_different_device_id_is_still_a_name_conflict(self):
        from core.services.provisioning import ipam

        gw, refs = self.gateway()
        self.assertIn("NAME_CONFLICT", [b["code"] for b in ipam.plan(self.run_(), gw, reuse_device_id=refs["device_id"] + 99)[1]])


# ============================================================================================================ FRR write transport
class LinuxWriteTransportRouteTests(TestCase):
    """The FRR isolation transport (``management.linux_ssh``) and a device that ALSO has a verified management path (live R4)."""

    INVENTORY = {"network_devices": {"R4": {"username": "nmas-automation", "ssh_key_ref": "runtime://device-credentials/r4",
                                            "ssh_host_key": "SHA256:" + "A" * 43, "monitoring": {"address": "192.168.200.4"}}}}

    def target(self, management):
        from core.services.management import linux_ssh

        meta = {"device_name": "R4", "platform": "linux", "address": management.get("address", "192.168.200.4"), "username": "path-broker",
                "ssh_key_ref": "runtime://device-credentials/path-broker", "management": management}
        with mock.patch("core.services.nsot_live.get_live_target_metadata", return_value=meta), \
                mock.patch("core.services.nsot_live._load_inventory", return_value=self.INVENTORY):
            return linux_ssh.target("R4")

    def path(self, **fields):
        device = L.adopt("R4").device if not models.ManagedDevice.objects.filter(name="R4").exists() else models.ManagedDevice.objects.get(name="R4")
        nma = models.NmasManagementAttachment.objects.first() or models.NmasManagementAttachment.objects.create(
            name="nma", host_interface="eth1", upstream_device="mgmt_swt", source_address="192.168.200.100", network="192.168.200.0/24",
            failure_domain="mgmt", created_by="t")
        values = {"device": device, "path_type": models.ManagementPathType.DIRECT_OOB, "preference_class": 1, "endpoint_address": "192.168.200.4",
                  "credential_source": models.ManagementCredentialSource.INVENTORY, "credential_reference": "R4",
                  "expected_host_key": "SHA256:" + "B" * 43,
                  "nmas_attachment": nma, "approval_state": models.ManagementApproval.APPROVED, "health_state": models.ManagementPathHealth.HEALTHY,
                  "created_by": "t", **fields}
        return models.ManagementPath.objects.create(**values)

    def test_a_healthy_path_to_the_declared_address_carries_the_inventory_session(self):
        from core.services.management import resolve

        path = self.path()
        found = self.target({"source": resolve.PATH, "address": "192.168.200.4", "path_id": path.path_id})
        self.assertEqual((found["address"], found["username"], found["ssh_key_ref"], found["host_key"]),
                         ("192.168.200.4", "nmas-automation", "runtime://device-credentials/r4", "SHA256:" + "A" * 43))   # never the path's

    def test_an_unhealthy_unapproved_or_elsewhere_path_still_refuses(self):
        from core.services.execution.executors.base import ExecutorError
        from core.services.management import resolve

        for fields, address in (({"health_state": models.ManagementPathHealth.FAILED}, "192.168.200.4"),
                                ({"approval_state": models.ManagementApproval.PENDING}, "192.168.200.4"),
                                ({"endpoint_address": "10.254.251.9"}, "10.254.251.9")):
            models.ManagementPath.objects.all().delete()
            path = self.path(**fields)
            with self.assertRaises(ExecutorError) as raised:
                self.target({"source": resolve.PATH, "address": address, "path_id": path.path_id})
            self.assertEqual(raised.exception.code, "NOT_CONFIGURED")
        with self.assertRaises(ExecutorError):
            self.target({"source": resolve.BLOCKED, "path_id": "MPATH-000001"})


# ============================================================================================================ monitoring
class NativeMonitoringEligibilityTests(Base):
    """The (formerly production-only) monitoring fallback: a natively onboarded device with no registered management path is
    monitored over its pinned commissioning transport; an adopted device without a path is still refused."""

    def test_an_admitted_native_device_without_a_path_uses_its_commissioning_transport(self):
        from core.services.infrastructure import monitoring

        self.ready()
        force(self.device, lifecycle_state=models.DeviceLifecycleState.IN_SERVICE, admission_state=models.ProductionAdmissionState.ADMITTED)
        found = monitoring.eligibility(self.device)
        tr = transport.credential_transition(self.device)
        self.assertTrue(found["eligible"], found["reasons"])
        self.assertEqual((found["address"], found["path_id"]), (transport.endpoint(self.device)["address"], f"commissioning:{tr.transition_id}"))

    def test_an_adopted_device_without_a_path_is_not_eligible(self):
        from core.services.infrastructure import monitoring

        device = L.adopt("S1").device
        self.assertIn("MGMT_PATH_NOT_REGISTERED", monitoring.eligibility(device)["reasons"])


class ClassifierChannelTests(ChannelFlowTests):
    """The bootstrap classifier (commissioning ``transport.prober``) excuses exactly the lines of the device's COMPLETE management
    channel -- a re-opened commissioning after the channel is up is not refused as DEVICE_ALREADY_CONFIGURED -- and nothing else."""

    def probe(self, text):
        with mock.patch.object(transport, "problems", return_value=[]), mock.patch.object(transport, "config_reader", return_value=text):
            return transport.prober({"device": self.device.device_id})

    def test_only_a_complete_channels_own_lines_are_excused(self):
        row = self.approved()
        running = "\n".join(row.lines) + "\n"
        self.assertTrue(self.probe(running).configured)                 # APPROVED, not COMPLETE: nothing excused
        result, _, _ = self.execute_channel(row)
        self.assertEqual(result.channel.state, MS.COMPLETE)
        self.assertFalse(self.probe(running).configured)
        found = self.probe(running + "router ospf 1\nip routing\n")
        self.assertTrue(found.configured)
        self.assertEqual(found.facts["production_findings"], ["router ospf 1", "ip routing"])


class SecondaryAddressOrderTests(SimpleTestCase):
    """A plan orders an IPv4 SECONDARY address after its interface's primary (cEOS does not keep a secondary without one)."""

    @staticmethod
    def spec(key, iface, cidr, role="", device="R6", family=4):
        return SimpleNamespace(key=key, device=device, object_type="address", parent_key=None,
                               facts={"interface": iface, "address": cidr, "family": family, **({"role": role} if role else {})})

    def test_the_secondary_requires_the_primary_of_the_same_interface_only(self):
        from core.services.planning import dependency_mapping

        specs = [self.spec("a-sec", "Ethernet2", "10.254.99.1/29", "SECONDARY"), self.spec("b-pri", "Ethernet2", "10.254.96.1/29"),
                 self.spec("c-other", "Ethernet1", "10.254.90.2/29"), self.spec("d-sec-orphan", "Ethernet3", "10.0.0.1/24", "SECONDARY"),
                 self.spec("e-r7", "Ethernet2", "10.1.1.1/24", device="R7")]
        edges = dependency_mapping.map_dependencies({"nodes": [], "edges": []}, specs, {})
        self.assertEqual(list(edges), [("a-sec", "b-pri")])
        self.assertEqual(edges[("a-sec", "b-pri")]["edge_types"], ["REQUIRES"])


class ManagementBindingTests(Base):
    """A commissioning run binds the management address current when it opened.  Once the device is managed elsewhere (its
    management channel replaced the bootstrap lease) the run is stale: readiness refuses it, so neither the provisioning
    registry nor NetBox ever records the dead bootstrap address."""

    def test_a_run_bound_to_the_bootstrap_lease_is_stale_once_the_channel_manages_the_device(self):
        record = self.opened().record
        rows, _ = C.readiness(record)
        self.assertTrue(next(r for r in rows if r["check"] == "management_binding_current")["ok"])
        channel = {"interface": "Ethernet1.251", "ipv4": "10.254.251.2/30", "assignment": "static"}
        with mock.patch.object(C, "management_of", return_value=channel):
            rows, _ = C.readiness(record)
        row = next(r for r in rows if r["check"] == "management_binding_current")
        self.assertEqual((row["ok"], row["code"]), (False, "COMMISSIONING_MANAGEMENT_STALE"))
        self.assertIn("Ethernet1.251", row["detail"])

    def test_the_binding_ignores_the_prefix_length(self):
        self.assertEqual(C._management_key({"interface": "E1", "ipv4": "10.0.0.2/29"}),   # pylint: disable=protected-access
                         C._management_key({"interface": "E1", "ipv4": "10.0.0.2"}))      # pylint: disable=protected-access
        self.assertEqual(C._management_key({}), ())                                        # pylint: disable=protected-access
