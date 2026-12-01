"""The pinned-SSH collector writes the same gnmi_telemetry schema as the baseline gNMI collector (Lab 8 R6/R7)."""

import json
from datetime import datetime, timezone as tz
from unittest import mock

from django.test import SimpleTestCase

from core.services.infrastructure import ssh_telemetry as t
from core.services import topology_service

TOP = "top - 01:35:02 up 66 days\n%Cpu(s): 33.1 us, 42.5 sy,  0.0 ni, 23.6 id,  0.0 wa,  0.0 hi,  0.8 si,  0.0 st\n"
AT = datetime(2026, 11, 3, 1, 0, tzinfo=tz.utc)
IFS = {"Ethernet1": {"interfaceStatus": "connected", "lineProtocolStatus": "up",
                     "interfaceCounters": {"inOctets": 10, "outOctets": 20, "totalInErrors": 1, "totalOutErrors": 0,
                                           "inDiscards": 2, "outDiscards": 0}},
       "Ethernet9": {"interfaceStatus": "disabled", "lineProtocolStatus": "down"}}


class StandardSchemaTests(SimpleTestCase):
    def test_cpu_is_busy_share_from_the_device_top_summary(self):
        self.assertEqual(t.cpu_percent(TOP), 76.4)
        with self.assertRaises(ValueError):
            t.cpu_percent("no summary")

    def test_points_use_the_baseline_measurement_tags_and_field_types(self):
        points = t.standard_points("R6", "ceos", hostname="R6", cpu=76.4, mem_total_kb=100, mem_free_kb=40, interfaces=IFS, at=AT)
        text = "\n".join(points)
        self.assertTrue(all(p.startswith("gnmi_telemetry,") for p in points))
        self.assertIn('category=system_identity,device=R6,platform=ceos,source_protocol=pinned_ssh hostname="R6"', text)
        self.assertIn("cpu_total_pct=76i", text)
        self.assertIn("mem_physical_bytes=102400i", text)
        self.assertIn("mem_used_bytes=61440i", text)
        self.assertIn('interface=Ethernet1,platform=ceos,source_protocol=pinned_ssh admin_status="UP",oper_status="UP"', text)
        self.assertIn('interface=Ethernet9,platform=ceos,source_protocol=pinned_ssh admin_status="DOWN",oper_status="DOWN"', text)
        self.assertIn("in_discards=2i,in_errors=1i,in_octets=10i", text)
        self.assertNotIn("interface=Ethernet9,platform=ceos,source_protocol=pinned_ssh in_", text)  # no counters observed -> none written

    def test_unsupported_field_types_are_refused(self):
        with self.assertRaises(TypeError):
            t._field(True)


class OverlayHealthRuleTests(SimpleTestCase):
    def test_same_freshness_rule_and_thresholds_as_the_baseline(self):
        limits = {"healthy_max": 60, "stale_max": 120}
        self.assertEqual(topology_service._classify(10.0, limits)[0], "HEALTHY")
        self.assertEqual(topology_service._classify(90.0, limits)[0], "STALE")
        self.assertEqual(topology_service._classify(500.0, limits)[0], "OFFLINE")
        self.assertEqual(topology_service._classify(None, limits)[0], "UNKNOWN")


class HostObservationTests(SimpleTestCase):
    """H5 behind R7 Vlan10 / Ethernet2: the attachment is proven by the router's own MAC table (Lab 8 dual-stack)."""

    HOST = {"container": "nmas-demo-h5", "interface": "eth1", "mac": "ca:dd:23:2d:10:ca", "attached_to": "R7",
            "access_interface": "Ethernet2", "vlan": 10}

    class Conn:
        def __init__(self, mac):
            self.mac = mac

        def send_command(self, command):
            if command.startswith("show mac address-table"):
                return json.dumps({"unicastTable": {"tableEntries": [
                    {"vlanId": 10, "macAddress": self.mac, "entryType": "dynamic", "interface": "Ethernet2"}]}})
            return "1 packets transmitted, 1 received, 0% packet loss"

    def _observe(self, table_mac):
        with mock.patch.object(t, "host_addresses", return_value={"ipv4": ["10.254.10.10/24"], "ipv6": ["2001:db8:254:10::99/64"]}):
            return t.observe_host(self.Conn(table_mac), self.HOST)

    def test_mac_notations_compare_equal(self):
        self.assertEqual(t._eos_mac("ca:dd:23:2d:10:ca"), t._eos_mac("cadd.232d.10ca"))
        self.assertEqual(t._eos_mac("CA-DD-23-2D-10-CA"), "cadd232d10ca")
        self.assertEqual(t._eos_mac(None), "")

    def test_colon_formatted_json_mac_verifies_the_attachment(self):
        # cEOS 4.36.2F ``show mac address-table | json`` reports ca:dd:23:2d:10:ca (the dotted-only match never verified H5)
        seen = self._observe("ca:dd:23:2d:10:ca")
        self.assertEqual(seen["access_interface"], "Ethernet2")
        self.assertTrue(seen["attachment_verified"])
        self.assertTrue(seen["ipv4_reachable"] and seen["ipv6_reachable"])

    def test_dotted_mac_still_verifies_and_another_mac_does_not(self):
        self.assertTrue(self._observe("cadd.232d.10ca")["attachment_verified"])
        other = self._observe("ca:dd:23:2d:10:cb")
        self.assertIsNone(other["access_interface"])
        self.assertFalse(other["attachment_verified"])

    def test_ipv6_read_back_keeps_active_global_addresses_only(self):
        payload = {"interfaces": {
            "Ethernet1": {"addresses": [{"address": "2001:db8:254:90::2", "subnet": "2001:db8:254:90::/64", "active": True}]},
            "Vlan10": {"addresses": [{"address": "2001:db8:254:10::1", "subnet": "2001:db8:254:10::/64", "active": False}]}}}
        self.assertEqual(t.ipv6_addresses(payload), {"Ethernet1": ["2001:db8:254:90::2/64"]})


class OverlayDualStackAndHostTests(SimpleTestCase):
    NOW = datetime(2026, 11, 3, 3, 34, tzinfo=tz.utc)
    LIMITS = {"healthy_max": 60, "stale_max": 120}
    DECLARED = {"H5": HostObservationTests.HOST}

    def _graph(self):
        r7 = {"id": "R7", "device_id": "DEV-000003", "presentation_tier": 2, "presentation_region": "data-plane", "x": 375.0, "y": 260.0}
        s4 = {"id": "S4", "presentation_tier": 3, "x": 75.0, "y": 390.0}
        nodes = [r7, s4]
        return nodes, [], {node["id"]: node for node in nodes}

    def _observed(self, **host):
        seen = {"ipv4": ["10.254.10.10/24"], "ipv6": ["2001:db8:254:10::99/64"], "ipv4_reachable": True, "ipv6_reachable": True,
                "access_interface": "Ethernet2", "attachment_verified": True, **host}
        return {"R7": {"at": "2026-11-03T03:33:50+00:00",
                       "interfaces": {"Ethernet2": {"admin_status": "UP", "oper_status": "UP", "errors": 0, "discards": 0}},
                       "ipv6": {"Ethernet1": ["2001:db8:254:96::2/64"]}, "hosts": {"H5": seen}}}

    def _overlay(self, observed):
        nodes, edges, by_name = self._graph()
        with mock.patch.object(t, "declared_hosts", return_value=self.DECLARED):
            topology_service._overlay_hosts(nodes, edges, by_name, observed, self.NOW, self.LIMITS)
        return by_name, edges

    def test_router_monitoring_v6_is_the_read_back_address_on_the_monitoring_interface(self):
        sample = self._observed()["R7"]
        self.assertEqual(topology_service._first_v6(sample, "Ethernet1"), "2001:db8:254:96::2")
        self.assertIsNone(topology_service._first_v6(sample, "Ethernet2"))
        self.assertIsNone(topology_service._first_v6({}, "Ethernet1"))

    BASELINE_END_HOST = {"role": "host", "platform": "linux-endpoint", "kind": "linux", "health": "UNKNOWN",
                         "health_reason": "No continuous monitoring stream is configured for this endpoint", "monitored": False,
                         "monitoring_address": None, "monitoring_address_v6": None, "monitoring_interface": None,
                         "monitoring_implementation": "none", "cpu_percent": None, "memory_percent": None, "attention": False}

    def test_declared_host_renders_exactly_like_the_baseline_end_hosts(self):
        # operator decision (2026-11-02): H5 is an unmanaged end host like H1-H4 -- grey (UNKNOWN), never a monitored device
        by_name, edges = self._overlay(self._observed())
        h5 = by_name["H5"]
        self.assertEqual({k: h5[k] for k in self.BASELINE_END_HOST}, self.BASELINE_END_HOST)
        self.assertNotIn("device_id", h5)
        self.assertEqual((h5["presentation_tier"], h5["x"], h5["y"]), (3, 375.0, 390.0))
        [edge] = edges
        self.assertEqual((edge["id"], edge["source"], edge["target"]), ("H5:eth1--R7:Ethernet2", "H5", "R7"))
        self.assertEqual((edge["status"], edge["status_source"], edge["attachment_source"]), ("UP", "pinned_ssh", "LAB_HOST_DECLARATION"))

    def test_host_does_not_depend_on_reachability_or_mac_evidence(self):
        # like H1-H4 (drawn from the topology file), the node follows the declaration, never a probe result
        by_name, edges = self._overlay(self._observed(attachment_verified=False, access_interface=None, ipv6_reachable=False))
        self.assertEqual(by_name["H5"]["health"], "UNKNOWN")
        self.assertEqual(edges[0]["id"], "H5:eth1--R7:Ethernet2")

    def test_undeclared_host_or_hidden_router_draws_nothing(self):
        nodes, edges, by_name = self._graph()
        with mock.patch.object(t, "declared_hosts", return_value={}):
            topology_service._overlay_hosts(nodes, edges, by_name, self._observed(), self.NOW, self.LIMITS)
        self.assertNotIn("H5", by_name)
        nodes, edges, by_name = [], [], {}
        with mock.patch.object(t, "declared_hosts", return_value=self.DECLARED):
            topology_service._overlay_hosts(nodes, edges, by_name, self._observed(), self.NOW, self.LIMITS)
        self.assertEqual((nodes, edges), ([], []))

    def test_access_link_state_follows_the_router_port_freshness(self):
        observed = self._observed()
        observed["R7"]["interfaces"]["Ethernet2"]["oper_status"] = "DOWN"
        self.assertEqual(self._overlay(observed)[1][0]["status"], "DOWN")
        observed = self._observed()
        observed["R7"]["at"] = "2026-11-03T03:20:00+00:00"
        self.assertEqual(self._overlay(observed)[1][0]["status"], "UNKNOWN")


class PlatformRowsTests(SimpleTestCase):
    def test_admitted_devices_join_their_platform_row(self):
        from core.services import nsot_service
        devices = {"R1": {"platform": "ceos"}, "R3": {"platform": "linux"}, "S1": {"platform": "ceos"}, "R6": {"platform": "ceos"},
                   "R7": {"platform": "ceos"}, "mgmt_swt": {"platform": "ceos"}, "R10": {"platform": "ceos"}}
        with mock.patch("core.services.health.inventory.managed_devices", return_value=devices):
            self.assertEqual(nsot_service._platform_devices("ceos", "-"), "R1, R6, R7, R10, S1, mgmt_swt")
            self.assertEqual(nsot_service._platform_devices("linux", "-"), "R3")
            self.assertEqual(nsot_service._platform_devices("srlinux", "documented"), "documented")
        with mock.patch("core.services.health.inventory.managed_devices", side_effect=RuntimeError):
            self.assertEqual(nsot_service._platform_devices("ceos", "documented"), "documented")


class AdmittedDeviceNsotTests(SimpleTestCase):
    """Lab 8 R6/R7 (NMAS-admitted, no Git template) read like every other network device on the NSoT pages."""

    def _detail(self, name, inventory_devices):
        from core.services import nsot_service
        compare = mock.Mock(return_value={"status": "available", "data": {"equivalent": True, "differences": []}})
        with mock.patch.object(nsot_service, "_cached", side_effect=lambda key, ttl, loader, **kw: loader()), \
             mock.patch.object(nsot_service.nsot_netbox, "get_device_detail", return_value={"status": "available", "data": {"name": name}}), \
             mock.patch.object(nsot_service.nsot_netbox, "compare_device_facts", compare), \
             mock.patch.object(nsot_service.nsot_git, "read_catalogued_file", return_value={"status": "not_found"}), \
             mock.patch.object(nsot_service.nsot_live, "get_live_target_metadata", return_value=None), \
             mock.patch.object(nsot_service, "_admitted_read_metadata", return_value={"platform": "ceos", "address": "10.254.90.2"}), \
             mock.patch.object(nsot_service, "_monitoring_links_for", return_value={}), \
             mock.patch.object(nsot_service, "_topology_neighbors_for", return_value={}), \
             mock.patch("core.services.health.inventory.load_inventory", return_value={"network_devices": inventory_devices}):
            return nsot_service.get_device_detail(name), compare

    def test_admitted_device_is_not_comparable_never_a_netbox_outage(self):
        detail, compare = self._detail("R6", {"R1": {}})
        self.assertEqual(detail["drift"]["status"], "not_comparable")
        self.assertIn("no Git template", detail["drift"]["message"])
        compare.assert_not_called()
        self.assertEqual(detail["live"], {"supported": True, "address": "10.254.90.2"})

    def test_inventory_device_still_compares_against_git(self):
        detail, compare = self._detail("R1", {"R1": {}})
        self.assertEqual(detail["drift"]["status"], "available")
        compare.assert_called_once_with("R1")

    def test_running_config_fetch_resolves_as_a_ceos_reader(self):
        from core.services import nsot_live
        with mock.patch.object(nsot_live, "get_live_target", return_value=None) as resolve:
            self.assertEqual(nsot_live.fetch_running_config("R6")["status"], "unavailable")
        resolve.assert_called_once_with("R6", platform="ceos")
