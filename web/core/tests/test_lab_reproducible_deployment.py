"""Labs 1/8/9 are reproducible from source: a fresh containerlab deployment plus master.py needs no manual recovery step.

Covers the IaC that replaced the LAB-REQ-20261201 manual recoveries: Lab 8/9 routing in the R1/R2/R4 templates, persistent
R3/R4 NAT, the Lab 8/9 ext-container links with pinned management addresses, the post-deploy lab-attachment stage, the
NetworkManager exclusion of the management interface and persistent node identity (SSH host keys, telemetry TLS).
"""

from __future__ import annotations

import ipaddress
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from unittest import mock

import jinja2
import yaml
from django.conf import settings
from django.test import SimpleTestCase

from modules import lab_attachments as att
from modules import node_identity

REPO = Path(settings.REPO_ROOT)


def inventory():
    return yaml.safe_load((REPO / "inventory.yml").read_text())


def render(node):
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(REPO / "templates")))
    return env.get_template(f"{node}.cfg.j2").render(management=inventory()["management"], node=node)


def frr_conf(script):
    body = script.split("cat > /etc/frr/frr.conf <<'EOF'\n", 1)[1]
    return body.split("\nEOF\n", 1)[0]


class RoutingTemplateTests(SimpleTestCase):
    def test_r1_r2_redistribute_lab89_internal_ospf_routes_into_rip(self):
        for node in ("R1", "R2"):
            text = (REPO / "templates" / f"{node}.cfg.j2").read_text()
            self.assertIn("ip prefix-list LAB89-V4 seq 10 permit 10.254.10.0/24", text)
            self.assertIn("ip prefix-list LAB89-V4 seq 20 permit 10.254.20.0/24", text)
            self.assertIn("route-map OSPF-INT-TO-RIP permit 10\n   match ip address prefix-list LAB89-V4", text)
            self.assertIn("   redistribute ospf match internal route-map OSPF-INT-TO-RIP\n"
                          "   redistribute ospf match external route-map OSPF-TO-RIP\n", text)

    def test_r2_carries_the_lab9_uplinks(self):
        text = (REPO / "templates" / "R2.cfg.j2").read_text()
        for line in ("interface Ethernet4\n   description LAB9_R8_UPLINK", "   ip address 10.254.82.1/29", "   ip helper-address 10.254.84.2",
                     "   ipv6 address 2001:db8:254:82::1/64", "   ip ospf area 0.0.0.20", "   ipv6 ospf 10 area 0.0.0.20",
                     "interface Ethernet5\n   description LAB9_ZTP_SVC", "   ip address 10.254.84.1/30"):
            self.assertIn(line, text)

    def test_r4_frr_advertises_h5_lan_into_ospf_and_ospfv3(self):
        conf = frr_conf(render("R4"))
        for line in ("ip prefix-list LAB8-V4 seq 10 permit 10.254.10.0/24",
                     "ipv6 prefix-list LAB8-V6 seq 10 permit 2001:db8:254:10::/64",
                     "ip route 10.254.10.0/24 10.254.90.2",
                     "ipv6 route 2001:db8:254:10::/64 2001:db8:254:90::2",
                     "ipv6 route 2001:db8:254:20::/64 2001:db8:100:104::1",
                     "interface eth4\n ip ospf area 10",
                     " redistribute static route-map LAB8-STATIC4-TO-OSPF",
                     " redistribute static route-map LAB8-STATIC6-TO-OSPF",
                     "  network 2001:db8:254:10::/64",
                     "  network 2001:db8:254:20::/64"):
            self.assertIn(line, conf)
        # Lab 8 statics are redistributed only through the LAB8 prefix filters (nothing else leaks into OSPF)
        self.assertEqual(conf.count("redistribute static"), 2)

    def test_r4_starts_staticd_so_static_routes_are_installed(self):
        script = render("R4")
        self.assertIn("if ! daemon_alive staticd; then", script)
        self.assertIn("for daemon in zebra bgpd ospfd ospf6d staticd; do", script)
        self.assertLess(script.index("daemon_alive staticd"), script.index("\nvtysh -b\n"))

    def test_r4_lab8_attachment_addressing_is_guarded_and_precedes_vtysh(self):
        script = render("R4")
        self.assertIn("if ip link show eth4 >/dev/null 2>&1; then", script)
        self.assertIn("ip addr replace 10.254.90.1/29 dev eth4", script)
        self.assertIn("ip -6 addr replace 2001:db8:254:90::1/64 dev eth4", script)
        self.assertIn("ip addr replace 10.254.92.1/30 dev eth5", script)
        self.assertLess(script.index("dev eth5"), script.index("\nvtysh -b\n"))

    def test_rendered_linux_router_scripts_are_valid_bash(self):
        if shutil.which("bash") is None:
            self.skipTest("bash unavailable")
        for node in ("R3", "R4"):
            p = subprocess.run(["bash", "-n"], input=render(node), capture_output=True, text=True, check=False)
            self.assertEqual(p.returncode, 0, f"{node}: {p.stderr}")


class NatPersistenceTests(SimpleTestCase):
    def pat(self, node):
        script = render(node)
        self.assertIn("nft delete table ip DEVICE_BUILDER_PAT 2>/dev/null || true", script)
        block = script.split("table ip DEVICE_BUILDER_PAT {", 1)[1].split("\nEOF", 1)[0]
        return sorted(line.strip() for line in block.splitlines() if "masquerade" in line)

    def test_r3_device_builder_pat_is_reapplied_on_every_converge(self):
        self.assertEqual(self.pat("R3"), ['oifname "eth2" ip saddr 10.254.20.0/24 masquerade'])

    def test_r4_device_builder_pat_covers_lab8_and_lab9(self):
        self.assertEqual(self.pat("R4"), ['oifname "eth2" ip saddr 10.254.10.0/24 masquerade',
                                          'oifname "eth2" ip saddr 10.254.20.0/24 masquerade'])

    def test_edge_pat_is_unchanged(self):
        for node in ("R3", "R4"):
            self.assertIn("table ip EDGE_PAT", render(node))


class TopologyTests(SimpleTestCase):
    def setUp(self):
        self.topo = yaml.safe_load((REPO / "srlceos01.clab.yml").read_text())["topology"]

    def test_every_lab_node_has_a_unique_pinned_management_address(self):
        lab = {n: v for n, v in self.topo["nodes"].items() if v.get("kind") != "ext-container"}
        self.assertEqual(len(lab), 15)
        v4 = [lab[n]["mgmt-ipv4"] for n in lab]
        v6 = [lab[n]["mgmt-ipv6"] for n in lab]
        self.assertEqual(len(set(v4)), 15)
        self.assertEqual(len(set(v6)), 15)
        for address in v4:
            self.assertIn(ipaddress.ip_address(address), ipaddress.ip_network("172.20.20.0/24"))
        self.assertEqual(lab["R5"]["mgmt-ipv4"], "172.20.20.14")      # gNMI collector target (address: auto)

    def test_lab8_lab9_attachments_are_ext_container_links(self):
        ext = {n for n, v in self.topo["nodes"].items() if v.get("kind") == "ext-container"}
        self.assertEqual(ext, {"nmas-demo-r6-ns", "lab9-r8-ns", "nmas-demo-svc"})
        links = [tuple(link["endpoints"]) for link in self.topo["links"] if "endpoints" in link]
        for pair in (("R4:eth4", "nmas-demo-r6-ns:eth1"), ("R4:eth5", "nmas-demo-svc:nmas-ztp0"),
                     ("R2:eth4", "lab9-r8-ns:eth1"), ("R2:eth5", "nmas-demo-svc:nmas-ztp9")):
            self.assertIn(pair, links)
        used = [e for pair in links for e in pair]
        self.assertEqual(len(used), len(set(used)), "an interface is wired twice")

    def test_frozen_lab1_links_are_unchanged(self):
        links = [tuple(link["endpoints"]) for link in self.topo["links"] if "endpoints" in link]
        lab1 = [pair for pair in links if not any(e.split(":")[0] in ("nmas-demo-r6-ns", "lab9-r8-ns", "nmas-demo-svc")
                                                   for e in pair)]
        self.assertEqual(len(lab1), 23)
        self.assertIn(("R5:eth3", "WebServer:eth1"), lab1)


class LabAttachmentInventoryTests(SimpleTestCase):
    def test_inventory_declares_every_attachment_peer_and_restored_state(self):
        spec = inventory()["lab_attachments"]
        self.assertEqual(sorted(spec["peers"]["nmas-demo-svc"]), ["nmas-ztp0", "nmas-ztp9"])
        self.assertEqual({c["container"] for c in spec["ceos"]}, {"nmas-demo-r6", "nmas-lab9-r8"})
        self.assertEqual({c["container"] for c in spec["nic_offload_off"]}, {"nmas-lab9-h1-1", "nmas-lab9-h6"})
        for route in spec["host_routes"]:
            self.assertEqual(route["dev"], "nmas-mgmt")       # Lab 8/9 device reach never uses the Docker network
            self.assertIn(route["via"], ("192.168.200.2", "192.168.200.4"))

    def test_networkmanager_exclusion_names_only_the_management_interface(self):
        text = (REPO / "deploy/network/99-nmas-mgmt-unmanaged.conf").read_text()
        lines = [line for line in text.splitlines() if line and not line.startswith("#")]
        self.assertEqual(lines, ["[keyfile]", "unmanaged-devices=interface-name:nmas-mgmt"])
        self.assertEqual(inventory()["management"]["host_interface"], "nmas-mgmt")


def proc(stdout="", rc=0):
    return subprocess.CompletedProcess([], rc, stdout, "")


class LabAttachmentStageTests(SimpleTestCase):
    def test_route_args(self):
        self.assertEqual(att.route_args({"to": "10.0.0.0/24", "via": "10.1.1.1", "dev": "x", "src": "10.1.1.2"}),
                         ["10.0.0.0/24", "via", "10.1.1.1", "dev", "x", "src", "10.1.1.2"])

    def test_absent_peer_container_is_reported_not_created(self):
        with mock.patch.object(att, "exists", return_value=False), mock.patch.object(att, "_ns") as ns:
            self.assertEqual(att.ensure_peers({"peers": {"svc": {"a": {}}}}), {"svc": "ABSENT"})
        ns.assert_not_called()

    def test_peer_addresses_and_routes_use_replace(self):
        calls = []
        with mock.patch.object(att, "exists", return_value=True), \
                mock.patch.object(att, "_ns", side_effect=lambda c, *a, check=True: calls.append(a) or proc()):
            out = att.ensure_peers({"peers": {"svc": {"z0": {"addresses": ["10.0.0.2/30"], "routes": [{"to": "10.9.0.0/29", "via": "10.0.0.1"}]}}}})
        self.assertEqual(out, {"svc:z0": "OK"})
        self.assertIn(("ip", "addr", "replace", "10.0.0.2/30", "dev", "z0"), calls)
        self.assertIn(("ip", "route", "replace", "10.9.0.0/29", "via", "10.0.0.1", "dev", "z0"), calls)

    def test_connected_ceos_port_is_not_restarted(self):
        with mock.patch.object(att, "exists", return_value=True), \
                mock.patch.object(att, "ceos_port_connected", return_value=True), mock.patch.object(att, "_run") as run:
            self.assertEqual(att.ensure_ceos_ports({"ceos": [{"container": "r6", "interface": "Ethernet1"}]}), {"r6": "CONNECTED"})
        run.assert_not_called()

    def test_recreated_ceos_port_gets_an_in_place_eos_restart(self):
        states = iter([False, True, True])
        with mock.patch.object(att, "exists", return_value=True), \
                mock.patch.object(att, "ceos_port_connected", side_effect=lambda c, i: next(states)), \
                mock.patch.object(att, "_run", return_value=proc()) as run, mock.patch.object(att.time, "sleep"):
            self.assertEqual(att.ensure_ceos_ports({"ceos": [{"container": "r6", "interface": "Ethernet1"}]}), {"r6": "REDISCOVERED"})
        run.assert_called_once_with(["docker", "exec", "r6", "systemctl", "restart", "ProcMgr"], timeout=60)

    def test_ceos_port_status_parses_the_json_status(self):
        doc = {"interfaceStatuses": {"Ethernet1": {"linkStatus": "connected"}}}
        with mock.patch.object(att, "_run", return_value=proc(json.dumps(doc))):
            self.assertTrue(att.ceos_port_connected("r6", "Ethernet1"))
        with mock.patch.object(att, "_run", return_value=proc("% error")):
            self.assertFalse(att.ceos_port_connected("r6", "Ethernet1"))

    def test_non_converged_attachment_fails_the_stage(self):
        with mock.patch.object(att, "ensure_peers", return_value={"svc:z0": "NO_LINK"}), \
                mock.patch.object(att, "ensure_ceos_ports", return_value={}), \
                mock.patch.object(att, "ensure_host_routes", return_value=[]), \
                mock.patch.object(att, "ensure_host_nics", return_value={}), \
                mock.patch.object(att, "ensure_services", return_value={}), \
                mock.patch.object(att, "ensure_end_hosts", return_value={}):
            with self.assertRaisesRegex(RuntimeError, "did not converge"):
                att.ensure_lab_attachments({"lab_attachments": {}}, log=lambda *a: None)

    def test_end_host_that_did_not_converge_fails_the_stage(self):
        with mock.patch.multiple(att, ensure_peers=mock.Mock(return_value={}), ensure_ceos_ports=mock.Mock(return_value={}),
                                 ensure_host_routes=mock.Mock(return_value=[]), ensure_host_nics=mock.Mock(return_value={}),
                                 ensure_services=mock.Mock(return_value={}), ensure_eos_config=mock.Mock(return_value={}),
                                 ensure_end_hosts=mock.Mock(return_value={"H5": {"state": "FAILED"}})):
            with self.assertRaisesRegex(RuntimeError, "H5"):
                att.ensure_lab_attachments({"lab_attachments": {}}, log=lambda *a: None)

    def test_master_runs_the_attachment_stage_and_networkmanager_exclusion(self):
        text = (REPO / "master.py").read_text()
        self.assertIn("ensure_lab_attachments(inv, log)", text)
        self.assertIn("ensure_networkmanager_exclusion(iface)", text)
        self.assertLess(text.index("ensure_networkmanager_exclusion(iface)"), text.index('ip", "addr", "flush"')
                        if 'ip", "addr", "flush"' in text else len(text))


class NodeIdentityTests(SimpleTestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)

    def test_store_directories_are_private(self):
        path = node_identity.store_dir("clab-x-R4", "ssh", self.root)
        for part in (self.root, path.parent, path):
            self.assertEqual(part.stat().st_mode & 0o777, 0o700)

    def test_pull_seeds_an_empty_store_with_private_key_modes(self):
        def docker(*args):
            if args[0] == "exec":
                return "server.crt server.key\n"
            Path(args[2]).write_text("x")
            return ""
        with mock.patch.object(node_identity, "_docker", side_effect=docker):
            self.assertEqual(node_identity.pull("c", "telemetry-tls", "/etc/t", ("server.crt", "server.key"), self.root), 2)
        store = self.root / "c" / "telemetry-tls"
        self.assertEqual((store / "server.key").stat().st_mode & 0o777, 0o600)
        self.assertEqual((store / "server.crt").stat().st_mode & 0o777, 0o644)

    def test_pull_never_overwrites_a_stored_identity(self):
        store = node_identity.store_dir("c", "ssh", self.root)
        (store / "ssh_host_ed25519_key").write_text("old")
        with mock.patch.object(node_identity, "_docker") as docker:
            self.assertEqual(node_identity.pull("c", "ssh", "/etc/ssh/nmas-identity", ("ssh_host_*_key",), self.root), 0)
        docker.assert_not_called()

    def test_push_restores_root_owned_files_with_key_modes(self):
        store = node_identity.store_dir("c", "ssh", self.root)
        (store / "ssh_host_ed25519_key").write_text("k")
        (store / "ssh_host_ed25519_key.pub").write_text("p")
        with mock.patch.object(node_identity, "_docker", return_value="") as docker:
            self.assertEqual(node_identity.push("c", "ssh", "/etc/ssh/nmas-identity", self.root), 2)
        modes = [c.args[-1] for c in docker.call_args_list if c.args[0] == "exec" and c.args[2] == "sh"]
        self.assertTrue(any("chmod 600 '/etc/ssh/nmas-identity/ssh_host_ed25519_key'" in m for m in modes))
        self.assertTrue(any("chmod 644 '/etc/ssh/nmas-identity/ssh_host_ed25519_key.pub'" in m for m in modes))

    def test_push_of_an_empty_store_does_nothing(self):
        with mock.patch.object(node_identity, "_docker") as docker:
            self.assertEqual(node_identity.push("c", "ssh", "/x", self.root), 0)
        docker.assert_not_called()

    def test_ssh_bootstrap_restores_stored_host_keys_before_generating(self):
        text = (REPO / "hostserv.py").read_text()
        self.assertIn('node_identity.push(name, "ssh", "/etc/ssh/nmas-identity")', text)
        self.assertLess(text.index('install -m 0600 -o root -g root "$key"'), text.index("ssh-keygen -A"))

    def test_telemetry_adapter_keeps_its_tls_identity_and_verification(self):
        text = (REPO / "modules/linux_telemetry_adapter.py").read_text()
        self.assertIn('node_identity.push(item["container"], "telemetry-tls", "/etc/nmas-telemetry/tls")', text)
        self.assertNotIn("verify=False", text)
        self.assertNotIn("insecure", text.lower())

    def test_identity_store_is_not_tracked(self):
        ignore = (REPO / ".gitignore").read_text().splitlines()
        self.assertIn("monitoring/runtime/*", ignore)


class LabAttachmentDirectCaseTests(SimpleTestCase):
    """Direct positive / negative cases of every lab-attachment stage step."""

    def test_route_args_rejects_a_route_without_a_next_hop(self):
        with self.assertRaises(KeyError):
            att.route_args({"to": "10.0.0.0/24"})

    def test_ensure_host_routes_returns_every_replaced_prefix(self):
        with mock.patch.object(att, "_run", return_value=proc()) as run:
            done = att.ensure_host_routes({"host_routes": [{"to": "10.254.82.2/32", "via": "192.168.200.2", "dev": "nmas-mgmt"},
                                                           {"to": "2001:db8:254:20::/64", "via": "2001:db8:200::2"}]})
        self.assertEqual(done, ["10.254.82.2/32", "2001:db8:254:20::/64"])
        self.assertEqual(run.call_args_list[1].args[0][:5], ["sudo", "-n", "ip", "-6", "route"])

    def test_ensure_host_routes_fails_when_the_route_is_refused(self):
        with mock.patch.object(att, "_run", side_effect=RuntimeError("Nexthop has invalid gateway")):
            with self.assertRaises(RuntimeError):
                att.ensure_host_routes({"host_routes": [{"to": "10.254.82.2/32", "via": "192.168.200.2"}]})

    def test_ceos_port_connected_fails_when_docker_is_unavailable(self):
        with mock.patch.object(att, "_run", side_effect=FileNotFoundError("docker")):
            with self.assertRaises(FileNotFoundError):
                att.ceos_port_connected("r6", "Ethernet1")

    def test_ensure_host_nics_returns_tx_off_for_present_hosts(self):
        with mock.patch.object(att, "exists", return_value=True), \
                mock.patch.object(att, "_ns", return_value=proc("tx-checksumming: off\n")):
            self.assertEqual(att.ensure_host_nics({"nic_offload_off": [{"container": "h6", "interface": "eth1"}]}), {"h6": "TX_OFF"})

    def test_ensure_host_nics_fails_when_ethtool_is_refused(self):
        with mock.patch.object(att, "exists", return_value=True), mock.patch.object(att, "_ns", side_effect=RuntimeError("sudo")):
            with self.assertRaises(RuntimeError):
                att.ensure_host_nics({"nic_offload_off": [{"container": "h6", "interface": "eth1"}]})

    def test_ensure_services_returns_ok_for_restarted_units(self):
        with mock.patch.object(att, "_run", return_value=proc()):
            self.assertEqual(att.ensure_services({"restart_services": ["isc-dhcp-server"]}), {"isc-dhcp-server": "OK"})

    def test_ensure_services_fails_when_systemctl_is_missing(self):
        with mock.patch.object(att, "_run", side_effect=FileNotFoundError("systemctl")):
            with self.assertRaises(FileNotFoundError):
                att.ensure_services({"restart_services": ["isc-dhcp-server"]})

    def test_ensure_lab_attachments_returns_the_converged_state(self):
        with mock.patch.object(att, "ensure_peers", return_value={"svc:z0": "OK"}), \
                mock.patch.object(att, "ensure_ceos_ports", return_value={"r6": "CONNECTED"}), \
                mock.patch.object(att, "ensure_host_routes", return_value=["10.254.82.2/32"]), \
                mock.patch.object(att, "ensure_host_nics", return_value={"h6": "TX_OFF"}), \
                mock.patch.object(att, "ensure_services", return_value={"isc-dhcp-server": "OK"}), \
                mock.patch.object(att, "ensure_eos_config", return_value={"r7:Vlan10:helper": "PRESENT"}), \
                mock.patch.object(att, "ensure_end_hosts", return_value={"H5": {"state": "OK"}}):
            result = att.ensure_lab_attachments({"lab_attachments": {}}, log=lambda *a: None)
        self.assertEqual(result["ceos"], {"r6": "CONNECTED"})
        self.assertEqual(result["end_hosts"], {"H5": {"state": "OK"}})


class NodeIdentityPullTests(SimpleTestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)

    def docker(self, *args):
        if args[0] == "exec":
            return "ssh_host_ed25519_key ssh_host_ed25519_key.pub\n"
        Path(args[2]).write_text("k")
        return ""

    def test_pull_returns_the_number_of_saved_host_keys(self):
        with mock.patch.object(node_identity, "_docker", side_effect=self.docker):
            self.assertEqual(node_identity.pull("r4", "ssh", "/etc/ssh", ("ssh_host_*_key", "ssh_host_*_key.pub"), self.root), 2)

    def test_pull_returns_saved_keys_for_a_second_node(self):
        with mock.patch.object(node_identity, "_docker", side_effect=self.docker):
            self.assertEqual(node_identity.pull("r3", "ssh", "/etc/ssh", ("ssh_host_*_key",), self.root), 2)

    def test_pull_fails_when_the_container_is_missing(self):
        with mock.patch.object(node_identity, "_docker", side_effect=RuntimeError("No such container")):
            with self.assertRaises(RuntimeError):
                node_identity.pull("gone", "ssh", "/etc/ssh", ("ssh_host_*_key",), self.root)


class HostIntegrationCaseTests(SimpleTestCase):
    def test_exists_returns_true_for_an_inspectable_container(self):
        with mock.patch.object(att, "_run", return_value=proc("[]")):
            self.assertTrue(att.exists("nmas-demo-svc"))

    def test_exists_fails_when_docker_is_unavailable(self):
        with mock.patch.object(att, "_run", side_effect=FileNotFoundError("docker")):
            with self.assertRaises(FileNotFoundError):
                att.exists("nmas-demo-svc")

    def test_networkmanager_exclusion_returns_unmanaged_after_installing_the_drop_in(self):
        target = Path(tempfile.mkdtemp()) / "99-nmas-mgmt-unmanaged.conf"
        self.addCleanup(shutil.rmtree, target.parent)
        runs = []
        with mock.patch.object(att, "NM_TARGET", target), \
                mock.patch.object(att, "_run", side_effect=lambda argv, check=True: runs.append(argv) or proc()):
            self.assertEqual(att.ensure_networkmanager_exclusion("nmas-mgmt"), "UNMANAGED")
        self.assertIn(["sudo", "-n", "nmcli", "device", "set", "nmas-mgmt", "managed", "no"], runs)
        self.assertTrue(any(argv[:3] == ["sudo", "-n", "install"] for argv in runs))

    def test_networkmanager_exclusion_refuses_without_networkmanager(self):
        with mock.patch.object(att, "_run", return_value=proc(rc=3)) as run:
            self.assertEqual(att.ensure_networkmanager_exclusion("nmas-mgmt"), "NM_NOT_RUNNING")
        run.assert_called_once()

    def test_networkmanager_exclusion_fails_when_the_drop_in_cannot_be_installed(self):
        target = Path(tempfile.mkdtemp()) / "99.conf"
        self.addCleanup(shutil.rmtree, target.parent)

        def run(argv, check=True):
            if argv[:3] == ["sudo", "-n", "install"]:
                raise RuntimeError("sudo: a password is required")
            return proc()
        with mock.patch.object(att, "NM_TARGET", target), mock.patch.object(att, "_run", side_effect=run):
            with self.assertRaises(RuntimeError):
                att.ensure_networkmanager_exclusion("nmas-mgmt")


class WebServerHttpsTests(SimpleTestCase):
    def setUp(self):
        import hostserv
        self.hostserv = hostserv

    def test_https_returns_after_verifying_both_families_with_the_pinned_certificate(self):
        docker = mock.Mock(return_value=subprocess.CompletedProcess([], 0, "", ""))
        with mock.patch.object(node_identity, "push", return_value=2) as push, \
                mock.patch.object(node_identity, "pull", return_value=0) as pull:
            self.hostserv.ensure_webserver_https("srlceos01", "WebServer", docker, log=None)
        push.assert_called_once_with("clab-srlceos01-WebServer", "https-tls", "/etc/ssl/nmas-web")
        pull.assert_called_once()
        script = docker.call_args.args[0][-1]
        self.assertIn("subjectAltName=DNS:WebServer,IP:172.30.50.10,IP:2001:db8:3050::10", script)
        self.assertIn("curl -fsS --cacert \"$D/server.crt\" https://172.30.50.10/", script)
        self.assertIn("--cacert \"$D/server.crt\" 'https://[2001:db8:3050::10]/'", script)
        self.assertNotIn(" -k ", script)
        self.assertNotIn("--insecure", script)
        self.assertIn("apache2ctl graceful", script)
        self.assertNotIn("addr flush", script)          # safe on a running lab: addressing untouched

    def test_https_fails_when_the_local_verification_fails(self):
        docker = mock.Mock(side_effect=RuntimeError("curl: (60) SSL certificate problem"))
        with mock.patch.object(node_identity, "push", return_value=0), mock.patch.object(node_identity, "pull") as pull:
            with self.assertRaises(RuntimeError):
                self.hostserv.ensure_webserver_https("srlceos01", "WebServer", docker)
        pull.assert_not_called()
