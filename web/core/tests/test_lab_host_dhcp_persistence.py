"""Lab 8/9 end hosts (H5, H1-1, H6): restart persistence, DHCP from the NMAS DHCP service, IPAM (NetBox) as the record.

* labs/lab-hosts/lab_hosts_ensure.py -- holder namespace, link, DHCP-client host container, peer port / data plane
* netbox/lab_clients.yml + netbox/scripts/populate_lab_clients.py -- the IPAM intent and its reconciler
* modules/ipam_context.get_lab_client_dhcp_context -> dhcp/dhcpd.conf.j2 -- the rendered DHCP service
* modules/lab_attachments.ensure_eos_config -- the relays / routes the gateways need
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import ipaddress
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import jinja2
import yaml
from django.conf import settings
from django.test import SimpleTestCase

from core.services.test_governance.cases import NEGATIVE, POSITIVE, case
from modules import ipam_context, netbox_ipam
from modules import lab_attachments as att

REPO = Path(settings.REPO_ROOT)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, REPO / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ens = load("lab_hosts_ensure", "labs/lab-hosts/lab_hosts_ensure.py")
sys.path.insert(0, str(REPO / "netbox/scripts"))
pop = load("populate_lab_clients", "netbox/scripts/populate_lab_clients.py")

SPEC = json.loads((REPO / "labs/lab-hosts/hosts.json").read_text())
H5 = SPEC["hosts"][0]


def proc(stdout="", rc=0):
    return subprocess.CompletedProcess([], rc, stdout, "")


# --- the host spec carries no static addressing ------------------------------------------------------------------------
class HostSpecTests(SimpleTestCase):
    @case("CFG:labs/lab-hosts/hosts.json:LOAD:POSITIVE", target="labs/lab-hosts/hosts.json", polarity=POSITIVE,
          condition="the tracked Lab 8/9 end-host spec", expected="lab_hosts_ensure.load_spec validates it (H5, H1-1, H6)")
    def test_tracked_spec_loads_through_the_ensure_loader(self):
        self.assertEqual([h["name"] for h in ens.load_spec()["hosts"]], ["H5", "H1-1", "H6"])

    @case("CFG:labs/lab-hosts/hosts.json:MALFORMED:NEGATIVE", target="labs/lab-hosts/hosts.json", polarity=NEGATIVE,
          condition="a non-JSON / wrong-schema / host-without-peer / duplicate-host copy of the spec",
          expected="load_spec raises ValueError before any container is touched")
    def test_malformed_spec_copies_are_refused(self):
        no_peer = json.loads(json.dumps(SPEC)); del no_peer["hosts"][0]["peer"]["ceos"]
        for label, text in (("not JSON", "{"), ("wrong schema", json.dumps({**SPEC, "schema": "x/1"})),
                            ("host without peer ceos", json.dumps(no_peer)),
                            ("duplicate host", json.dumps({**SPEC, "hosts": SPEC["hosts"] + SPEC["hosts"][:1]})),
                            ("no hosts", json.dumps({**SPEC, "hosts": []}))):
            path = Path(tempfile.mkdtemp()) / "hosts.json"
            path.write_text(text)
            with self.subTest(label), self.assertRaises(ValueError):
                ens.load_spec(path)

    def test_hosts_are_h5_h1_1_h6_with_dhcp_ipv4_and_no_static_address(self):
        self.assertEqual([h["name"] for h in SPEC["hosts"]], ["H5", "H1-1", "H6"])
        for host in SPEC["hosts"]:
            self.assertEqual(host["ipv4_mode"], "dhcp")
            self.assertNotIn("ipv4", host)
            self.assertNotIn("gateway4", host)
            self.assertTrue(host["holder"].endswith("-ns"))

    def test_host_macs_match_the_ipam_reservations(self):
        manifest = yaml.safe_load((REPO / "netbox/lab_clients.yml").read_text())
        self.assertEqual({h["name"]: h["mac"] for h in SPEC["hosts"]}, {h["name"]: h["mac"] for h in manifest["hosts"]})

    def test_host_command_runs_the_dhcp_client_in_the_foreground(self):
        command = ens.host_command(H5)
        self.assertEqual(command[:2], ["sh", "-c"])
        self.assertIn("until ip link show eth1", command[2])
        self.assertIn("exec udhcpc -f -i eth1 -x hostname:H5 -s /usr/share/udhcpc/default.script", command[2])


# --- ensure: holder / host container ----------------------------------------------------------------------------------
def info(mode="container:holder-id", cmd=None, caps=("NET_ADMIN",), running=True):
    return {"Id": "holder-id", "State": {"Running": running, "Pid": 42},
            "HostConfig": {"NetworkMode": mode, "CapAdd": list(caps)}, "Config": {"Cmd": cmd if cmd is not None else ens.host_command(H5)}}


class HostContainerTests(SimpleTestCase):
    def test_host_in_holder_is_true_only_for_the_dhcp_client_in_the_holder_namespace(self):
        with mock.patch.object(ens, "inspect", side_effect=lambda c: info() if c == H5["container"] else info(mode="none")):
            self.assertTrue(ens.host_in_holder(H5))

    def test_host_in_holder_is_false_for_the_static_net_none_host(self):
        static = info(mode="none", cmd=["sleep", "infinity"], caps=())
        with mock.patch.object(ens, "inspect", side_effect=lambda c: static if c == H5["container"] else info(mode="none")):
            self.assertFalse(ens.host_in_holder(H5))

    def test_host_in_holder_is_none_when_the_host_is_absent(self):
        with mock.patch.object(ens, "inspect", side_effect=lambda c: None if c == H5["container"] else info(mode="none")):
            self.assertIsNone(ens.host_in_holder(H5))

    def test_ensure_host_container_creates_the_dhcp_client_in_the_holder_namespace(self):
        calls, actions = [], []
        with mock.patch.object(ens, "host_in_holder", return_value=None), mock.patch.object(ens, "inspect", return_value=None), \
                mock.patch.object(ens, "run", side_effect=lambda argv, **kw: calls.append(argv) or proc()):
            ens.ensure_host_container(H5, "alpine:latest", actions)
        (create,) = calls
        self.assertEqual(create[:4], ["docker", "run", "-d", "--name"])
        self.assertIn(f"container:{H5['holder']}", create)
        self.assertIn("NET_ADMIN", create)
        self.assertEqual(create[-3:], ens.host_command(H5))
        self.assertEqual(actions, ["host_created_in_holder"])

    def test_ensure_host_container_replaces_a_joined_static_host(self):
        calls, actions = [], []
        with mock.patch.object(ens, "host_in_holder", return_value=False), mock.patch.object(ens, "inspect", return_value=info()), \
                mock.patch.object(ens, "run", side_effect=lambda argv, **kw: calls.append(argv) or proc()):
            ens.ensure_host_container(H5, "alpine:latest", actions)
        self.assertEqual(calls[0], ["docker", "rm", "-f", H5["container"]])
        self.assertEqual(actions, ["host_replaced_with_dhcp_client", "host_created_in_holder"])

    def test_ensure_host_container_leaves_a_running_dhcp_host_alone(self):
        with mock.patch.object(ens, "host_in_holder", return_value=True), mock.patch.object(ens, "inspect", return_value=info()), \
                mock.patch.object(ens, "run") as run:
            ens.ensure_host_container(H5, "alpine:latest", [])
        run.assert_not_called()

    def test_ensure_holder_creates_a_net_none_holder_with_the_host_name(self):
        calls, actions = [], []
        states = iter([None, info(mode="none")])
        with mock.patch.object(ens, "inspect", side_effect=lambda c: next(states)), \
                mock.patch.object(ens, "run", side_effect=lambda argv, **kw: calls.append(argv) or proc()):
            self.assertEqual(ens.ensure_holder(H5, "alpine:latest", actions), "42")
        self.assertIn("--hostname", calls[0])
        self.assertIn("none", calls[0])
        self.assertEqual(actions, ["holder_created"])

    def test_ensure_holder_fails_when_the_holder_cannot_run(self):
        with mock.patch.object(ens, "inspect", return_value=info(running=False)), mock.patch.object(ens, "run", return_value=proc()):
            with self.assertRaises(ens.EnsureError):
                ens.ensure_holder(H5, "alpine:latest", [])

    def test_rejoin_restarts_a_host_left_in_an_old_namespace(self):
        actions = []
        with mock.patch.object(ens, "host_in_holder", return_value=True), mock.patch.object(ens, "running_pid", return_value="7"), \
                mock.patch.object(ens, "netns_id", side_effect=["net:[1]", "net:[2]"]), \
                mock.patch.object(ens, "run", return_value=proc()) as run, mock.patch.object(ens.time, "sleep"):
            ens.rejoin_if_diverged(H5, "42", actions)
        run.assert_called_once_with(["docker", "restart", "-t", "1", H5["container"]])
        self.assertEqual(actions, ["host_rejoined_holder_netns"])


# --- ensure: link / data plane ----------------------------------------------------------------------------------------
class LinkTests(SimpleTestCase):
    def test_existing_eth1_is_left_alone(self):
        with mock.patch.object(ens, "link", return_value={"ifname": "eth1"}), mock.patch.object(ens, "run") as run:
            ens.ensure_link(H5, "1", "2", 0, [])
        run.assert_not_called()

    def test_a_peer_interface_still_in_use_is_never_replaced(self):
        with mock.patch.object(ens, "link", side_effect=lambda pid, name: None if pid == "1" else {"ifname": name}):
            with self.assertRaisesRegex(ens.EnsureError, "PEER_INTERFACE_IN_USE"):
                ens.ensure_link(H5, "1", "2", 0, [])

    def test_missing_link_is_created_with_the_fixed_macs(self):
        runs, nss, actions = [], [], []
        with mock.patch.object(ens, "link", return_value=None), \
                mock.patch.object(ens, "run", side_effect=lambda argv, **kw: runs.append(argv) or proc()), \
                mock.patch.object(ens, "ns", side_effect=lambda pid, *a, **kw: nss.append(a) or proc()):
            ens.ensure_link(H5, "1", "2", 0, actions)
        self.assertEqual(runs[0][3:6], ["ip", "link", "add"][1:] + [runs[0][5]])
        self.assertIn(("ip", "link", "set", runs[0][5], "name", "eth1", "address", H5["mac"], "mtu", "1500"), nss)
        self.assertTrue(any(a[4:8] == ("name", H5["peer"]["interface"], "address", H5["peer"]["mac"]) for a in nss))
        self.assertEqual(actions, ["link_created"])

    def test_addressing_never_configures_an_ipv4_address(self):
        nss = []
        with mock.patch.object(ens, "ns", side_effect=lambda pid, *a, **kw: nss.append(a) or proc("1\n" if "-n" in a else "")), \
                mock.patch.object(ens, "link", return_value={"address": H5["mac"], "flags": ["UP"]}):
            ens.ensure_addressing(H5, "1", [])
        self.assertFalse([a for a in nss if "addr" in a and ("add" in a or "replace" in a)])
        self.assertFalse([a for a in nss if "route" in a])

    def test_gateway_ok_requires_a_lease_and_a_reachable_dhcp_gateway(self):
        replies = {"route": proc("default via 10.254.10.1 dev eth1"), "addr": proc("2: eth1 inet 10.254.10.10/24 brd x"),
                   "ping": proc()}
        with mock.patch.object(ens, "ns", side_effect=lambda pid, *a, **kw: replies["route" if "route" in a else "addr" if "addr" in a else "ping"]):
            self.assertTrue(ens.gateway_ok(H5, "1"))
        with mock.patch.object(ens, "ns", return_value=proc("")):
            self.assertFalse(ens.gateway_ok(H5, "1"))

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        patcher = mock.patch.multiple(ens, RESTART_STAMP=str(self.tmp / "{}.stamp"), PENDING=str(self.tmp / "{}.pending"),
                                      STALE=str(self.tmp / "{}.stale"))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.pending = Path(str(self.tmp / "{}.pending").format(H5["container"]))

    def test_routine_tick_with_a_connected_port_never_restarts_the_peer(self):
        with mock.patch.object(ens, "running_pid", return_value="9"), mock.patch.object(ens, "ceos_connected", return_value=True), \
                mock.patch.object(ens, "stale_data_plane", return_value=False), mock.patch.object(ens, "run") as run:
            ens.ensure_peer_port(H5, "1", [])
        run.assert_not_called()

    def test_stale_connected_port_without_a_marker_restarts_the_peer_once(self):
        actions = []
        leases = iter([False, True])
        with mock.patch.object(ens, "running_pid", return_value="9"), mock.patch.object(ens, "unsaved_config", return_value=False), \
                mock.patch.object(ens, "ceos_connected", return_value=True), mock.patch.object(ens, "stale_data_plane", return_value=True), \
                mock.patch.object(ens, "run", return_value=proc()) as run, \
                mock.patch.object(ens, "wait", side_effect=lambda pred, seconds: next(leases) if seconds != 300 else True):
            ens.ensure_peer_port(H5, "1", actions)
        run.assert_called_once_with(["docker", "exec", H5["peer"]["ceos"], "systemctl", "restart", "ProcMgr"])
        self.assertEqual(actions, ["stale_data_plane_detected", "peer_eos_restarted"])
        self.assertFalse(self.pending.exists())

    def test_stale_connected_port_still_respects_the_peer_rate_limit(self):
        Path(ens.RESTART_STAMP.format(H5["peer"]["ceos"])).touch()
        with mock.patch.object(ens, "running_pid", return_value="9"), mock.patch.object(ens, "ceos_connected", return_value=True), \
                mock.patch.object(ens, "stale_data_plane", return_value=True), mock.patch.object(ens, "run") as run, \
                mock.patch.object(ens, "wait", return_value=False):
            with self.assertRaisesRegex(ens.EnsureError, "RATE_LIMITED"):
                ens.ensure_peer_port(H5, "1", [])
        run.assert_not_called()
        self.assertTrue(self.pending.exists())                  # the repair is retried after the window

    def stale_ticks(self, *, leased=False, learned=False, ticks=ens.STALE_TICKS):
        with mock.patch.object(ens, "gateway_ok", return_value=leased), mock.patch.object(ens, "peer_learned_mac", return_value=learned):
            return [ens.stale_data_plane(H5, "1") for _ in range(ticks)]

    def test_stale_data_plane_returns_true_only_after_consecutive_ticks_without_lease_or_mac(self):
        self.assertEqual(self.stale_ticks(), [False] * (ens.STALE_TICKS - 1) + [True])
        self.assertFalse(Path(ens.STALE.format(H5["container"])).exists())      # the count restarts after escalating

    def test_stale_data_plane_never_counts_a_dhcp_outage_where_the_mac_is_learned(self):
        self.assertEqual(self.stale_ticks(learned=True, ticks=5), [False] * 5)

    def test_stale_data_plane_never_counts_a_leased_host_or_an_unreadable_mac_table(self):
        self.assertEqual(self.stale_ticks(leased=True, ticks=5), [False] * 5)
        self.assertEqual(self.stale_ticks(learned=None, ticks=5), [False] * 5)

    def test_stale_data_plane_resets_the_count_when_the_mac_is_learned_again(self):
        self.stale_ticks(ticks=ens.STALE_TICKS - 1)
        self.stale_ticks(learned=True, ticks=1)
        self.assertEqual(self.stale_ticks(ticks=ens.STALE_TICKS - 1), [False] * (ens.STALE_TICKS - 1))

    def test_stale_data_plane_treats_a_corrupt_counter_as_the_first_tick(self):
        Path(ens.STALE.format(H5["container"])).write_text("garbage")
        self.assertEqual(self.stale_ticks(ticks=1), [False])
        self.assertEqual(Path(ens.STALE.format(H5["container"])).read_text(), "1")

    def test_peer_learned_mac_returns_true_for_the_host_port_only(self):
        table = {"unicastTable": {"tableEntries": [{"interface": H5["peer"]["ceos_interface"], "vlanId": 10}]}}
        with mock.patch.object(ens, "run", return_value=proc(json.dumps(table))) as run:
            self.assertTrue(ens.peer_learned_mac(H5))
        self.assertIn("show mac address-table address cadd.232d.10ca | json", run.call_args.args[0])
        other = {"unicastTable": {"tableEntries": [{"interface": "Ethernet9", "vlanId": 10}]}}
        with mock.patch.object(ens, "run", return_value=proc(json.dumps(other))):
            self.assertFalse(ens.peer_learned_mac(H5))

    def test_peer_learned_mac_is_unknown_when_the_table_cannot_be_read(self):
        for output in ("", "% Invalid input", json.dumps({"unicastTable": {}})):
            with mock.patch.object(ens, "run", return_value=proc(output, rc=1)):
                self.assertIsNone(ens.peer_learned_mac(H5))

    def test_pending_link_is_retried_on_a_later_tick_and_cleared_once_leased(self):
        self.pending.touch()
        with mock.patch.object(ens, "running_pid", return_value="9"), mock.patch.object(ens, "ceos_connected", return_value=True), \
                mock.patch.object(ens, "wait", return_value=True) as wait, mock.patch.object(ens, "run") as run:
            ens.ensure_peer_port(H5, "1", [])
        wait.assert_called_once()
        run.assert_not_called()
        self.assertFalse(self.pending.exists())

    def test_peer_with_unsaved_config_is_never_restarted(self):
        with mock.patch.object(ens, "running_pid", return_value="9"), mock.patch.object(ens, "ceos_connected", return_value=True), \
                mock.patch.object(ens, "wait", return_value=False), \
                mock.patch.object(ens, "run", return_value=proc("+interface Ethernet9\n")) as run:
            with self.assertRaisesRegex(ens.EnsureError, "UNSAVED_CONFIG"):
                ens.ensure_peer_port(H5, "1", ["link_created"])
        self.assertNotIn("ProcMgr", " ".join(" ".join(c.args[0]) for c in run.call_args_list))
        self.assertTrue(self.pending.exists())                  # retried on the next tick

    def test_unsaved_config_is_assumed_when_the_diff_cannot_be_read(self):
        with mock.patch.object(ens, "run", return_value=proc("", rc=1)):
            self.assertTrue(ens.unsaved_config("r7"))
        with mock.patch.object(ens, "run", return_value=proc("")):
            self.assertFalse(ens.unsaved_config("r7"))

    def test_recreated_link_without_a_lease_restarts_the_peer_eos_once(self):
        actions = ["link_created"]
        leases = iter([False, True])
        with mock.patch.object(ens, "running_pid", return_value="9"), mock.patch.object(ens, "unsaved_config", return_value=False), \
                mock.patch.object(ens, "ceos_connected", return_value=True), mock.patch.object(ens, "run", return_value=proc()) as run, \
                mock.patch.object(ens, "wait", side_effect=lambda pred, seconds: next(leases) if seconds != 300 else True):
            ens.ensure_peer_port(H5, "1", actions)
        run.assert_called_once_with(["docker", "exec", H5["peer"]["ceos"], "systemctl", "restart", "ProcMgr"])
        self.assertIn("peer_eos_restarted", actions)
        self.assertFalse(self.pending.exists())

    def test_peer_restart_is_rate_limited(self):
        Path(ens.RESTART_STAMP.format(H5["peer"]["ceos"])).touch()
        with mock.patch.object(ens, "running_pid", return_value="9"), \
                mock.patch.object(ens, "ceos_connected", return_value=True), mock.patch.object(ens, "run") as run, \
                mock.patch.object(ens, "wait", return_value=False):
            with self.assertRaisesRegex(ens.EnsureError, "RATE_LIMITED"):
                ens.ensure_peer_port(H5, "1", ["link_created"])
        run.assert_not_called()


class EnsureAllTests(SimpleTestCase):
    def test_absent_peer_is_reported_not_failed(self):
        with mock.patch.object(ens, "running_pid", return_value=""):
            self.assertEqual(ens.ensure_host(H5, "alpine:latest", 0)["state"], "PEER_ABSENT")

    def test_ensure_all_reports_a_failure_per_host(self):
        with mock.patch.object(ens, "prepare_host", return_value=("1", [])), \
                mock.patch.object(ens, "finish_host", side_effect=ens.EnsureError("NO_DHCP_LEASE_OR_GATEWAY")):
            result = ens.ensure_all(SPEC)
        self.assertEqual({r["state"] for r in result.values()}, {"FAILED"})

    def test_ensure_all_prepares_every_link_before_judging_any_peer_port(self):
        order = []
        with mock.patch.object(ens, "prepare_host", side_effect=lambda h, i, n: order.append(("prepare", h["name"])) or ("1", [])), \
                mock.patch.object(ens, "finish_host", side_effect=lambda h, pid, a: order.append(("finish", h["name"])) or {"state": "OK"}):
            ens.ensure_all(SPEC)
        self.assertEqual([step for step, _ in order], ["prepare"] * 3 + ["finish"] * 3)

    def test_failed_prepare_never_blocks_the_other_hosts(self):
        def prepare(host, image, index):
            if host["name"] == "H5":
                raise ens.EnsureError("PEER_INTERFACE_IN_USE")
            return None if host["name"] == "H6" else ("1", [])
        with mock.patch.object(ens, "prepare_host", side_effect=prepare), \
                mock.patch.object(ens, "finish_host", return_value={"state": "OK"}) as finish:
            result = ens.ensure_all(SPEC)
        self.assertEqual({k: v["state"] for k, v in result.items()}, {"H5": "FAILED", "H1-1": "OK", "H6": "PEER_ABSENT"})
        self.assertEqual(list(result), ["H5", "H1-1", "H6"])
        finish.assert_called_once()

    def test_converged_host_is_ok_without_actions(self):
        steps = ("ensure_link", "ensure_addressing", "ensure_host_container", "ensure_peer_port", "rejoin_if_diverged")
        with mock.patch.object(ens, "running_pid", return_value="9"), mock.patch.object(ens, "ensure_holder", return_value="1"), \
                mock.patch.object(ens, "host_in_holder", return_value=True), \
                mock.patch.multiple(ens, **{s: mock.DEFAULT for s in steps}), \
                mock.patch.object(ens, "verify", return_value={"dhcp_lease": True, "ipv4": ["10.254.10.10/24"]}):
            self.assertEqual(ens.ensure_host(H5, "alpine:latest", 0)["state"], "OK")

    def test_host_without_a_lease_fails(self):
        steps = ("ensure_link", "ensure_addressing", "ensure_host_container", "ensure_peer_port", "rejoin_if_diverged")
        with mock.patch.object(ens, "running_pid", return_value="9"), mock.patch.object(ens, "ensure_holder", return_value="1"), \
                mock.patch.object(ens, "host_in_holder", return_value=True), \
                mock.patch.multiple(ens, **{s: mock.DEFAULT for s in steps}), \
                mock.patch.object(ens, "verify", return_value={"dhcp_lease": False}):
            with self.assertRaisesRegex(ens.EnsureError, "NO_DHCP_LEASE"):
                ens.ensure_host(H5, "alpine:latest", 0)

    def test_main_is_disabled_by_the_flag_file(self):
        with mock.patch.object(ens.os.path, "exists", return_value=True), mock.patch.object(ens, "ensure_all") as run:
            self.assertEqual(ens.main(), 0)
        run.assert_not_called()


# --- IPAM intent ------------------------------------------------------------------------------------------------------
class IpamIntentTests(SimpleTestCase):
    def manifest(self):
        return yaml.safe_load((REPO / "netbox/lab_clients.yml").read_text())

    def test_repo_manifest_is_valid(self):
        pop.validate_manifest(self.manifest())

    def test_eui64_matches_the_hosts_live_slaac_addresses(self):
        self.assertEqual(pop.eui64("2001:db8:254:10::/64", "ca:dd:23:2d:10:ca"), "2001:db8:254:10:c8dd:23ff:fe2d:10ca")
        self.assertEqual(pop.eui64("2001:db8:254:20::/64", "7e:84:f1:75:62:b5"), "2001:db8:254:20:7c84:f1ff:fe75:62b5")

    def test_reservation_inside_the_dynamic_range_is_rejected(self):
        m = self.manifest()
        m["hosts"][0]["ipv4"] = "10.254.10.150"
        with self.assertRaisesRegex(ValueError, "outside the DHCP range"):
            pop.validate_manifest(m)

    def test_duplicate_mac_and_multicast_mac_are_rejected(self):
        m = self.manifest()
        m["hosts"][2]["mac"] = m["hosts"][1]["mac"]
        with self.assertRaisesRegex(ValueError, "duplicate"):
            pop.validate_manifest(m)
        m = self.manifest()
        m["hosts"][0]["mac"] = "01:00:5e:00:00:01"
        with self.assertRaisesRegex(ValueError, "unicast"):
            pop.validate_manifest(m)

    def test_gateway_inside_the_range_is_rejected(self):
        m = self.manifest()
        m["segments"][0]["gateway_v4"] = "10.254.10.120/24"
        with self.assertRaisesRegex(ValueError, "gateway"):
            pop.validate_manifest(m)

    def test_relay_target_is_the_nmas_dhcp_service(self):
        for seg in self.manifest()["segments"]:
            self.assertEqual(seg["relay_targets"], ["192.168.200.100"])


# --- NetBox -> DHCP context -------------------------------------------------------------------------------------------
def nb_record(**kw):
    return SimpleNamespace(**kw)


class FakeEndpoint:
    def __init__(self, rows):
        self.rows = rows

    def filter(self, **kw):
        rows = self.rows
        if "parent" in kw:
            net = ipaddress.ip_network(kw["parent"])
            rows = [r for r in rows if ipaddress.ip_interface(r.address).ip in net]
        if "status" in kw:
            rows = [r for r in rows if r.status == kw["status"]]
        if "tag" in kw:
            rows = [r for r in rows if kw["tag"] in r.tags]
        return rows


def fake_client(*, reservation="10.254.10.10/24", relay="192.168.200.100", ranges=1):
    prefixes = [nb_record(prefix="10.254.10.0/24", description="Lab 8", custom_fields={"dhcp_relay_targets": relay},
                          tags=["dhcp-lab-client"]),
                nb_record(prefix="2001:db8:254:10::/64", description="", custom_fields={}, tags=["dhcp-lab-client"])]
    rng = [nb_record(start_address="10.254.10.100/24", end_address="10.254.10.179/24", tags=["dhcp-lab-client"])] * ranges
    addresses = [nb_record(address="10.254.10.1/24", status="active", tags=["dhcp-gateway", "dhcp-lab-client"], custom_fields={},
                           dns_name=""),
                 nb_record(address=reservation, status="dhcp", tags=["dhcp-lab-client"], dns_name="h5",
                           custom_fields={"dhcp_client_mac": "CA:DD:23:2D:10:CA"})]
    return SimpleNamespace(ipam=SimpleNamespace(prefixes=FakeEndpoint(prefixes), ip_ranges=FakeEndpoint(rng),
                                                ip_addresses=FakeEndpoint(addresses)))


class LabClientContextTests(SimpleTestCase):
    def test_context_returns_the_segment_with_its_reservation(self):
        (seg,) = ipam_context.get_lab_client_dhcp_context(fake_client())
        self.assertEqual((seg["network"], seg["netmask"], seg["start"], seg["end"], seg["gateway"]),
                         ("10.254.10.0", "255.255.255.0", "10.254.10.100", "10.254.10.179", "10.254.10.1"))
        self.assertEqual(seg["reservations"], [{"name": "h5", "mac": "ca:dd:23:2d:10:ca", "address": "10.254.10.10"}])

    def test_context_fails_closed_on_a_reservation_inside_the_range(self):
        with self.assertRaisesRegex(netbox_ipam.NetboxModelError, "inside the dynamic range"):
            ipam_context.get_lab_client_dhcp_context(fake_client(reservation="10.254.10.120/24"))

    def test_context_fails_closed_when_nmas_is_not_a_relay_target(self):
        with self.assertRaisesRegex(netbox_ipam.NetboxModelError, "relay target"):
            ipam_context.get_lab_client_dhcp_context(fake_client(relay="10.9.9.9"))

    def test_context_fails_closed_without_exactly_one_range(self):
        with self.assertRaisesRegex(netbox_ipam.NetboxModelError, "exactly one"):
            ipam_context.get_lab_client_dhcp_context(fake_client(ranges=2))

    def test_nmas_context_carries_the_lab_segments_and_refuses_overlap(self):
        base = {"management": {}, "ipv4_subnets": [{"network": "192.168.10.0", "netmask": "255.255.255.0"}], "ipv6_subnets": []}
        lab = [{"prefix": "10.254.10.0/24"}]
        with mock.patch.object(ipam_context, "get_dhcp_pool_context", return_value=[]), \
                mock.patch.object(ipam_context, "get_nmas_dhcp_context", return_value=base), \
                mock.patch.object(ipam_context, "get_r2_protected_addresses", return_value=set()), \
                mock.patch.object(ipam_context, "validate_dhcp_pool_safety", return_value=[]), \
                mock.patch.object(ipam_context, "get_lab_client_dhcp_context", return_value=lab):
            self.assertEqual(ipam_context.build_and_validate_nmas_dhcp_context(client=object())["lab_ipv4_subnets"], lab)
        with mock.patch.object(ipam_context, "get_dhcp_pool_context", return_value=[]), \
                mock.patch.object(ipam_context, "get_nmas_dhcp_context", return_value=base), \
                mock.patch.object(ipam_context, "get_r2_protected_addresses", return_value=set()), \
                mock.patch.object(ipam_context, "validate_dhcp_pool_safety", return_value=[]), \
                mock.patch.object(ipam_context, "get_lab_client_dhcp_context", return_value=[{"prefix": "192.168.10.0/25"}]):
            with self.assertRaisesRegex(netbox_ipam.NetboxModelError, "overlap"):
                ipam_context.build_and_validate_nmas_dhcp_context(client=object())

    def test_dhcpd_template_renders_the_lab_subnet_and_mac_reservations(self):
        env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(REPO)))
        (seg,) = ipam_context.get_lab_client_dhcp_context(fake_client())
        text = env.get_template("dhcp/dhcpd.conf.j2").render(dhcp={
            "management": {"v4_network": "192.168.200.0", "v4_netmask": "255.255.255.0"}, "ipv4_subnets": [], "lab_ipv4_subnets": [seg]})
        self.assertIn("subnet 10.254.10.0 netmask 255.255.255.0 {\n  range 10.254.10.100 10.254.10.179;\n  option routers 10.254.10.1;", text)
        self.assertIn("host lab-h5 {\n  hardware ethernet ca:dd:23:2d:10:ca;\n  fixed-address 10.254.10.10;\n}", text)

    def test_lab1_vlan_lookup_is_scoped_to_the_lab1_site(self):
        with mock.patch.object(netbox_ipam, "_get_one", return_value=None) as get_one:
            with self.assertRaises(netbox_ipam.NetboxModelError):
                netbox_ipam.get_vlan(10, client=SimpleNamespace(ipam=SimpleNamespace(vlans=None)))
        self.assertEqual(get_one.call_args.kwargs, {"vid": 10, "site": netbox_ipam.LAB1_SITE_SLUG})


# --- gateways relay to NMAS -------------------------------------------------------------------------------------------
class EosConfigTests(SimpleTestCase):
    ITEM = {"container": "nmas-demo-r7", "interface": "Vlan10", "line": "ip helper-address 192.168.200.100"}

    def test_inventory_relays_both_lab_gateways_and_routes_the_server(self):
        spec = yaml.safe_load((REPO / "inventory.yml").read_text())["lab_attachments"]
        lines = {(i["container"], i.get("interface"), i["line"]) for i in spec["eos_config"]}
        self.assertIn(("nmas-demo-r7", "Vlan10", "ip helper-address 192.168.200.100"), lines)
        self.assertIn(("nmas-lab9-r8", "Vlan10", "ip helper-address 192.168.200.100"), lines)
        routes = {r["to"]: r["via"] for r in spec["host_routes"]}
        self.assertEqual((routes["10.254.10.0/24"], routes["10.254.20.0/24"]), ("192.168.200.4", "192.168.200.2"))

    def test_present_line_is_not_reapplied(self):
        with mock.patch.object(att, "exists", return_value=True), mock.patch.object(att, "eos_line_present", return_value=True), \
                mock.patch.object(att, "_run") as run:
            self.assertEqual(set(att.ensure_eos_config({"eos_config": [self.ITEM]}).values()), {"PRESENT"})
        run.assert_not_called()

    def test_missing_line_is_applied_and_saved(self):
        present = iter([False, True])
        with mock.patch.object(att, "exists", return_value=True), \
                mock.patch.object(att, "eos_line_present", side_effect=lambda c, i: next(present)), \
                mock.patch.object(att, "_run", return_value=proc("")) as run:
            self.assertEqual(set(att.ensure_eos_config({"eos_config": [self.ITEM]}).values()), {"APPLIED"})
        sent = run.call_args.kwargs["data"]
        self.assertEqual(sent, "configure\ninterface Vlan10\nip helper-address 192.168.200.100\nend\nwrite memory\n")

    def test_rejected_line_fails(self):
        with mock.patch.object(att, "exists", return_value=True), mock.patch.object(att, "eos_line_present", return_value=False), \
                mock.patch.object(att, "_run", return_value=proc("% Invalid input")):
            self.assertEqual(set(att.ensure_eos_config({"eos_config": [self.ITEM]}).values()), {"FAILED"})

    def test_eos_line_present_matches_whole_lines_only(self):
        with mock.patch.object(att, "_run", return_value=proc("interface Vlan10\n   ip helper-address 192.168.200.100\n")):
            self.assertTrue(att.eos_line_present("r7", self.ITEM))
        with mock.patch.object(att, "_run", return_value=proc("   ip helper-address 192.168.200.1000\n")):
            self.assertFalse(att.eos_line_present("r7", self.ITEM))


# --- direct positive / negative cases per helper (test governance: every new symbol is proven both ways) ---------------
class EnsureHelperCases(SimpleTestCase):
    RUNNING = {"State": {"Running": True, "Pid": 4242}}

    def test_run_returns_the_completed_process(self):
        with mock.patch.object(ens.subprocess, "run", return_value=proc("ok")):
            self.assertEqual(ens.run(["true"]).stdout, "ok")

    def test_run_raises_on_a_failed_command(self):
        with mock.patch.object(ens.subprocess, "run", return_value=proc("", rc=1)):
            with self.assertRaises(ens.EnsureError):
                ens.run(["false"])

    def test_inspect_returns_the_container_document(self):
        with mock.patch.object(ens, "run", return_value=proc('[{"Id": "abc"}]')):
            self.assertEqual(ens.inspect("h")["Id"], "abc")

    def test_inspect_is_none_for_an_absent_container(self):
        with mock.patch.object(ens, "run", return_value=proc("", rc=1)):
            self.assertIsNone(ens.inspect("h"))

    def test_running_pid_returns_the_pid_of_a_running_container(self):
        with mock.patch.object(ens, "inspect", return_value=self.RUNNING):
            self.assertEqual(ens.running_pid("h"), "4242")

    def test_running_pid_is_empty_for_an_absent_or_stopped_container(self):
        with mock.patch.object(ens, "inspect", return_value=None):
            self.assertEqual(ens.running_pid("h"), "")
        with mock.patch.object(ens, "inspect", return_value={"State": {"Running": False, "Pid": 0}}):
            self.assertEqual(ens.running_pid("h"), "")

    def test_ns_runs_the_command_in_the_holder_namespace(self):
        with mock.patch.object(ens, "run", return_value=proc("x")) as run:
            self.assertEqual(ens.ns("42", "ip", "link").stdout, "x")
        run.assert_called_once_with(["sudo", "-n", "nsenter", "-t", "42", "-n", "ip", "link"], check=True)

    def test_ns_raises_when_the_command_fails(self):
        with mock.patch.object(ens, "run", side_effect=ens.EnsureError("rc=1")):
            with self.assertRaises(ens.EnsureError):
                ens.ns("42", "ip", "link")

    def test_link_returns_the_interface_details(self):
        with mock.patch.object(ens, "ns", return_value=proc('[{"ifname": "eth1", "address": "ca:dd:23:2d:10:ca"}]')):
            self.assertEqual(ens.link("42", "eth1")["address"], "ca:dd:23:2d:10:ca")

    def test_link_is_none_for_a_missing_interface(self):
        with mock.patch.object(ens, "ns", return_value=proc("", rc=1)):
            self.assertIsNone(ens.link("42", "eth1"))

    def test_netns_id_returns_the_namespace_inode(self):
        with mock.patch.object(ens, "run", return_value=proc("net:[4026532]\n")):
            self.assertEqual(ens.netns_id("42"), "net:[4026532]")

    def test_netns_id_raises_for_an_unreadable_pid(self):
        with mock.patch.object(ens, "run", side_effect=ens.EnsureError("rc=1")):
            with self.assertRaises(ens.EnsureError):
                ens.netns_id("42")

    def test_rejoin_never_restarts_a_host_already_in_the_holder_namespace(self):
        actions = []
        with mock.patch.object(ens, "host_in_holder", return_value=True), mock.patch.object(ens, "running_pid", return_value="7"), \
                mock.patch.object(ens, "netns_id", return_value="net:[1]"), mock.patch.object(ens, "run") as run:
            ens.rejoin_if_diverged(H5, "42", actions)
        run.assert_not_called()
        self.assertEqual(actions, [])

    def test_addressing_prepares_mac_link_ra_and_tx_offload(self):
        actions = []
        states = iter([{"address": "02:00:00:00:00:01", "flags": []}, {"address": H5["mac"], "flags": []}])
        replies = lambda pid, *a, **kw: proc("tx-checksumming: on" if "-k" in a else "0\n" if "-n" in a else "")  # noqa: E731
        with mock.patch.object(ens, "link", side_effect=lambda pid, name: next(states)), mock.patch.object(ens, "ns", side_effect=replies):
            ens.ensure_addressing(H5, "42", actions)
        self.assertEqual(actions, ["sysctl_accept_ra", "sysctl_autoconf", "mac", "link_up", "tx_off"])

    def test_host_container_creation_failure_raises(self):
        with mock.patch.object(ens, "host_in_holder", return_value=None), mock.patch.object(ens, "inspect", return_value=None), \
                mock.patch.object(ens, "run", side_effect=ens.EnsureError("docker run: rc=125")):
            with self.assertRaises(ens.EnsureError):
                ens.ensure_host_container(H5, "alpine:latest", [])

    def test_ceos_connected_returns_true_for_a_connected_port(self):
        doc = {"interfaceStatuses": {"Ethernet2": {"linkStatus": "connected"}}}
        with mock.patch.object(ens, "run", return_value=proc(json.dumps(doc))):
            self.assertTrue(ens.ceos_connected("r7", "Ethernet2"))

    def test_ceos_connected_is_false_for_malformed_output(self):
        with mock.patch.object(ens, "run", return_value=proc("% not json")):
            self.assertFalse(ens.ceos_connected("r7", "Ethernet2"))

    def test_wait_returns_true_once_the_predicate_holds(self):
        self.assertTrue(ens.wait(lambda: True, 5))

    def test_wait_gives_up_after_the_timeout(self):
        self.assertFalse(ens.wait(lambda: False, 0))

    def test_default_gateway_returns_the_dhcp_router(self):
        with mock.patch.object(ens, "ns", return_value=proc("default via 10.254.20.1 dev eth1 metric 2908")):
            self.assertEqual(ens.default_gateway("42"), "10.254.20.1")

    def test_default_gateway_is_empty_without_a_route(self):
        with mock.patch.object(ens, "ns", return_value=proc("")):
            self.assertEqual(ens.default_gateway("42"), "")

    def test_ipv4_addresses_returns_the_leased_address(self):
        with mock.patch.object(ens, "ns", return_value=proc("5: eth1    inet 10.254.20.11/24 scope global eth1")):
            self.assertEqual(ens.ipv4_addresses("42"), ["10.254.20.11/24"])

    def test_ipv4_addresses_empty_without_a_lease(self):
        with mock.patch.object(ens, "ns", return_value=proc("")):
            self.assertEqual(ens.ipv4_addresses("42"), [])

    def test_unreachable_gateway_fails_the_lease_check(self):
        replies = {"route": proc("default via 10.254.10.1 dev eth1"), "addr": proc("2: eth1 inet 10.254.10.10/24"), "ping": proc(rc=1)}
        with mock.patch.object(ens, "ns", side_effect=lambda pid, *a, **kw: replies["route" if "route" in a else "addr" if "addr" in a else "ping"]):
            self.assertFalse(ens.gateway_ok(H5, "42"))

    def test_unsaved_config_detects_a_running_config_diff(self):
        with mock.patch.object(ens, "run", return_value=proc("+interface Ethernet9\n")):
            self.assertTrue(ens.unsaved_config("r7"))

    def test_verify_reports_lease_addresses_and_slaac(self):
        with mock.patch.object(ens, "wait", return_value=True), mock.patch.object(ens, "ipv4_addresses", return_value=["10.254.10.10/24"]), \
                mock.patch.object(ens, "default_gateway", return_value="10.254.10.1"), \
                mock.patch.object(ens, "link_addresses", return_value=[{"local": "fe80::1", "scope": "link"},
                                                                       {"local": "2001:db8:254:10:c8dd:23ff:fe2d:10ca", "scope": "global"}]):
            self.assertEqual(ens.verify(H5, "42"), {"dhcp_lease": True, "ipv4": ["10.254.10.10/24"], "gateway4": "10.254.10.1",
                                                    "ipv6_global": ["2001:db8:254:10:c8dd:23ff:fe2d:10ca"]})

    def test_verify_reports_no_lease_when_the_gateway_is_unreachable(self):
        with mock.patch.object(ens, "wait", return_value=False), mock.patch.object(ens, "ipv4_addresses", return_value=[]), \
                mock.patch.object(ens, "default_gateway", return_value=""), mock.patch.object(ens, "link_addresses", return_value=[]):
            self.assertFalse(ens.verify(H5, "42")["dhcp_lease"])

    def test_link_addresses_returns_the_ipv6_addresses(self):
        doc = [{"ifname": "eth1", "addr_info": [{"local": "2001:db8:254:20:7c84:f1ff:fe75:62b5", "scope": "global"}]}]
        with mock.patch.object(ens, "ns", return_value=proc(json.dumps(doc))):
            self.assertEqual(ens.link_addresses("42")[0]["scope"], "global")

    def test_link_addresses_empty_for_malformed_output(self):
        with mock.patch.object(ens, "ns", return_value=proc("not json")):
            self.assertEqual(ens.link_addresses("42"), [])

    def test_ensure_all_collects_each_host_state(self):
        with mock.patch.object(ens, "prepare_host", return_value=("1", [])), \
                mock.patch.object(ens, "finish_host", return_value={"state": "OK", "actions": []}):
            self.assertEqual(set(ens.ensure_all(SPEC)), {"H5", "H1-1", "H6"})

    def static_host(self):
        return {"State": {"Running": True, "Pid": 77}, "HostConfig": {"NetworkMode": "none"}}

    def test_adopt_link_moves_the_live_veth_into_the_holder(self):
        actions = []
        with mock.patch.object(ens, "inspect", return_value=self.static_host()), \
                mock.patch.object(ens, "link", side_effect=lambda pid, name: {"ifname": name} if pid == "77" else None), \
                mock.patch.object(ens, "ns", return_value=proc()) as ns:
            ens.adopt_link(H5, "42", actions)
        ns.assert_called_once_with("77", "ip", "link", "set", "eth1", "netns", "42")
        self.assertEqual(actions, ["link_adopted_from_old_host"])

    def test_adopt_link_never_moves_when_the_holder_already_has_eth1(self):
        with mock.patch.object(ens, "inspect", return_value=self.static_host()), \
                mock.patch.object(ens, "link", return_value={"ifname": "eth1"}), mock.patch.object(ens, "ns") as ns:
            ens.adopt_link(H5, "42", [])
        ns.assert_not_called()

    def test_adopt_link_never_touches_a_host_sharing_the_holder_namespace(self):
        joined = {"State": {"Running": True, "Pid": 77}, "HostConfig": {"NetworkMode": "container:abc"}}
        with mock.patch.object(ens, "inspect", return_value=joined), mock.patch.object(ens, "ns") as ns:
            ens.adopt_link(H5, "42", [])
        ns.assert_not_called()

    def test_prepare_host_migrates_the_static_host_by_adopting_its_link(self):
        steps = ("rejoin_if_diverged", "ensure_link", "ensure_addressing", "ensure_host_container")
        with mock.patch.object(ens, "running_pid", return_value="9"), mock.patch.object(ens, "ensure_holder", return_value="42"), \
                mock.patch.object(ens, "host_in_holder", return_value=False), \
                mock.patch.object(ens, "adopt_link", side_effect=lambda h, pid, a: a.append("link_adopted_from_old_host")), \
                mock.patch.object(ens, "run", return_value=proc()) as run, mock.patch.multiple(ens, **{s: mock.DEFAULT for s in steps}):
            self.assertEqual(ens.prepare_host(H5, "alpine:latest", 0), ("42", ["link_adopted_from_old_host", "host_removed_for_migration"]))
        run.assert_called_once_with(["docker", "rm", "-f", H5["container"]])

    def test_prepare_host_is_none_when_the_peer_is_absent(self):
        with mock.patch.object(ens, "running_pid", return_value=""), mock.patch.object(ens, "ensure_holder") as holder:
            self.assertIsNone(ens.prepare_host(H5, "alpine:latest", 0))
        holder.assert_not_called()

    def test_finish_host_returns_ok_with_the_lease(self):
        with mock.patch.object(ens, "ensure_peer_port"), mock.patch.object(ens, "verify", return_value={"dhcp_lease": True}):
            self.assertEqual(ens.finish_host(H5, "42", [])["state"], "OK")

    def test_finish_host_raises_without_a_lease(self):
        with mock.patch.object(ens, "ensure_peer_port"), mock.patch.object(ens, "verify", return_value={"dhcp_lease": False}):
            with self.assertRaises(ens.EnsureError):
                ens.finish_host(H5, "42", ["link_adopted_from_old_host"])


class AttachmentHelperCases(SimpleTestCase):
    ITEM = EosConfigTests.ITEM

    def test_eos_line_absent_when_only_a_longer_line_exists(self):
        with mock.patch.object(att, "_run", return_value=proc("   ip helper-address 192.168.200.1000\n")):
            self.assertFalse(att.eos_line_present("r7", self.ITEM))

    def test_eos_config_applies_and_saves_a_new_line(self):
        present = iter([False, True])
        with mock.patch.object(att, "exists", return_value=True), mock.patch.object(att, "eos_line_present", side_effect=lambda c, i: next(present)), \
                mock.patch.object(att, "_run", return_value=proc("")):
            self.assertEqual(list(att.ensure_eos_config({"eos_config": [self.ITEM]}).values()), ["APPLIED"])

    def test_end_hosts_stage_runs_the_versioned_ensure_script(self):
        stub = Path(tempfile.mkdtemp()) / "lab_hosts_ensure.py"
        stub.write_text("def ensure_all():\n    return {'H5': {'state': 'OK'}}\n")
        with mock.patch.object(att, "LAB_HOSTS", stub):
            self.assertEqual(att.ensure_end_hosts(), {"H5": {"state": "OK"}})


def fake_netbox(*, existing=False):
    endpoint = lambda: SimpleNamespace(get=mock.Mock(return_value=object() if existing else None))  # noqa: E731
    return SimpleNamespace(ipam=SimpleNamespace(prefixes=endpoint(), ip_addresses=endpoint(), ip_ranges=endpoint()))


class PopulatorCases(SimpleTestCase):
    def setUp(self):
        self.manifest = pop.load_manifest()
        self.result = netbox_ipam.ReconcileResult(action="CHECK-CREATE")

    def reconcile(self):
        return mock.patch.object(pop.nb, "reconcile_object", return_value=self.result)

    @case("CFG:netbox/lab_clients.yml:LOAD:POSITIVE", target="netbox/lab_clients.yml", polarity=POSITIVE,
          condition="the tracked Lab 8/9 client IPAM manifest", expected="load_manifest validates it and returns H5, H1-1, H6")
    def test_load_manifest_returns_the_validated_repo_manifest(self):
        self.assertEqual([h["name"] for h in pop.load_manifest()["hosts"]], ["H5", "H1-1", "H6"])

    @case("CFG:netbox/lab_clients.yml:MALFORMED:NEGATIVE", target="netbox/lab_clients.yml", polarity=NEGATIVE,
          condition="a wrong-schema / truncated / reservation-in-pool copy of the manifest", expected="load_manifest refuses each")
    def test_load_manifest_rejects_a_wrong_schema(self):
        tracked = yaml.safe_load((REPO / "netbox/lab_clients.yml").read_text())
        inside_pool = json.loads(json.dumps(tracked))
        inside_pool["hosts"][0]["ipv4"] = inside_pool["segments"][0]["dhcp_range"]["start"]
        inside_pool["hosts"][0]["segment"] = inside_pool["segments"][0]["name"]
        for label, text in (("wrong schema", "schema: other/1\nsegments: []\nhosts: []\n"),
                            ("no hosts", yaml.safe_dump({k: v for k, v in tracked.items() if k != "hosts"})),
                            ("reservation inside the DHCP pool", yaml.safe_dump(inside_pool))):
            path = Path(tempfile.mkdtemp()) / "m.yml"
            path.write_text(text)
            with self.subTest(label), self.assertRaises((ValueError, KeyError)):
                pop.load_manifest(path)

    def test_eui64_rejects_a_malformed_mac(self):
        with self.assertRaises(ValueError):
            pop.eui64("2001:db8:254:10::/64", "zz:dd:23:2d:10:ca")

    def test_populator_builds_from_the_manifest(self):
        self.assertEqual(pop.Populator(fake_netbox(), self.manifest, apply=False).tag_gateway, "dhcp-gateway")

    def test_populator_rejects_a_manifest_without_tags(self):
        with self.assertRaises(KeyError):
            pop.Populator(fake_netbox(), {"segments": [], "hosts": []}, apply=False)

    def test_record_collects_each_result(self):
        populator = pop.Populator(fake_netbox(), self.manifest, apply=False)
        populator.record("tag", "x", self.result)
        self.assertEqual(populator.results, [("tag", "x", self.result)])

    def test_record_keeps_a_conflict_result(self):
        populator = pop.Populator(fake_netbox(), self.manifest, apply=False)
        conflict = netbox_ipam.ReconcileResult(action=netbox_ipam.CONFLICT, conflicts={"status": ("a", "b")})
        populator.record("host", "H5", conflict)
        self.assertEqual(populator.results[0][2].action, netbox_ipam.CONFLICT)

    def test_tags_carry_the_ownership_tag_and_extras(self):
        self.assertEqual(pop.Populator(fake_netbox(), self.manifest, apply=False).tags("dhcp-gateway"), ["csci5840-iac", "dhcp-gateway"])

    def test_tags_never_drop_the_ownership_tag_without_extras(self):
        self.assertEqual(pop.Populator(fake_netbox(), self.manifest, apply=False).tags(), ["csci5840-iac"])

    def test_ensure_schema_creates_the_tags_and_mac_field(self):
        populator = pop.Populator(fake_netbox(), self.manifest, apply=False)
        with mock.patch.object(pop.nb, "ensure_tag", return_value=self.result), \
                mock.patch.object(pop.nb, "ensure_custom_field", return_value=self.result) as field:
            populator.ensure_schema()
        self.assertEqual([r[1] for r in populator.results], ["dhcp-lab-client", "dhcp-gateway", "dhcp_client_mac"])
        self.assertEqual(field.call_args.kwargs["content_types"], ["ipam.ipaddress"])

    def test_prefix_creates_a_new_prefix_with_status_and_relay(self):
        populator = pop.Populator(fake_netbox(), self.manifest, apply=False)
        seg = self.manifest["segments"][0]
        with self.reconcile() as rec:
            populator.prefix(seg, seg["prefix_v4"], relay=True)
        desired = rec.call_args.kwargs["desired"]
        self.assertEqual((desired["status"], desired["custom_fields"]), ("active", {"dhcp_relay_targets": "192.168.200.100"}))

    def test_prefix_never_overwrites_an_existing_description(self):
        populator = pop.Populator(fake_netbox(existing=True), self.manifest, apply=False)
        seg = self.manifest["segments"][0]
        with self.reconcile() as rec:
            populator.prefix(seg, seg["prefix_v6"], relay=False)
        self.assertEqual(rec.call_args.kwargs["desired"], {"tags": ["csci5840-iac", "dhcp-lab-client"]})

    def test_address_creates_a_host_record_with_status_and_mac(self):
        populator = pop.Populator(fake_netbox(), self.manifest, apply=False)
        with self.reconcile() as rec:
            populator.address("10.254.10.10/24", {"status": "dhcp", "dns_name": "h5"}, ["csci5840-iac"],
                              safe=frozenset({"status"}), custom_fields={"dhcp_client_mac": "ca:dd:23:2d:10:ca"})
        self.assertEqual(rec.call_args.kwargs["desired"]["status"], "dhcp")
        self.assertEqual(rec.call_args.kwargs["desired"]["custom_fields"], {"dhcp_client_mac": "ca:dd:23:2d:10:ca"})

    def test_address_never_overwrites_unsafe_fields_of_an_existing_record(self):
        populator = pop.Populator(fake_netbox(existing=True), self.manifest, apply=False)
        with self.reconcile() as rec:
            populator.address("10.254.10.1/24", {"status": "active", "description": "x"}, ["csci5840-iac"])
        self.assertEqual(rec.call_args.kwargs["desired"], {"tags": ["csci5840-iac"]})

    def test_run_reconciles_every_segment_and_host_record(self):
        populator = pop.Populator(fake_netbox(), self.manifest, apply=False)
        with self.reconcile(), mock.patch.object(pop.nb, "ensure_tag", return_value=self.result), \
                mock.patch.object(pop.nb, "ensure_custom_field", return_value=self.result):
            populator.run()
        kinds = [r[0] for r in populator.results]
        self.assertEqual((kinds.count("prefix"), kinds.count("dhcp_range"), kinds.count("gateway"), kinds.count("host")), (4, 2, 4, 6))

    def test_main_check_succeeds_against_netbox(self):
        with mock.patch.object(pop.nb, "build_client", return_value=fake_netbox()), self.reconcile(), \
                mock.patch.object(pop.nb, "ensure_tag", return_value=self.result), \
                mock.patch.object(pop.nb, "ensure_custom_field", return_value=self.result), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(pop.main(["--check"]), 0)

    def test_main_refuses_an_unreadable_manifest(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(pop.main(["--check", "--manifest", "/nonexistent/lab_clients.yml"]), 1)
