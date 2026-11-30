"""``deploy/r4-isolation-priv``: the root-side gate that grants NMAS's automation account only the fixed FRR isolation operations on
production R4 (sudoers grants the wrapper, never nft / vtysh), and ``linux_ssh``'s per-device ``privilege_wrapper``."""

from __future__ import annotations

import importlib.util
import json
import os
import tempfile
from pathlib import Path
from unittest import mock

from django.conf import settings
from django.test import SimpleTestCase

from core.services.execution.executors.base import ExecutorError
from core.services.execution.executors.frr_isolation import CAPABILITY_CANARY
from core.services.isolation import frr
from core.services.management import linux_ssh
from core.services.test_governance.cases import NEGATIVE, POSITIVE, case

ROOT = Path(settings.REPO_ROOT) / "deploy" / "r4-isolation-priv"
_SPEC = importlib.util.spec_from_file_location("nmas_isolation_priv", ROOT / "nmas_isolation_priv.py")
W = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(W)
POLICY = json.loads((ROOT / "policy.json").read_text())
WRAPPER = "/usr/local/sbin/nmas-isolation-priv"
TABLE = "nmas_iso_dev000017"
BOOT = {"prefix": "10.254.98.0/29", "service_address": "10.254.92.2", "http_port": 8080}
CHILD = {**BOOT, "management_children": [{"ifname": "eth4.251", "vrf": "MGMT", "nmas_sources": ["192.168.200.100", "10.254.92.2"]}]}


def rendered(bootstrap=None, port="eth4", table=TABLE) -> str:
    return "\n".join(frr.render_table(table, port, bootstrap or BOOT))


class PolicyFileTests(SimpleTestCase):
    def test_policy_probe_is_exactly_the_executor_capability_canary(self):
        self.assertEqual(POLICY["capability_probe"], CAPABILITY_CANARY)
        self.assertEqual(set(POLICY["interfaces"]), {"eth4", "eth4.251", "MGMT"})

    def test_policy_show_commands_are_never_configuration(self):
        self.assertTrue(all(c.startswith("show ") for c in POLICY["show_commands"]))
        for command in POLICY["show_commands"]:
            self.assertEqual(linux_ssh.frr_show(command), ["vtysh", "-c", command])


POLICY_PATH = "deploy/r4-isolation-priv/policy.json"


def as_root(path):
    """``os.stat`` of ``path`` as if root owned it (the installed policy is root:root 0644; the test copy is the test user's)."""
    real = os.stat(path)
    return mock.patch.object(W.os, "stat", return_value=os.stat_result((real.st_mode & ~0o022, 0, 0, 1, 0, 0, 0, 0, 0, 0)))


class PolicyLoaderTests(SimpleTestCase):
    @case(f"CFG:{POLICY_PATH}:LOAD:POSITIVE", target=POLICY_PATH, polarity=POSITIVE, condition="the tracked wrapper policy",
          expected="the wrapper's load_policy accepts it and every isolation operation classifies under it")
    def test_tracked_policy_loads_through_the_wrapper_loader(self):
        path = str(ROOT / "policy.json")
        with as_root(path):
            policy = W.load_policy(path)
        self.assertEqual(W.classify(["nft", rendered(CHILD)], policy)[1], "add-table")
        self.assertEqual(W.classify(["nft", "-c", CAPABILITY_CANARY], policy)[1], "capability-check")

    @case(f"CFG:{POLICY_PATH}:MALFORMED:NEGATIVE", target=POLICY_PATH, polarity=NEGATIVE,
          condition="a truncated / incomplete / non-JSON copy of the policy", expected="load_policy refuses each")
    def test_malformed_policy_copies_are_refused(self):
        tracked = json.loads((ROOT / "policy.json").read_text())
        with tempfile.TemporaryDirectory() as tmp:
            for label, text in (("not JSON", "{"), ("no interfaces", json.dumps({k: v for k, v in tracked.items() if k != "interfaces"})),
                                ("probe not text", json.dumps({**tracked, "capability_probe": 1}))):
                path = os.path.join(tmp, "policy.json")
                Path(path).write_text(text)
                with self.subTest(label), as_root(path), self.assertRaises(W.Refused):
                    W.load_policy(path)


class TableProblemTests(SimpleTestCase):
    def test_table_problem_returns_empty_for_every_render_shape(self):
        self.assertEqual(W.table_problem(rendered(), set(POLICY["interfaces"])), "")
        self.assertEqual(W.table_problem(rendered(CHILD), set(POLICY["interfaces"])), "")

    def test_table_problem_rejects_a_foreign_interface_table_or_statement(self):
        allowed = set(POLICY["interfaces"])
        self.assertIn("interface not allowed", W.table_problem(rendered(port="eth1"), allowed))
        self.assertIn("not an NMAS isolation table", W.table_problem(rendered().replace(TABLE, "filter"), allowed))
        self.assertIn("not in the isolation grammar", W.table_problem(rendered().replace("counter drop", "counter drop; flush ruleset", 1), allowed))
        self.assertEqual(W.table_problem("flush ruleset", allowed), "not one table")


class ClassifyTests(SimpleTestCase):
    def test_classify_returns_each_fixed_isolation_operation(self):
        cases = {("nft", "--version"): "version", ("nft", "list", "ruleset"): "list-ruleset", ("nft", "-j", "list", "ruleset"): "list-ruleset-json",
                 ("nft", "list", "hooks"): "list-hooks", ("nft", "list", "table", "inet", TABLE): "list-table",
                 ("nft", "-j", "list", "table", "inet", TABLE): "list-table", ("nft", "delete", "table", "inet", TABLE): "delete-table",
                 ("nft", "-c", CAPABILITY_CANARY): "capability-check", ("nft", rendered(CHILD)): "add-table",
                 ("vtysh", "-c", "show running-config"): "show"}
        for argv, operation in cases.items():
            self.assertEqual(W.classify(list(argv), POLICY)[1], operation, argv[:3])

    def test_classify_refuses_every_unapproved_request(self):
        for argv in (["bash", "-c", "id"], ["nft", "flush", "ruleset"], ["nft", "delete", "table", "ip", "nat"], ["nft", "-c", rendered()],
                     ["nft", "-j", "delete", "table", "inet", TABLE], ["nft", "-f", "/tmp/x"], ["vtysh", "-c", "configure terminal"],
                     ["vtysh", "-c", "show running-config", "-c", "write"], [], ["nft", "list\x00ruleset"]):
            with self.assertRaises(W.Refused, msg=argv[:3]):
                W.classify(argv, POLICY)


class LoadPolicyTests(SimpleTestCase):
    def write(self, content):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        handle.write(content)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        os.chmod(handle.name, 0o644)
        return handle.name

    def test_load_policy_returns_a_root_owned_read_only_policy(self):
        path = self.write(json.dumps(POLICY))
        real = os.stat(path)
        with mock.patch.object(W.os, "stat", return_value=os.stat_result((real.st_mode, 0, 0, 1, 0, 0, 0, 0, 0, 0))):
            self.assertEqual(W.load_policy(path)["interfaces"], POLICY["interfaces"])

    def test_load_policy_refuses_a_policy_not_owned_by_root_or_missing(self):
        with self.assertRaises(W.Refused):
            W.load_policy(self.write(json.dumps(POLICY)))           # owned by the test user, not root
        with self.assertRaises(W.Refused):
            W.load_policy("/nonexistent/policy.json")
        path = self.write("{}")
        real = os.stat(path)
        with mock.patch.object(W.os, "stat", return_value=os.stat_result((real.st_mode, 0, 0, 1, 0, 0, 0, 0, 0, 0))):
            with self.assertRaises(W.Refused):
                W.load_policy(path)                                    # incomplete


class AuditAndMainTests(SimpleTestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.log = os.path.join(self.dir.name, "audit.log")
        self.policy = {**POLICY, "log": self.log}

    def records(self):
        return [json.loads(line) for line in Path(self.log).read_text().splitlines()]

    def test_audit_appends_one_json_line_per_decision(self):
        W.audit(self.log, {"decision": "ALLOW", "operation": "version"})
        W.audit(self.log, {"decision": "DENY", "reason": "x"})
        self.assertEqual([r["decision"] for r in self.records()], ["ALLOW", "DENY"])

    def test_audit_never_raises_when_the_log_is_unwritable(self):
        self.assertIsNone(W.audit(os.path.join(self.dir.name, "missing", "audit.log"), {"decision": "DENY", "reason": "x"}))

    def test_main_returns_0_and_execs_the_real_binary_for_an_approved_operation(self):
        calls = []
        with mock.patch.object(W, "load_policy", return_value=self.policy):
            rc = W.main(["nft", "delete", "table", "inet", TABLE], execv=lambda binary, argv: calls.append((binary, argv)))
        self.assertEqual(rc, 0)
        self.assertEqual(calls, [("/usr/sbin/nft", ["/usr/sbin/nft", "delete", "table", "inet", TABLE])])
        self.assertEqual(self.records()[-1]["operation"], "delete-table")
        self.assertEqual(self.records()[-1]["table"], TABLE)

    def test_main_refuses_with_126_and_never_execs_an_unapproved_operation(self):
        calls = []
        with mock.patch.object(W, "load_policy", return_value=self.policy):
            rc = W.main(["nft", "flush", "ruleset"], execv=lambda binary, argv: calls.append(binary))
        self.assertEqual((rc, calls), (126, []))
        self.assertEqual(self.records()[-1]["decision"], "DENY")


class LinuxSshWrapperTests(SimpleTestCase):
    def test_command_line_returns_the_wrapper_prefix_for_privileged_programs(self):
        self.assertEqual(linux_ssh.command_line(["nft", "list", "ruleset"], "nmas-automation", WRAPPER),
                         f"sudo -n -- {WRAPPER} nft list ruleset")
        self.assertEqual(linux_ssh.command_line(["ip", "-j", "neigh", "show"], "nmas-automation", WRAPPER), "ip -j neigh show")
        self.assertEqual(linux_ssh.command_line(["nft", "list", "ruleset"], "nmas-automation"), "sudo -n -- nft list ruleset")

    def test_command_line_refuses_a_wrapper_outside_the_fixed_system_path(self):
        for bad in ("/tmp/w", "/usr/local/sbin/../../bin/sh", "nft", "/usr/local/sbin/W"):
            with self.assertRaises(ExecutorError):
                linux_ssh.command_line(["nft", "list", "ruleset"], "nmas-automation", bad)

    def test_linux_session_runs_privileged_reads_through_its_wrapper(self):
        client = mock.Mock()
        stdout = mock.Mock()
        stdout.read.return_value = b"ok"
        stdout.channel.recv_exit_status.return_value = 0
        client.exec_command.return_value = (mock.Mock(), stdout, mock.Mock())
        self.assertEqual(linux_ssh.LinuxSession(client, "nmas-automation", privilege_wrapper=WRAPPER).run(["nft", "--version"], 5), (0, "ok"))
        self.assertEqual(client.exec_command.call_args[0][0], f"sudo -n -- {WRAPPER} nft --version")

    @staticmethod
    def resolved(entry):
        meta = {"platform": "linux", "username": "nmas-automation", "ssh_key_ref": "runtime://k", "address": "192.0.2.4",
                "management": {"source": "LEGACY"}}
        return (mock.patch("core.services.nsot_live.get_live_target_metadata", return_value=meta),
                mock.patch("core.services.management.resolve.LEGACY", "LEGACY"),
                mock.patch("core.services.nsot_live._load_inventory", return_value={"network_devices": {"R4": entry}}))

    def test_target_returns_the_inventory_privilege_wrapper(self):
        a, b, c = self.resolved({"ssh_host_key": "SHA256:" + "A" * 43, "privilege_wrapper": WRAPPER})
        with a, b, c:
            self.assertEqual(linux_ssh.target("R4")["privilege_wrapper"], WRAPPER)

    def test_target_refuses_a_malformed_privilege_wrapper(self):
        a, b, c = self.resolved({"ssh_host_key": "SHA256:" + "A" * 43, "privilege_wrapper": "/tmp/evil"})
        with a, b, c:
            with self.assertRaises(ExecutorError):
                linux_ssh.target("R4")
