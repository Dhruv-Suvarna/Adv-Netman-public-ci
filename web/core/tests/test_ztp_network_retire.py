"""Bootstrap network retirement and the relay-link / management-child fields of ``nmas_ztp network-create``.

A bootstrap network is never edited in place: a corrected definition (e.g. R6's bootstrap subnet with its production relay link,
giaddr and management child) is a NEW network, and the superseded one leaves service through ``policy.retire_network`` -- refused
while any of its sessions is open."""

from __future__ import annotations

import io

from django.core.management import CommandError, call_command
from django.test import TestCase

from core import models
from core.services.ztp import policy
from core.tests.helpers import lifecycle as L
from core.tests.helpers import ztp as Z
from core.tests.test_lifecycle_views import user_client


class Upstream:
    """The relay's upstream (S1) adopted and in service: ``create_network`` requires a trusted, writable upstream."""

    def setUp(self):
        super().setUp()  # pylint: disable=no-member  # cooperative mixin: TestCase follows in the MRO
        L.adopt()


class RetireNetworkTests(Upstream, Z.ZtpTestMixin, TestCase):
    def test_retire_network_succeeds_for_a_network_without_open_sessions(self):
        network = self.network()
        retired, problems = policy.retire_network(network, actor=L.APPROVER, reason="superseded by a corrected definition")
        self.assertEqual(problems, [])
        self.assertEqual(retired.state, models.BootstrapNetworkState.RETIRED)
        self.assertEqual([p["code"] for p in policy.stored_network_problems(retired)], ["BOOTSTRAP_NETWORK_NOT_FOUND"])
        event = models.AuditEvent.objects.filter(metadata__action="BOOTSTRAP_NETWORK_RETIRE").order_by("-id").first()
        self.assertEqual((event.object_id, event.outcome, event.metadata["reason"]), (network.name, "recorded",
                                                                                      "superseded by a corrected definition"))

    def test_retire_network_refuses_while_a_session_is_open(self):
        session = self.open_session()
        retired, problems = policy.retire_network(session.network, actor=L.APPROVER)
        self.assertIsNone(retired)
        self.assertEqual([(p["code"], p["details"]["sessions"]) for p in problems], [("BOOTSTRAP_NETWORK_IN_USE", [session.session_id])])
        session.network.refresh_from_db()
        self.assertEqual(session.network.state, models.BootstrapNetworkState.ACTIVE)

    def test_retire_network_refuses_a_missing_or_already_retired_network(self):
        network = self.network()
        policy.retire_network(network, actor=L.APPROVER)
        network.refresh_from_db()
        self.assertEqual([p["code"] for p in policy.retire_network(network, actor=L.APPROVER)[1]], ["BOOTSTRAP_NETWORK_NOT_FOUND"])
        self.assertEqual([p["code"] for p in policy.retire_network(None, actor=L.APPROVER)[1]], ["BOOTSTRAP_NETWORK_NOT_FOUND"])


class NetworkCommandTests(Upstream, Z.ZtpTestMixin, TestCase):
    def call(self, *args) -> str:
        out = io.StringIO()
        call_command("nmas_ztp", *args, stdout=out, stderr=io.StringIO())
        return out.getvalue()

    def create_args(self, name="ztp-corrected"):
        return ["network-create", "--name", name, "--prefix", "10.254.98.0/29", "--gateway", "10.254.98.1", "--pool-start", "10.254.98.2",
                "--pool-end", "10.254.98.6", "--service-prefix", "10.254.92.0/30", "--service-address", "10.254.92.2",
                "--relay", "10.254.90.1=S1", "--config-root", str(self.root / "dhcp"), "--relay-link", "10.254.90.0/29",
                "--management-vlan", "251", "--management-vrf", "MGMT", "--actor", L.APPROVER]

    def test_network_create_records_the_relay_link_and_management_child(self):
        user_client(L.APPROVER, "NMAS Approver")
        self.assertIn("recorded", self.call(*self.create_args()))
        row = models.BootstrapNetwork.objects.get(name="ztp-corrected")
        self.assertEqual((row.relay_link_prefixes, row.management_vlan, row.management_vrf, row.trusted_relays),
                         (["10.254.90.0/29"], 251, "MGMT", [{"relay_address": "10.254.90.1", "upstream_device": "S1"}]))

    def test_network_create_refuses_half_a_management_child(self):
        user_client(L.APPROVER, "NMAS Approver")
        args = [a for a in self.create_args() if a not in ("--management-vrf", "MGMT")]
        with self.assertRaisesMessage(CommandError, "management_vlan and management_vrf"):
            self.call(*args)
        self.assertFalse(models.BootstrapNetwork.objects.filter(name="ztp-corrected").exists())

    def test_network_retire_command_retires_the_superseded_network(self):
        user_client(L.APPROVER, "NMAS Approver")
        network = self.network()
        self.assertIn("retired", self.call("network-retire", "--network", network.name, "--reason", "superseded", "--actor", L.APPROVER))
        network.refresh_from_db()
        self.assertEqual(network.state, models.BootstrapNetworkState.RETIRED)

    def test_network_retire_command_refuses_an_operator_without_approval_permission(self):
        user_client(L.OPERATOR, "NMAS Operator")
        network = self.network()
        with self.assertRaisesMessage(CommandError, "--actor must be an active user"):
            self.call("network-retire", "--network", network.name, "--reason", "x", "--actor", L.OPERATOR)
        network.refresh_from_db()
        self.assertEqual(network.state, models.BootstrapNetworkState.ACTIVE)
