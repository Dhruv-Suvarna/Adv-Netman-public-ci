"""Traffic endpoints outside Containerlab: the demo instance's declared hosts (Lab 8 H5), pinned by immutable container ID.

Nothing here spawns: ``runtime._docker`` is mocked and the demo runtime directory is a temporary ``hosts.json``.
"""

import json
import tempfile
from io import StringIO
from pathlib import Path
from unittest import mock

from django.core.management import CommandError, call_command
from django.test import SimpleTestCase, TestCase, override_settings

from core.services.traffic import endpoints
from core.services.traffic.runner import config, engine, runtime
from core.tests.helpers import traffic as t

H5_ID = "d" * 64
H5 = {"container": "nmas-demo-h5", "interface": "eth1", "attached_to": "R7", "access_interface": "Ethernet2", "vlan": 10,
      "ipv4": True, "ipv6": True}


class _DemoRuntime:
    def __init__(self, hosts):
        self.directory = tempfile.TemporaryDirectory()
        Path(self.directory.name, "hosts.json").write_text(json.dumps({"hosts": hosts}))
        self.override = override_settings(DEMO_RUNTIME=Path(self.directory.name))

    def __enter__(self):
        self.override.enable()
        return self

    def __exit__(self, *exc):
        self.override.disable()
        self.directory.cleanup()


class PinnedConfigTests(SimpleTestCase):
    def good(self):
        document = endpoints.runner_config(tools_image=t.IMAGE, allowed_peer_uids=[1001])
        document["endpoints"]["H5"] = {"container": "nmas-demo-h5", "families": ["IPV4", "IPV6"], "container_id": H5_ID}
        return document

    def test_a_pinned_host_is_accepted_with_its_exact_container_id(self):
        parsed = config.parse(self.good())
        self.assertEqual((parsed.endpoints["H5"].container, parsed.endpoints["H5"].container_id), ("nmas-demo-h5", H5_ID))
        self.assertEqual(parsed.endpoints["H1"].container_id, "")            # lab nodes keep the label-checked form

    def test_a_pinned_host_needs_a_safe_name_and_a_full_immutable_id(self):
        for entry in ({"container": "nmas-demo-h5", "families": ["IPV4"], "container_id": "d" * 12},
                      {"container": "nmas-demo-h5", "families": ["IPV4"], "container_id": "D" * 64},
                      {"container": "clab-srlceos01-R1", "families": ["IPV4"], "container_id": H5_ID},   # a lab node is never "pinned"
                      {"container": "x; rm -rf /", "families": ["IPV4"], "container_id": H5_ID},
                      {"container": "nmas-demo-h5", "families": ["IPV4"], "container_id": H5_ID, "image": "x"},
                      {"container": "nmas-demo-h5", "families": ["IPV4"]}):                              # unpinned non-lab container
            document = self.good(); document["endpoints"]["H5"] = entry
            with self.assertRaises(config.ConfigError, msg=entry):
                config.parse(document)


class PinnedRuntimeTests(SimpleTestCase):
    def docker(self, document, code=0):
        return mock.patch.object(runtime, "_docker", return_value=runtime.Completed(code, json.dumps([document]), ""))

    def test_only_the_exact_pinned_running_container_is_accepted(self):
        good = {"Id": H5_ID, "Name": "/nmas-demo-h5", "State": {"Running": True}, "Config": {"Labels": {}}}
        with self.docker(good) as spawned:
            self.assertEqual(runtime.inspect_endpoint("nmas-demo-h5", lab="srlceos01", node="H5", container_id=H5_ID), H5_ID)
        self.assertEqual(spawned.call_args.args[0], ["inspect", "--type", "container", "nmas-demo-h5"])
        for document, code in (({**good, "Id": "e" * 64}, "ENDPOINT_WRONG_LAB"),                 # recreated: another container
                               ({**good, "Name": "/other"}, "ENDPOINT_WRONG_LAB"),
                               ({**good, "State": {"Running": False}}, "ENDPOINT_NOT_RUNNING")):
            with self.docker(document), self.assertRaises(runtime.RuntimeFailure) as raised:
                runtime.inspect_endpoint("nmas-demo-h5", lab="srlceos01", node="H5", container_id=H5_ID)
            self.assertEqual(raised.exception.code, code)
        with self.docker(good, code=1), self.assertRaises(runtime.RuntimeFailure):
            runtime.inspect_endpoint("nmas-demo-h5", lab="srlceos01", node="H5", container_id=H5_ID)
        with mock.patch.object(runtime, "_docker") as spawned, self.assertRaises(runtime.RuntimeFailure):
            runtime.inspect_endpoint("--format", lab="srlceos01", node="H5", container_id=H5_ID)
        spawned.assert_not_called()


class DemoCatalogueTests(TestCase):
    def test_no_declared_host_outside_the_demo_instance(self):
        self.assertNotIn("H5", endpoints.catalogue())

    def test_the_demo_instance_lists_its_declared_host_and_the_runner_document_pins_it(self):
        with _DemoRuntime({"H5": H5, "H6": {**H5, "container": "nmas-demo-h6", "ipv4": False}}):
            found = endpoints.catalogue()
            self.assertEqual((found["H5"].container, found["H5"].families, found["H5"].pinned), ("nmas-demo-h5", ("IPV4", "IPV6"), True))
            self.assertEqual(found["H6"].families, ("IPV6",))
            self.assertFalse(found["H1"].pinned)
            document = endpoints.runner_config(tools_image=t.IMAGE, allowed_peer_uids=[1001], container_ids={"H5": H5_ID})
            self.assertEqual(document["endpoints"]["H5"]["container_id"], H5_ID)
            self.assertNotIn("H6", document["endpoints"])                       # no observed ID: left out, never unpinned
            config.parse(document)
            out = StringIO()
            call_command("traffic_runner_config", "--tools-image", t.IMAGE, "--peer-uid", "1001", "--instance", "demo",
                         "--pin", f"H5={H5_ID}", stdout=out)
            parsed = config.parse(json.loads(out.getvalue()))
            self.assertEqual((parsed.instance, parsed.endpoints["H5"].container_id), ("demo", H5_ID))
            with self.assertRaises(CommandError):
                call_command("traffic_runner_config", "--tools-image", t.IMAGE, "--peer-uid", "1001", "--pin", "H5=abc", stdout=StringIO())


class ServiceAddressTests(SimpleTestCase):
    def test_a_loopback_service_address_is_the_target_ahead_of_the_transit_link(self):
        webserver = json.dumps([
            {"ifname": "lo", "addr_info": [{"local": "127.0.0.1", "scope": "host"}, {"local": "172.30.50.10", "scope": "global"},
                                           {"local": "2001:db8:3050::10", "scope": "global"}, {"local": "::1", "scope": "host"}]},
            {"ifname": "eth0", "addr_info": [{"local": "172.20.20.11", "scope": "global"}]},
            {"ifname": "eth1", "addr_info": [{"local": "172.31.50.1", "scope": "global"}, {"local": "2001:db8:3150::2", "scope": "global"},
                                             {"local": "fe80::2", "scope": "link"}]}])
        self.assertEqual(engine.parse_addresses(webserver),
                         {"IPV4": ["172.30.50.10", "172.31.50.1"], "IPV6": ["2001:db8:3050::10", "2001:db8:3150::2"]})
        host = json.dumps([{"ifname": "lo", "addr_info": [{"local": "127.0.0.1", "scope": "host"}]},
                           {"ifname": "eth1", "addr_info": [{"local": "10.254.10.10", "scope": "global"}]}])
        self.assertEqual(engine.parse_addresses(host), {"IPV4": ["10.254.10.10"], "IPV6": []})     # a host without one: unchanged
