#!/usr/bin/env python3
"""Reconcile netbox/lab_clients.yml (Lab 8/9 client LANs + end hosts H5, H1-1, H6) into NetBox.

    populate_lab_clients.py --check     # show what would change, change nothing
    populate_lab_clients.py --apply     # create/update

Idempotent and additive (modules/netbox_ipam.reconcile_object): existing prefixes keep their provisioning description,
status and tags; this script only adds the `dhcp-lab-client` tag, the `dhcp_relay_targets` custom field, the DHCP range,
the gateway marker and one IPv4 (status `dhcp`, reserved by MAC) + one IPv6 (status `slaac`, EUI-64 of the MAC) record per
host.  A field that already holds a different value is reported as CONFLICT and never overwritten (exit 2).
"""
from __future__ import annotations

import argparse
import ipaddress
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from modules import netbox_ipam as nb  # noqa: E402

MANIFEST_PATH = REPO / "netbox/lab_clients.yml"
MAC_FIELD = "dhcp_client_mac"


def load_manifest(path: Path = MANIFEST_PATH) -> dict:
    manifest = yaml.safe_load(path.read_text())
    validate_manifest(manifest)
    return manifest


def eui64(prefix: str, mac: str) -> str:
    """The SLAAC (modified EUI-64) address a host with ``mac`` forms in ``prefix``."""
    octets = [int(x, 16) for x in mac.split(":")]
    octets[0] ^= 0x02
    iid = octets[:3] + [0xFF, 0xFE] + octets[3:]
    network = ipaddress.ip_network(prefix)
    return str(network.network_address + int.from_bytes(bytes(iid), "big"))


def validate_manifest(manifest: dict) -> None:
    """Fail closed on an inconsistent manifest before anything is written."""
    if manifest.get("schema") != "nmas.lab-clients/1":
        raise ValueError("unexpected schema")
    segments = {s["name"]: s for s in manifest["segments"]}
    if len(segments) != len(manifest["segments"]):
        raise ValueError("duplicate segment name")
    for seg in segments.values():
        net4 = ipaddress.ip_network(seg["prefix_v4"])
        start, end = ipaddress.ip_address(seg["dhcp_range"]["start"]), ipaddress.ip_address(seg["dhcp_range"]["end"])
        gateway = ipaddress.ip_interface(seg["gateway_v4"])
        if not (start in net4 and end in net4 and start <= end):
            raise ValueError(f"{seg['name']}: DHCP range outside {net4} or reversed")
        if gateway.network != net4 or start <= gateway.ip <= end:
            raise ValueError(f"{seg['name']}: gateway must be in {net4} and outside the DHCP range")
        if ipaddress.ip_interface(seg["gateway_v6"]).network != ipaddress.ip_network(seg["prefix_v6"]):
            raise ValueError(f"{seg['name']}: IPv6 gateway outside {seg['prefix_v6']}")
    seen_ip, seen_mac, seen_name = set(), set(), set()
    for host in manifest["hosts"]:
        seg = segments.get(host["segment"])
        if seg is None:
            raise ValueError(f"{host['name']}: unknown segment {host['segment']}")
        address = ipaddress.ip_address(host["ipv4"])
        start, end = ipaddress.ip_address(seg["dhcp_range"]["start"]), ipaddress.ip_address(seg["dhcp_range"]["end"])
        if address not in ipaddress.ip_network(seg["prefix_v4"]) or start <= address <= end:
            raise ValueError(f"{host['name']}: reservation must be inside {seg['prefix_v4']} and outside the DHCP range")
        if address == ipaddress.ip_interface(seg["gateway_v4"]).ip:
            raise ValueError(f"{host['name']}: reservation equals the gateway")
        mac = host["mac"].lower()
        if len(mac.split(":")) != 6 or int(mac.split(":")[0], 16) & 1:
            raise ValueError(f"{host['name']}: invalid unicast MAC {mac}")
        for key, seen in ((str(address), seen_ip), (mac, seen_mac), (host["name"], seen_name)):
            if key in seen:
                raise ValueError(f"duplicate host value {key}")
            seen.add(key)


class Populator:
    def __init__(self, client, manifest: dict, *, apply: bool):
        self.client, self.manifest, self.apply = client, manifest, apply
        self.results: list[tuple[str, str, nb.ReconcileResult]] = []
        self.tag_segment = manifest["tags"]["segment"]
        self.tag_gateway = manifest["tags"]["gateway"]

    def record(self, kind: str, name: str, result: nb.ReconcileResult) -> None:
        self.results.append((kind, name, result))

    def tags(self, *extra: str) -> list[str]:
        return [nb.OWNERSHIP_TAG_FILTER, *extra]

    def ensure_schema(self) -> None:
        for name, description in ((self.tag_segment, "Lab 8/9 client LAN served by the NMAS DHCP service (netbox/lab_clients.yml)"),
                                  (self.tag_gateway, "Segment gateway address handed out as DHCP option 3")):
            self.record("tag", name, nb.ensure_tag(self.client, name, description=description, apply=self.apply))
        self.record("custom_field", MAC_FIELD, nb.ensure_custom_field(
            self.client, MAC_FIELD, field_type="text", content_types=["ipam.ipaddress"],
            label="DHCP client MAC", description="MAC address a DHCP reservation / SLAAC address is bound to",
            apply=self.apply))

    def prefix(self, seg: dict, prefix: str, relay: bool) -> None:
        desired = {"tags": self.tags(self.tag_segment)}
        if relay:
            desired["custom_fields"] = {"dhcp_relay_targets": ", ".join(seg["relay_targets"])}
        if self.client.ipam.prefixes.get(prefix=prefix) is None:
            desired.update({"status": "active", "description": seg["description"]})
        self.record("prefix", prefix, nb.reconcile_object(
            self.client.ipam.prefixes, lookup={"prefix": prefix}, desired=desired,
            safe_update_custom_fields=frozenset({"dhcp_relay_targets"}), apply=self.apply))

    def address(self, address: str, desired_new: dict, tags: list[str], *, safe: frozenset[str] = frozenset(),
                custom_fields: dict | None = None) -> nb.ReconcileResult:
        exists = self.client.ipam.ip_addresses.get(address=address) is not None
        desired = {"tags": tags}
        if custom_fields:
            desired["custom_fields"] = custom_fields
        if not exists or safe:
            desired.update({k: v for k, v in desired_new.items() if not exists or k in safe})
        return nb.reconcile_object(self.client.ipam.ip_addresses, lookup={"address": address}, desired=desired,
                                   safe_update_fields=safe, apply=self.apply)

    def run(self) -> None:
        self.ensure_schema()
        segments = {s["name"]: s for s in self.manifest["segments"]}
        for seg in segments.values():
            self.prefix(seg, seg["prefix_v4"], relay=True)
            self.prefix(seg, seg["prefix_v6"], relay=False)
            rng = seg["dhcp_range"]
            self.record("dhcp_range", f"{seg['name']} {rng['start']}-{rng['end']}", nb.reconcile_object(
                self.client.ipam.ip_ranges,
                lookup={"start_address": rng["start"], "end_address": rng["end"]},
                desired={"status": "reserved", "tags": self.tags(self.tag_segment),
                         "description": f"NMAS DHCPv4 pool for {seg['name']} (dhcp/dhcpd.conf.j2)"},
                safe_update_fields=frozenset({"description", "status"}), apply=self.apply))
            for key in ("gateway_v4", "gateway_v6"):
                self.record("gateway", seg[key], self.address(
                    seg[key], {"status": "active", "description": f"{seg['name']} gateway ({seg['gateway_device']})"},
                    self.tags(self.tag_segment, self.tag_gateway)))
        for host in self.manifest["hosts"]:
            seg = segments[host["segment"]]
            mac = host["mac"].lower()
            v4 = f"{host['ipv4']}/{ipaddress.ip_network(seg['prefix_v4']).prefixlen}"
            v6 = f"{eui64(seg['prefix_v6'], mac)}/{ipaddress.ip_network(seg['prefix_v6']).prefixlen}"
            dns = host["name"].lower()
            for address, status, how in ((v4, "dhcp", "DHCPv4 reservation (NMAS DHCP)"), (v6, "slaac", "SLAAC (EUI-64 of the MAC)")):
                self.record("host", f"{host['name']} {address}", self.address(
                    address, {"status": status, "dns_name": dns,
                              "description": f"{host['name']} end host, {seg['name']}: {how}"},
                    self.tags(self.tag_segment), safe=frozenset({"status", "dns_name", "description"}),
                    custom_fields={MAC_FIELD: mac}))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--apply", action="store_true")
    parser.add_argument("--manifest", type=Path, default=MANIFEST_PATH)
    args = parser.parse_args(argv)
    try:
        manifest = load_manifest(args.manifest)
    except (OSError, yaml.YAMLError, ValueError, KeyError) as exc:
        print(f"ERROR: manifest: {exc}", file=sys.stderr)
        return 1
    try:
        client = nb.build_client()
        populator = Populator(client, manifest, apply=args.apply)
        populator.run()
    except nb.NetboxError as exc:
        print(f"ERROR: NetBox: {exc}", file=sys.stderr)
        return 1
    for kind, name, result in populator.results:
        print(f"{result.action:<14} {kind:<12} {name} {result.changes or ''} {result.conflicts or ''}".rstrip())
    if any(r.action == nb.CONFLICT for _, _, r in populator.results):
        print("CONFLICT(s): nothing was overwritten for those objects", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
