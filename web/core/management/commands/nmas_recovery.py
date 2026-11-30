"""Recoverable (re)bootstrap of a natively onboarded device: chain status, lineage registration, management channel.

    status   --device R6                                   chain + rollback route + next stage (read-only, no device contact)
    register --device R6 --actor U --reason T              re-bootstrap registration of the DECOMMISSIONED R6 (lineage kept)
    channel-plan --device R6 --actor U --attachment N --nmas-attachment N --vrf MGMT --vlan 251
                 --address 10.254.251.2/30 --gateway 10.254.251.1 --source 192.168.200.100 [--source ...]
                 [--transit Ethernet2=10.254.251.5/30]            (the downstream's management transit, restored with it)
    channel-approve --channel MCH-000001 --actor U2 --confirm <digest>   (a different operator; digest-bound)
    channel-execute --channel MCH-000001 --actor U                       (commit timer; confirmed only over a HEALTHY path)
    channel-reconcile --channel MCH-000001 --actor U
    channel-status  --channel MCH-000001

Every refusal is recorded on the device's lifecycle chain.  Nothing here prints a secret, key or password.
"""

from __future__ import annotations

import json
import re

from django.core.management.base import BaseCommand, CommandError

from core import models
from core.services.commissioning import recovery
from core.services.devices import lifecycle
from core.services.management import channel as mch


def _channel(text: str):
    match = re.fullmatch(r"MCH-(\d{6})", str(text or ""))
    row = models.ManagementChannel.objects.filter(pk=int(match.group(1))).first() if match else None
    if row is None:
        raise CommandError("refused: MCH_NOT_FOUND")
    return row


class Command(BaseCommand):
    help = "Recoverable re-bootstrap: chain status, lineage registration and the governed management channel."

    def add_arguments(self, parser):
        sub = parser.add_subparsers(dest="action", required=True)
        sub.add_parser("status").add_argument("--device", required=True)
        p = sub.add_parser("register")
        p.add_argument("--device", required=True)
        p.add_argument("--actor", required=True)
        p.add_argument("--reason", default="")
        p = sub.add_parser("channel-plan")
        for name in ("--device", "--actor", "--attachment", "--nmas-attachment", "--vrf", "--vlan", "--address", "--gateway"):
            p.add_argument(name, required=True)
        p.add_argument("--source", action="append", required=True)
        p.add_argument("--transit", action="append", default=[], help="<parent interface>=<address/len>: a downstream's management transit")
        p.add_argument("--reason", default="")
        p = sub.add_parser("channel-approve")
        p.add_argument("--channel", required=True)
        p.add_argument("--actor", required=True)
        p.add_argument("--confirm", required=True)
        for name in ("channel-execute", "channel-reconcile"):
            p = sub.add_parser(name)
            p.add_argument("--channel", required=True)
            p.add_argument("--actor", required=True)
        sub.add_parser("channel-status").add_argument("--channel", required=True)

    def _emit(self, payload: dict, ok: bool = True) -> None:
        self.stdout.write(json.dumps(payload, indent=1, sort_keys=True, default=str))
        if not ok:
            raise SystemExit(3)

    def handle(self, *args, **options):
        action = options["action"]
        if action == "status":
            return self._emit(recovery.chain(options["device"]))
        if action == "register":
            predecessor = models.ManagedDevice.objects.filter(name=options["device"], lifecycle_state=models.DeviceLifecycleState.DECOMMISSIONED
                                                              ).order_by("-pk").first()
            if predecessor is None:
                raise CommandError("refused: no DECOMMISSIONED registration of that name")
            result = lifecycle.register_rebootstrap(predecessor, actor=options["actor"], reason=options["reason"])
            return self._emit({"ok": result.ok, "codes": result.codes, "device": getattr(result.device, "device_id", ""),
                               "predecessor": predecessor.device_id}, result.ok)
        if action == "channel-plan":
            device = models.ManagedDevice.objects.filter(name=options["device"]).exclude(
                lifecycle_state__in=tuple(models.DEVICE_LIFECYCLE_TERMINAL)).first()
            if device is None:
                raise CommandError("refused: DEVICE_UNKNOWN")
            nma = re.fullmatch(r"(?:NMA-)?0*(\d+)", options["nmas_attachment"])
            result = mch.plan(device, attachment_id=int(options["attachment"]), nmas_attachment_id=int(nma.group(1)) if nma else None,
                              vrf=options["vrf"], vlan=options["vlan"], address=options["address"], gateway=options["gateway"],
                              nmas_sources=options["source"], actor=options["actor"], reason=options["reason"],
                              transit=[dict(zip(("parent", "address"), item.split("=", 1))) for item in options["transit"]])
        elif action == "channel-status":
            return self._emit(mch.status(_channel(options["channel"])))
        else:
            row = _channel(options["channel"])
            if action == "channel-approve":
                result = mch.approve(row, actor=options["actor"], confirmation=options["confirm"])
            elif action == "channel-execute":
                result = mch.execute(row, actor=options["actor"])
            else:
                result = mch.reconcile(row, actor=options["actor"])
        payload = {"ok": result.ok, "action": result.action, "codes": result.codes,
                   "channel": mch.status(result.channel) if result.channel is not None else None,
                   "details": [b.get("details") for b in result.blockers]}
        return self._emit(payload, result.ok)
