"""Operator side of a governed decommissioning (``core.services.decommission``) with the configured production runtime.

    status    --device R7                      the open / latest record, its readiness, plan hash and outcome (no device contact)
    outage    --device R7 --requested-by U     validate the installed owner-approved outage authorization (no device contact)
    request   --device R7 --actor U --reason T
    evaluate  --record DCM-000001 --actor U    dependencies + live readiness + baseline snapshot + governed plan
    execute   --record DCM-000001 --actor U --confirm <plan hash>
    cancel    --record DCM-000001 --actor U --reason T
    reconcile --record DCM-000001 --actor U
    retired-access [--actor U --apply]         every DECOMMISSIONED record whose device still holds a management path / open ZTP
                                               session (read-only); --apply closes them (reconcile_retired_access, idempotent)

There is deliberately no ``approve``: the second-person approval of the plan hash is made in the website
(``/automation/provisioning/decommission/<device>/``) by an authenticated approver, never from a shell on the operator's behalf.
"""

from __future__ import annotations

import json

from django.core.management.base import BaseCommand, CommandError

from core import models
from core.services.decommission import outage, service


def _device(name: str):
    device = models.ManagedDevice.objects.filter(name=name).exclude(lifecycle_state__in=tuple(models.DEVICE_LIFECYCLE_TERMINAL)).first()
    if device is None:
        raise CommandError(f"refused: DEVICE_UNKNOWN {name}")
    return device


def _record(record_id: str):
    record = service.get_record(record_id)
    if record is None:
        raise CommandError("refused: DECOMMISSION_NOT_FOUND")
    return record


def _summary(record) -> dict:
    readiness = record.readiness or {}
    return {"record": record.record_id, "device": record.device.name, "state": record.state, "requested_by": record.requested_by,
            "approved_by": record.approved_by, "readiness_mode": record.readiness_mode, "verdict": readiness.get("verdict"),
            "readiness_digest": record.readiness_digest, "plan_hash": record.plan_hash,
            "plan_ops": [op["key"] for op in service.ops_of(record)], "covered": readiness.get("covered", []),
            "outage": readiness.get("outage"), "blockers": [b.get("code") for b in record.blockers or []],
            "outcome": {k: v for k, v in (record.outcome or {}).items() if k in ("outcome", "run", "blockers", "retired", "failure")}}


class Command(BaseCommand):
    help = "Operate one governed decommissioning with the configured production runtime (approval is website-only)."

    def add_arguments(self, parser):
        sub = parser.add_subparsers(dest="action", required=True)
        p = sub.add_parser("status")
        p.add_argument("--device", required=True)
        p = sub.add_parser("retired-access")
        p.add_argument("--actor", default="")
        p.add_argument("--apply", action="store_true", help="close what is still open (needs --actor); default is a read-only report")
        p = sub.add_parser("outage")
        p.add_argument("--device", required=True)
        p.add_argument("--requested-by", required=True)
        p = sub.add_parser("request")
        p.add_argument("--device", required=True)
        p.add_argument("--actor", required=True)
        p.add_argument("--reason", required=True)
        for name in ("evaluate", "execute", "cancel", "reconcile"):
            p = sub.add_parser(name)
            p.add_argument("--record", required=True)
            p.add_argument("--actor", required=True)
            if name == "execute":
                p.add_argument("--confirm", required=True, help="the exact plan hash the approver confirmed")
            if name == "cancel":
                p.add_argument("--reason", required=True)

    def _emit(self, payload: dict) -> None:
        self.stdout.write(json.dumps(payload, indent=1, sort_keys=True, default=str))

    def _retired_access(self, options) -> None:
        if options["apply"] and not options["actor"].strip():
            raise CommandError("refused: --apply needs --actor")
        rows, failed = [], False
        for record in models.DecommissionRecord.objects.filter(state=models.DecommissionState.DECOMMISSIONED).order_by("pk"):
            pending = service.retired_access_pending(record)
            row = {"record": record.record_id, "device": record.device.device_id, "name": record.device.name,
                   "retire_only": bool(((record.plan or {}).get("facts") or {}).get("retire_only")), "pending": pending}
            if options["apply"] and (pending["management_paths"] or pending["ztp_sessions"]):
                result = service.reconcile_retired_access(record, actor=options["actor"])
                row.update(ok=result.ok, codes=result.codes, retired=result.detail.get("retired"))
                failed = failed or not result.ok
            rows.append(row)
        open_rows = [r for r in rows if r["pending"]["management_paths"] or r["pending"]["ztp_sessions"]]
        self._emit({"records": rows, "with_open_access": len(open_rows), "applied": bool(options["apply"])})
        if failed:
            raise SystemExit(3)

    def handle(self, *args, **options):
        action = options["action"]
        if action == "status":
            device = models.ManagedDevice.objects.filter(name=options["device"]).order_by("-pk").first()
            if device is None:
                raise CommandError("refused: DEVICE_UNKNOWN")
            records = [_summary(r) for r in device.decommissions.order_by("-pk")[:3]]
            self._emit({"device": device.device_id, "lifecycle_state": device.lifecycle_state, "records": records})
            return
        if action == "retired-access":
            self._retired_access(options)
            return
        if action == "outage":
            authorization, problems = outage.authorize(options["device"], requested_by=options["requested_by"])
            self._emit({"authorized": authorization is not None, "authorization": authorization.summary() if authorization else None,
                        "problems": [p["code"] + (f":{p.get('details')}" if p.get("details") else "") for p in problems]})
            if authorization is None:
                raise SystemExit(3)
            return
        runtime = service.configured_runtime()
        if action == "request":
            result = service.request(_device(options["device"]), actor=options["actor"], reason=options["reason"])
        else:
            record = _record(options["record"])
            if action == "evaluate":
                result = service.evaluate(record, actor=options["actor"], runtime=runtime)
            elif action == "execute":
                result = service.execute(record, actor=options["actor"], confirmation=options["confirm"], runtime=runtime)
            elif action == "cancel":
                result = service.cancel(record, actor=options["actor"], reason=options["reason"])
            else:
                result = service.reconcile(record, actor=options["actor"], runtime=runtime)
        payload = {"ok": result.ok, "action": result.action, "codes": result.codes}
        if result.record is not None:
            result.record.refresh_from_db()
            payload["record"] = _summary(result.record)
        self._emit(payload)
        if not result.ok:
            raise SystemExit(3)
