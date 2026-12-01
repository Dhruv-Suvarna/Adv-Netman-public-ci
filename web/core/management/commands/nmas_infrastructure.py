"""V2 Phase 8: drive and inspect the infrastructure projections (NetBox / topology / monitoring) from the lifecycle outbox.

    manage.py nmas_infrastructure dispatch [--consumer nsot|topology|monitoring] [--limit N]
    manage.py nmas_infrastructure drain [--batch N] [--max-batches N]   (the scheduled service: deliver everything due)
    manage.py nmas_infrastructure dead-letters                        (events whose retry budget is spent)
    manage.py nmas_infrastructure requeue --event ID --actor U --reason TEXT   (an operator returns a dead letter to delivery)
    manage.py nmas_infrastructure status
    manage.py nmas_infrastructure export-targets [--path FILE]       (default monitoring/runtime/nmas-dynamic-targets.json)
    manage.py nmas_infrastructure push-grafana --url URL --org ORG --bucket BUCKET   (token from NMAS_INFLUX_TOKEN only)
    manage.py nmas_infrastructure collect [--targets FILE] [--url URL --org ORG --bucket BUCKET]
        read every exported target over its management path (core.services.infrastructure.collector); push when --url is given
    manage.py nmas_infrastructure collect-ssh --url URL --org ORG --bucket BUCKET
        Lab 8 production telemetry: read the declared cEOS/FRR demo devices over SSH (core.services.infrastructure.ssh_telemetry)

NetBox writes stay disabled unless settings.NMAS_NSOT_RECONCILE_WRITE is True (the projection is then PLANNED).
"""

from __future__ import annotations

import json

from django.core.management.base import BaseCommand, CommandError

from core import models
from core.services.commissioning import outbox
from core.services.infrastructure import collector, dispatcher, grafana, monitoring, ssh_telemetry


class Command(BaseCommand):
    help = "Dispatch lifecycle facts to the NetBox / topology / monitoring consumers, or show their status."

    def add_arguments(self, parser):
        sub = parser.add_subparsers(dest="action", required=True)
        run = sub.add_parser("dispatch")
        run.add_argument("--consumer", choices=sorted(dispatcher.CONSUMERS), default=None)
        run.add_argument("--limit", type=int, default=50)
        drain = sub.add_parser("drain")
        drain.add_argument("--batch", type=int, default=100)
        drain.add_argument("--max-batches", type=int, default=20)
        sub.add_parser("dead-letters")
        requeue = sub.add_parser("requeue")
        requeue.add_argument("--event", type=int, required=True)
        requeue.add_argument("--actor", required=True)
        requeue.add_argument("--reason", required=True)
        sub.add_parser("status")
        export = sub.add_parser("export-targets")
        export.add_argument("--path", default=None)
        push = sub.add_parser("push-grafana")
        push.add_argument("--url", required=True)
        push.add_argument("--org", required=True)
        push.add_argument("--bucket", required=True)
        collect = sub.add_parser("collect")
        collect.add_argument("--targets", default=None)
        collect.add_argument("--url", default=None)
        collect.add_argument("--org", default=None)
        collect.add_argument("--bucket", default=None)
        sample = sub.add_parser("collect-ssh")
        sample.add_argument("--url", required=True)
        sample.add_argument("--org", required=True)
        sample.add_argument("--bucket", required=True)

    def handle(self, *args, **options):
        action = options["action"]
        if action == "dispatch":
            result = dispatcher.dispatch(options["consumer"], limit=options["limit"])
            self.stdout.write(json.dumps({k: result[k] for k in ("consumer", "processed", "counts")}, sort_keys=True))
        elif action == "drain":
            result = dispatcher.drain(batch=options["batch"], max_batches=options["max_batches"])
            self.stdout.write(json.dumps(result, sort_keys=True))
        elif action == "dead-letters":
            rows = [{"event": e.pk, "topic": e.topic, "device": e.device.device_id, "attempts": e.attempts, "code": e.last_error,
                     "created_at": e.created_at.isoformat()} for e in outbox.dead_letters().select_related("device").order_by("pk")]
            self.stdout.write(json.dumps({"max_attempts": outbox.max_attempts(), "dead_letters": rows}, sort_keys=True))
        elif action == "requeue":
            event = models.LifecycleOutboxEvent.objects.filter(pk=options["event"]).first()
            if event is None:
                raise CommandError("refused: OUTBOX_EVENT_UNKNOWN")
            try:
                fresh = outbox.requeue(event, actor=options["actor"], reason=options["reason"])
            except outbox.OutboxError as exc:
                raise CommandError(f"refused: {exc}") from None
            self.stdout.write(json.dumps({"event": fresh.pk, "attempts": fresh.attempts, "requeued": True}, sort_keys=True))
        elif action == "status":
            self.stdout.write(json.dumps(dispatcher.status(), sort_keys=True, indent=2))
        elif action == "export-targets":
            try:
                path = monitoring.write_runtime_targets(options["path"])
            except FileNotFoundError as exc:
                raise CommandError("RUNTIME_DIRECTORY_MISSING") from exc
            self.stdout.write(str(path))
        elif action == "push-grafana":
            try:
                result = grafana.push(grafana.lifecycle_points(), url=options["url"], org=options["org"], bucket=options["bucket"])
            except grafana.PushError as exc:
                raise CommandError(str(exc)) from None
            self.stdout.write(json.dumps(result, sort_keys=True))
        elif action == "collect":
            push = None
            if options["url"]:
                if not (options["org"] and options["bucket"]):
                    raise CommandError("INFLUX_ORG_AND_BUCKET_REQUIRED")
                push = {"url": options["url"], "org": options["org"], "bucket": options["bucket"]}
            try:
                report = collector.run(targets_path=options["targets"], push=push)
            except collector.TargetFileError as exc:
                raise CommandError(str(exc)) from None
            self.stdout.write(json.dumps(report, sort_keys=True))
        elif action == "collect-ssh":
            points, devices = ssh_telemetry.collect()
            try:
                pushed = grafana.push(points, url=options["url"], org=options["org"], bucket=options["bucket"])
            except grafana.PushError as exc:
                raise CommandError(str(exc)) from None
            ssh_telemetry.write_status(devices)
            self.stdout.write(json.dumps({"push": pushed, "devices": devices}, sort_keys=True))
