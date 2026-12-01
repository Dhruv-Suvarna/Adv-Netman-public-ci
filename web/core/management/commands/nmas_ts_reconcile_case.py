"""Engineer reconciliation of a Troubleshooter case against fresh live evidence.

    manage.py nmas_ts_reconcile_case TS-... [--cause-case TS-...] [--note TEXT]            # RSRC dry run: reads only, writes nothing
    manage.py nmas_ts_reconcile_case TS-... --apply [--cause-case TS-...] [--note TEXT]    # RSRC: record evidence; close or escalate
    manage.py nmas_ts_reconcile_case TS-... --stale --actor U --note TEXT [--superseded-by TS-...] [--apply]
    manage.py nmas_ts_reconcile_case RPL-... --amend-not-applied --actor U --note TEXT [--apply]

RSRC outcomes:
- CLOSE_CLEARED_EXTERNALLY: closes UNRESOLVED, cleared_externally=true, nmas_performed_repair=false.
- RETAIN: a blocker such as an open handoff, a plan in flight, a lock or maintenance; the case is untouched apart from an audited note.
- ESCALATE: the condition is still present or unreadable; the case stays open and the engineer is emailed.
- REFUSED: not an open, escalated RSRC monitoring case.

``--stale`` (an OPEN / TESTING / AI_INVESTIGATING operator or AI case with no live work): CLOSE_SUPERSEDED when a later verified
repair (``--superseded-by``) is confirmed by a fresh read-only snapshot and 0 % protected-flow loss; CLOSE_INCONCLUSIVE when the case
never asserted a fault; otherwise RETAIN / ESCALATE / REFUSED.  ``--amend-not-applied`` records, append-only, that an
ABORTED_UNRESTORED plan's Change Engine runs changed nothing.

The age of a case is never a reason to close it.  See ``core.services.troubleshooting.reconcile``.
"""
import json

from django.core.management.base import BaseCommand, CommandError

from core.services.troubleshooting import reconcile


class Command(BaseCommand):
    help = "Re-verify a Troubleshooter case from fresh read-only evidence; close it only when the evidence supports it."

    def add_arguments(self, parser):
        parser.add_argument("case_id", help="TS-... case id (or RPL-... plan id with --amend-not-applied)")
        parser.add_argument("--apply", action="store_true", help="record the evidence and close/escalate (default: dry run)")
        parser.add_argument("--cause-case", default="", help="terminal case recording the upstream cause, for correlation")
        parser.add_argument("--note", default="", help="engineer note stored with the disposition (no secrets)")
        parser.add_argument("--stale", action="store_true", help="reconcile a stalled operator/AI case")
        parser.add_argument("--superseded-by", default="", help="later RESOLVED_VERIFIED case whose verified repair supersedes this one")
        parser.add_argument("--amend-not-applied", action="store_true", help="amend an ABORTED_UNRESTORED plan that changed nothing")
        parser.add_argument("--actor", default="", help="engineer performing the reconciliation (required with --stale/--amend-not-applied)")

    def handle(self, *args, **opts):
        if opts["amend_not_applied"]:
            out = reconcile.amend_not_applied(opts["case_id"], actor_name=opts["actor"], note=opts["note"], apply=opts["apply"])
            self.stdout.write(json.dumps(out, indent=2, sort_keys=True, default=str))
            if out["outcome"] == "REFUSED":
                raise CommandError(f"refused: {'; '.join(out['reasons'])}")
            return
        if opts["stale"]:
            verdict = reconcile.reconcile_stale(opts["case_id"], actor_name=opts["actor"], note=opts["note"],
                                                superseded_by=opts["superseded_by"], apply=opts["apply"])
        else:
            verdict = reconcile.reconcile(opts["case_id"], apply=opts["apply"], cause_case=opts["cause_case"], note=opts["note"])
        self.stdout.write(json.dumps(verdict.as_dict(), indent=2, sort_keys=True, default=str))
        if verdict.outcome == "REFUSED":
            raise CommandError(f"refused: {'; '.join(verdict.reasons)}")
