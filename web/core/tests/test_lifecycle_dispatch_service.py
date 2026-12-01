"""The scheduled lifecycle outbox dispatcher: drain passes, bounded retries, dead letters and the audited re-queue.

Production had 465 PENDING lifecycle facts because nothing ran ``dispatcher.dispatch`` on a schedule.  The scheduled service
(``nmas-lifecycle-dispatch.timer`` -> ``nmas_infrastructure drain``) delivers everything due; a failing consumer is retried with
backoff only ``NMAS_OUTBOX_MAX_ATTEMPTS`` times and then becomes a dead letter that no pass dispatches until an operator re-queues
it.  Delivery stays at most once per event: a second drain delivers nothing again.
"""

from __future__ import annotations

import io
import json
from datetime import timedelta
from unittest import mock

from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase, override_settings
from django.utils import timezone

from core import models
from core.services.commissioning import outbox
from core.services.infrastructure import dispatcher, facts
from core.tests import test_infrastructure_fixtures as F

State = models.OutboxState


def _broken_nsot(*_args, **_kwargs):
    raise facts.ConsumerError("NSOT_UNAVAILABLE")


class DrainTests(TestCase):
    def setUp(self):
        self.env = F.lab()
        self.device, _att = F.new_device_with_verified_uplink()
        self.fake = F.FakeNetbox(devices={"NEW1": "planned", "S1": "active"}, interfaces={"S1": ["Ethernet7"]})

    def test_drain_delivers_every_due_event_once(self):
        due_before = len(dispatcher.due(None, limit=500))
        self.assertGreater(due_before, 0)
        result = dispatcher.drain(batch=5, max_batches=50, nsot_client=self.fake)
        self.assertEqual((result["processed"], result["due_remaining"], result["dead_letters"]), (due_before, 0, 0))
        self.assertFalse(models.LifecycleOutboxEvent.objects.exclude(state=State.DELIVERED).exists())
        delivered = models.LifecycleOutboxEvent.objects.filter(state=State.DELIVERED).count()
        again = dispatcher.drain(batch=5, max_batches=50, nsot_client=self.fake)   # idempotent: nothing is delivered twice
        self.assertEqual(again["processed"], 0)
        self.assertEqual(models.LifecycleOutboxEvent.objects.filter(state=State.DELIVERED).count(), delivered)
        self.assertEqual(set(models.LifecycleOutboxEvent.objects.values_list("attempts", flat=True)), {1})

    def test_drain_never_spins_on_a_failing_consumer(self):
        with mock.patch("core.services.infrastructure.nsot.apply", side_effect=_broken_nsot):
            result = dispatcher.drain(batch=500, max_batches=50, nsot_client=self.fake)
        self.assertLessEqual(result["batches"], 3)
        nsot_rows = models.LifecycleOutboxEvent.objects.filter(topic__in=dispatcher.CONSUMERS["nsot"][1])
        self.assertTrue(all(row.state == State.FAILED and row.last_error == "NSOT_UNAVAILABLE" for row in nsot_rows))
        self.assertFalse(models.LifecycleOutboxEvent.objects.exclude(topic__in=dispatcher.CONSUMERS["nsot"][1])
                         .exclude(state=State.DELIVERED).exists())


@override_settings(NMAS_OUTBOX_MAX_ATTEMPTS=3, NMAS_OUTBOX_BACKOFF_BASE_SECONDS=1, NMAS_OUTBOX_BACKOFF_MAX_SECONDS=1)
class DeadLetterTests(TestCase):
    def setUp(self):
        self.env = F.lab()
        self.device, _att = F.new_device_with_verified_uplink()
        self.event = models.LifecycleOutboxEvent.objects.filter(device=self.device, topic=models.OutboxTopic.NSOT_DEVICE_STATE).first()

    def exhaust(self):
        for _ in range(outbox.max_attempts()):
            outbox.fail(self.event, code="NSOT_UNAVAILABLE")
        self.event.refresh_from_db()

    def test_fail_makes_an_event_a_dead_letter_after_the_retry_budget(self):
        self.exhaust()
        self.assertTrue(outbox.is_dead_letter(self.event))
        self.assertEqual(list(outbox.dead_letters()), [self.event])
        later = timezone.now() + timedelta(days=1)
        self.assertNotIn(self.event, outbox.pending(limit=500, now=later))            # never due again
        recorded = models.DeviceLifecycleEvent.objects.filter(device=self.device, action="OUTBOX_DEAD_LETTER")
        self.assertEqual(recorded.count(), 1)
        self.assertEqual(recorded.first().evidence["code"], "NSOT_UNAVAILABLE")

    def test_pending_returns_a_failed_event_inside_its_budget(self):
        outbox.fail(self.event, code="NSOT_UNAVAILABLE")
        self.assertIn(self.event, outbox.pending(limit=500, now=timezone.now() + timedelta(minutes=5)))
        self.assertFalse(outbox.dead_letters().exists())

    def test_max_attempts_returns_the_configured_budget_and_never_less_than_one(self):
        self.assertEqual(outbox.max_attempts(), 3)
        with self.settings(NMAS_OUTBOX_MAX_ATTEMPTS=0):
            self.assertEqual(outbox.max_attempts(), 1)

    def test_requeue_returns_a_dead_letter_to_delivery_and_records_its_history(self):
        self.exhaust()
        fresh = outbox.requeue(self.event, actor="dhruv", reason="NetBox restored")
        self.assertEqual(fresh.attempts, 0)
        self.assertIn(fresh, outbox.pending(limit=500))
        row = models.DeviceLifecycleEvent.objects.get(device=self.device, action="OUTBOX_REQUEUE")
        self.assertEqual((row.evidence["spent_attempts"], row.evidence["last_code"], row.actor), (3, "NSOT_UNAVAILABLE", "dhruv"))

    def test_requeue_refuses_an_event_that_is_not_a_dead_letter(self):
        with self.assertRaises(outbox.OutboxError):
            outbox.requeue(self.event, actor="dhruv", reason="not dead")
        self.exhaust()
        with self.assertRaises(outbox.OutboxError):
            outbox.requeue(self.event, actor="dhruv", reason="   ")

    def test_dead_letters_returns_only_exhausted_events(self):
        outbox.fail(self.event, code="NSOT_UNAVAILABLE")
        self.assertFalse(outbox.dead_letters().exists())
        self.exhaust()
        self.assertEqual(list(outbox.dead_letters(models.OutboxTopic.NSOT_DEVICE_STATE)), [self.event])
        self.assertFalse(outbox.dead_letters(models.OutboxTopic.TOPOLOGY_DEVICE_STATE).exists())


@override_settings(NMAS_OUTBOX_MAX_ATTEMPTS=2)
class CommandTests(TestCase):
    def setUp(self):
        self.env = F.lab()
        self.device, _att = F.new_device_with_verified_uplink()

    def run_command(self, *args):
        out = io.StringIO()
        call_command("nmas_infrastructure", *args, stdout=out)
        return json.loads(out.getvalue())

    def test_drain_command_returns_the_pass_summary(self):
        with mock.patch.object(dispatcher.nsot, "default_client", return_value=F.FakeNetbox(devices={"S1": "active"})):
            summary = self.run_command("drain", "--batch", "50")
        self.assertEqual(summary["due_remaining"], 0)
        self.assertGreater(summary["processed"], 0)

    def test_dead_letters_and_requeue_commands_return_and_reset_an_exhausted_event(self):
        event = models.LifecycleOutboxEvent.objects.filter(device=self.device).first()
        for _ in range(2):
            outbox.fail(event, code="TOPOLOGY_CONSUMER_ERROR")
        listed = self.run_command("dead-letters")
        self.assertEqual([row["event"] for row in listed["dead_letters"]], [event.pk])
        requeued = self.run_command("requeue", "--event", str(event.pk), "--actor", "dhruv", "--reason", "fixed")
        self.assertEqual((requeued["requeued"], requeued["attempts"]), (True, 0))

    def test_requeue_command_refuses_an_unknown_or_live_event(self):
        with self.assertRaises(CommandError):
            self.run_command("requeue", "--event", "999999", "--actor", "dhruv", "--reason", "x")
        event = models.LifecycleOutboxEvent.objects.filter(device=self.device).first()
        with self.assertRaises(CommandError):
            self.run_command("requeue", "--event", str(event.pk), "--actor", "dhruv", "--reason", "x")


@override_settings(NMAS_OUTBOX_MAX_ATTEMPTS=2)
class DeadLetterDirectCases(TestCase):
    def setUp(self):
        self.env = F.lab()
        self.device, _att = F.new_device_with_verified_uplink()
        self.event = models.LifecycleOutboxEvent.objects.filter(device=self.device).first()

    def test_is_dead_letter_returns_true_once_the_retry_budget_is_spent(self):
        for _ in range(2):
            outbox.fail(self.event, code="TOPOLOGY_CONSUMER_ERROR")
        self.event.refresh_from_db()
        self.assertTrue(outbox.is_dead_letter(self.event))
