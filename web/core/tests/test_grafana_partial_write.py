"""InfluxDB 422 partial writes: history older than the bucket retention is dropped, the rest is written (push-grafana EXIT_1 fix).

Production's ``nmas-demo-telemetry`` failed every 30 s since 2026-11-25 because one lifecycle-history event was older than the
bucket's retention: InfluxDB wrote the other points and answered ``422 partial write: points beyond retention policy dropped=1``.
That is a partial success with a stated drop count; every other HTTP error still fails.
"""

from __future__ import annotations

import io
import urllib.error
from unittest import mock

from django.test import SimpleTestCase

from core.services.infrastructure import grafana

URL = "http://127.0.0.1:8086"


def http_error(code: int, body: str) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(URL, code, "x", {}, io.BytesIO(body.encode()))


class PartialWriteTests(SimpleTestCase):
    def push(self, exc):
        with mock.patch("urllib.request.urlopen", side_effect=exc):
            return grafana.push(["m,a=b f=1i 1", "m,a=c f=1i 2", "e,a=b g=1i 3"], url=URL, org="o", bucket="b", token="t")

    def test_push_returns_a_partial_write_beyond_retention_with_the_drop_count(self):
        body = '{"code":"unprocessable entity","message":"failure writing points to database: partial write: points beyond retention policy dropped=1"}'
        self.assertEqual(self.push(http_error(422, body)), {"status": 422, "points": 2, "dropped_beyond_retention": 1})

    def test_push_fails_any_other_unprocessable_write(self):
        with self.assertRaises(grafana.PushError) as cm:
            self.push(http_error(422, '{"message":"field type conflict"}'))
        self.assertEqual(str(cm.exception), "INFLUX_HTTP_422")

    def test_beyond_retention_returns_the_dropped_count_only_for_a_422_retention_drop(self):
        self.assertEqual(grafana.beyond_retention(http_error(422, "partial write: points beyond retention policy dropped=3")), 3)

    def test_beyond_retention_is_none_for_other_codes_or_unreadable_bodies(self):
        self.assertIsNone(grafana.beyond_retention(http_error(401, "partial write: points beyond retention policy dropped=3")))
        self.assertIsNone(grafana.beyond_retention(ValueError("not an http error")))
