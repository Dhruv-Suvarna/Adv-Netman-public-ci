"""Per-window traffic acceptance (CHG-032 evidence defect: four authorized H5 outages judged as one cumulative violation)."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import tempfile
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase

from core.services.commissioning import traffic_acceptance as ta

T0 = 1_796_000_000
CEILING = 3600


def icmp(start, count, *, lost=(), seq0=0):
    """ICMP monitor lines: one reply per second from ``start``; seconds in ``lost`` (offsets) have no reply."""
    return [f"{start + i} 64 bytes from 172.30.50.10: seq={seq0 + i} ttl=60 time=0.2 ms" for i in range(count) if i not in lost]


def tcp(start, count, *, lost=()):
    return [f"{start + i} {'FAIL' if i in lost else 'OK'}" for i in range(count)]


def windows(*spans):
    return [{"name": f"W{n}", "start": s, "end": e, "max_outage_seconds": CEILING} for n, (s, e) in enumerate(spans, 1)]


class PerWindowTests(SimpleTestCase):
    def test_evaluate_passes_outages_each_within_their_own_window_ceiling(self):
        # two windows, 3000 s outage in each: 6000 s cumulative, never more than 3000 s in one window
        lost = set(range(100, 3100)) | set(range(20_100, 23_100))
        monitors = {"h5-web-icmp4": icmp(T0, 30_000, lost=lost), "h1-h2-icmp4": icmp(T0, 30_000)}
        report = ta.evaluate(monitors, outage_flows=["h5-web"], windows=windows((T0, T0 + 10_000), (T0 + 20_000, T0 + 29_000)))
        self.assertEqual(report["verdict"], "PASS", report["violations"])
        self.assertEqual(report["per_window"]["W1"]["flows"]["h5-web-icmp4"], 3000)
        self.assertEqual(report["per_window"]["W2"]["flows"]["h5-web-icmp4"], 3000)
        self.assertEqual(report["cumulative"]["h5-web-icmp4"], 6000)       # both measurements are kept

    def test_evaluate_fails_a_window_whose_own_outage_exceeds_its_ceiling(self):
        monitors = {"h5-web-icmp4": icmp(T0, 10_000, lost=set(range(10, 3700)))}
        report = ta.evaluate(monitors, outage_flows=["h5-web"], windows=windows((T0, T0 + 9000)))
        self.assertEqual(report["verdict"], "FAIL")
        self.assertEqual(report["violations"], ["OUTAGE_WINDOW_CEILING_EXCEEDED W1 h5-web-icmp4 3690>3600"])

    def test_evaluate_fails_an_authorized_flow_outage_outside_every_window(self):
        monitors = {"h5-web-tcp4": tcp(T0, 1000, lost=set(range(500, 520)))}
        report = ta.evaluate(monitors, outage_flows=["h5-web"], windows=windows((T0, T0 + 100)))
        self.assertEqual(report["violations"], [f"OUTAGE_OUTSIDE_AUTHORIZED_WINDOW h5-web-tcp4 {T0 + 500} 20s"])

    def test_evaluate_fails_any_loss_on_a_lossless_flow(self):
        report = ta.evaluate({"h2-h3-icmp4": icmp(T0, 100, lost={50})}, outage_flows=["h5-web"], windows=windows((T0, T0 + 100)))
        self.assertEqual(report["violations"], ["LOSSLESS_FLOW_LOSS h2-h3-icmp4 1s"])

    def test_evaluate_fails_a_configured_cumulative_limit_only_when_one_is_given(self):
        monitors = {"h5-web-icmp4": icmp(T0, 1000, lost=set(range(10, 60)))}
        spans = windows((T0, T0 + 1000))
        self.assertEqual(ta.evaluate(monitors, outage_flows=["h5-web"], windows=spans)["verdict"], "PASS")
        limited = ta.evaluate(monitors, outage_flows=["h5-web"], windows=spans, cumulative_limit_seconds=40)
        self.assertEqual(limited["violations"], ["OUTAGE_CUMULATIVE_LIMIT_EXCEEDED h5-web-icmp4 50>40"])


class CoverageTests(SimpleTestCase):
    def test_evaluate_returns_tcp_unmeasured_for_relations_without_a_tcp_monitor(self):
        monitors = {"h1-h2-icmp4": icmp(T0, 10), "h5-web-icmp4": icmp(T0, 10), "h5-web-tcp4": tcp(T0, 10)}
        report = ta.evaluate(monitors, outage_flows=["h5-web"], windows=windows((T0, T0 + 10)))
        self.assertEqual(report["coverage"]["h1-h2"], {"icmp": "MEASURED", "tcp": "UNMEASURED"})
        self.assertEqual(report["coverage"]["h5-web"], {"icmp": "MEASURED", "tcp": "MEASURED"})
        self.assertEqual(report["tcp_unmeasured_relations"], ["h1-h2"])

    def test_evaluate_reports_a_restarted_monitors_gap_as_unmeasured_never_as_loss(self):
        monitors = {"h5-web-icmp6.retry3-exited": icmp(T0, 100), "h5-web-icmp6": icmp(T0 + 600, 100, seq0=0)}
        report = ta.evaluate(monitors, outage_flows=["h5-web"], windows=windows((T0, T0 + 1000)))
        self.assertEqual(report["verdict"], "PASS")
        self.assertEqual([(u["flow"], u["seconds"], u["windows"]) for u in report["unmeasured"]], [("h5-web-icmp6", 501, ["W1"])])
        self.assertEqual(sum(report["cumulative"].values()), 0)


class ParserTests(SimpleTestCase):
    def test_icmp_outages_returns_gaps_and_restarts(self):
        lines = icmp(T0, 10, lost={3, 4}) + icmp(T0 + 20, 5, seq0=0)
        outages, stats = ta.icmp_outages(lines)
        self.assertEqual(outages, [{"start": T0 + 3, "end": T0 + 5, "seconds": 2}])
        self.assertEqual(stats["monitor_gaps"], [{"from": T0 + 9, "to": T0 + 20, "seconds": 11}])

    def test_icmp_outages_ignores_malformed_lines(self):
        outages, stats = ta.icmp_outages(["garbage", "x 64 bytes from a: seq=1", f"{T0} no answer yet for icmp_seq=4"])
        self.assertEqual((outages, stats["replies"]), ([], 0))

    def test_tcp_outages_returns_fail_runs_with_wall_clock_seconds(self):
        outages, stats = ta.tcp_outages(tcp(T0, 10, lost={2, 3, 4}))
        self.assertEqual(outages, [{"start": T0 + 2, "end": T0 + 5, "seconds": 3}])
        self.assertEqual((stats["ok"], stats["fail"]), (7, 3))

    def test_tcp_outages_still_failing_at_the_end_is_open_ended(self):
        outages, _stats = ta.tcp_outages(tcp(T0, 5, lost={3, 4}))
        self.assertEqual(outages, [{"start": T0 + 3, "end": T0 + 4, "seconds": 1, "open": True}])

    def test_relation_of_returns_relation_and_protocol(self):
        self.assertEqual(ta.relation_of("h5-web-icmp6.retry3-exited"), ("h5-web", "icmp6"))
        self.assertEqual(ta.relation_of("h2-h4-icmp6"), ("h2-h4", "icmp6"))


class WindowTests(SimpleTestCase):
    def test_windows_from_returns_sorted_windows(self):
        rows = windows((T0 + 50, T0 + 60), (T0, T0 + 10))
        self.assertEqual([w.name for w in ta.windows_from(rows)], ["W2", "W1"])
        self.assertTrue(ta.windows_from(rows)[0].covers(T0 + 10))

    def test_windows_from_refuses_malformed_or_empty_windows(self):
        for bad in ([{"name": "W"}], [{"name": "W", "start": 10, "end": 5, "max_outage_seconds": 1}],
                    [{"name": "W", "start": 1, "end": 5, "max_outage_seconds": 0}]):
            with self.assertRaises(ValueError):
                ta.windows_from(bad)

    def test_evaluate_directory_reads_every_monitor_log(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "h5-web-icmp4.log").write_text("\n".join(icmp(T0, 20, lost={5})) + "\n")
            Path(root, "h5-web-icmp4.pid").write_text("123\n")
            report = ta.evaluate_directory(root, outage_flows=["h5-web"], windows=windows((T0, T0 + 20)))
        self.assertEqual((list(report["flows"]), report["cumulative"]), (["h5-web-icmp4"], {"h5-web-icmp4": 1}))


def _moncheck():
    path = Path(settings.REPO_ROOT) / "labs" / "r4-r6-r7-demo" / "rebootstrap" / "moncheck.py"
    spec = importlib.util.spec_from_file_location("moncheck", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class MoncheckCliTests(SimpleTestCase):
    def test_main_returns_zero_and_writes_the_per_window_report(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "h5-web-icmp4.log").write_text("\n".join(icmp(T0, 100, lost=set(range(10, 40)))) + "\n")
            Path(root, "w.json").write_text(json.dumps(windows((T0, T0 + 100))))
            out = Path(root, "report.json")
            with contextlib.redirect_stdout(io.StringIO()):
                code = _moncheck().main(["--mon", root, "--windows", str(Path(root, "w.json")), "--out", str(out)])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out.read_text())["per_window"]["W1"]["flows"], {"h5-web-icmp4": 30})

    def test_main_fails_with_exit_one_on_a_violation_and_two_on_bad_input(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "h1-h2-icmp4.log").write_text("\n".join(icmp(T0, 10, lost={4})) + "\n")
            Path(root, "w.json").write_text(json.dumps(windows((T0, T0 + 10))))
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(_moncheck().main(["--mon", root, "--windows", str(Path(root, "w.json"))]), 1)
                Path(root, "bad.json").write_text("[{}]")
                self.assertEqual(_moncheck().main(["--mon", root, "--windows", str(Path(root, "bad.json"))]), 2)


class DirectCaseTests(SimpleTestCase):
    """Single-polarity direct cases for the small traffic-acceptance helpers (test-governance)."""

    def test_window_covers_rejects_an_epoch_outside_it(self):
        window = ta.Window("W1", T0, T0 + 10, CEILING)
        self.assertFalse(window.covers(T0 + 11))

    def test_tcp_outages_of_malformed_lines_are_empty(self):
        self.assertEqual(ta.tcp_outages(["x OK", f"{T0} MAYBE", ""]), ([], {"ok": 0, "fail": 0, "lost": 0}))

    def test_relation_of_a_malformed_name_has_an_empty_relation(self):
        self.assertEqual(ta.relation_of("icmp4"), ("", "icmp4"))

    def test_evaluate_directory_without_monitor_logs_is_empty(self):
        with tempfile.TemporaryDirectory() as root:
            report = ta.evaluate_directory(root, outage_flows=["h5-web"], windows=windows((T0, T0 + 10)))
        self.assertEqual((report["flows"], report["verdict"]), ({}, "PASS"))
