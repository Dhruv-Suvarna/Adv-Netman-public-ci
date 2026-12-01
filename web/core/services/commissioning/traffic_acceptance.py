"""Traffic acceptance over continuous flow monitors: lossless flows, and per-window outage ceilings for authorized flows.

A live lifecycle scope (``nmas.lifecycle.live-scope/1``) authorizes an outage of named flows for ONE window, up to that window's
``max_outage_seconds``; every other declared flow must stay lossless.  A day with several authorized windows (a decommission, an
aborted attempt and its retries) therefore has several independent ceilings.  The CHG-032 abort gate counted every missing reply
of a monitor log -- across all four windows -- against one ceiling and reported ``H5_OUTAGE_CEILING_EXCEEDED 4458>3600`` although
each window stayed within its own 3600 s.  This module keeps both measurements and judges each against what it is:

* ``outages``          every contiguous outage of every flow (start, end, seconds), from the monitor's own samples;
* ``per_window``       each outage attributed to the authorized window it STARTED in, summed per flow and window, and compared
                       with that window's ceiling (``OUTAGE_WINDOW_CEILING_EXCEEDED``);
* ``cumulative``       the total per flow over the whole monitored period -- reported, and a violation only against an explicit
                       ``cumulative_limit_seconds`` (none by default: no scope defines one);
* an authorized flow's outage that starts in no authorized window is ``OUTAGE_OUTSIDE_AUTHORIZED_WINDOW``;
* any loss on a lossless flow is ``LOSSLESS_FLOW_LOSS``;
* ``coverage``         which protocols were actually measured per flow relation.  A relation without a TCP monitor has NO TCP
                       result (``tcp: "UNMEASURED"``) -- never an implied zero.

Monitor log formats (one sample per line, leading epoch seconds):
    ICMP  ``<epoch> 64 bytes from ...: seq=N ...`` (1 s interval; a gap in ``seq`` is that many lost seconds; a DECREASING seq is a
          monitor restart: the time between the two samples is reported as ``monitor_gaps``, not as an outage)
    TCP   ``<epoch> OK`` / ``<epoch> FAIL`` (one probe per ~1 s; a run of FAIL samples is one outage, its seconds the wall clock
          from the first FAIL to the next OK)
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

SEQ = re.compile(r"(?:icmp_)?seq=(\d+)")
SCHEMA = "nmas.traffic-acceptance/1"


@dataclass(frozen=True)
class Window:
    """One authorized scope window: [start, end] epoch seconds and its own ceiling."""
    name: str
    start: int
    end: int
    max_outage_seconds: int

    def covers(self, epoch: int) -> bool:
        return self.start <= epoch <= self.end


def windows_from(rows) -> list[Window]:
    """Validated windows from [{name, start, end, max_outage_seconds}] (epoch seconds).  Raises ValueError on a malformed row."""
    found = []
    for row in rows or []:
        try:
            window = Window(str(row["name"]), int(row["start"]), int(row["end"]), int(row["max_outage_seconds"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"malformed window row: {row!r}"[:200]) from exc
        if not window.name or window.end <= window.start or window.max_outage_seconds <= 0:
            raise ValueError(f"invalid window {window.name!r}: end must follow start and the ceiling must be positive")
        found.append(window)
    return sorted(found, key=lambda w: (w.start, w.name))


def icmp_outages(lines) -> tuple[list[dict], dict]:
    """(outages, stats) of one ICMP monitor: each gap in ``seq`` between two replies is one outage of that many seconds."""
    samples = []
    for line in lines:
        epoch, _, rest = str(line).partition(" ")
        match = SEQ.search(rest) if "bytes from" in rest else None
        if match and epoch.isdigit():
            samples.append((int(epoch), int(match.group(1))))
    outages, restarts = [], []
    for (t0, s0), (t1, s1) in zip(samples, samples[1:]):
        if s1 < s0:                                         # the monitor restarted (BusyBox ping exits on "Network unreachable")
            restarts.append({"from": t0, "to": t1, "seconds": max(0, t1 - t0)})
        elif s1 > s0 + 1:
            outages.append({"start": t0 + 1, "end": t1, "seconds": s1 - s0 - 1})
    stats = {"replies": len(samples), "lost": sum(o["seconds"] for o in outages), "monitor_gaps": restarts,
             "first": samples[0][0] if samples else None, "last": samples[-1][0] if samples else None}
    return outages, stats


def tcp_outages(lines) -> tuple[list[dict], dict]:
    """(outages, stats) of one TCP monitor: a run of FAIL samples is one outage, from the first FAIL to the next OK."""
    outages, ok, fail, start, last = [], 0, 0, None, None
    for line in lines:
        epoch, _, rest = str(line).partition(" ")
        if not epoch.isdigit() or rest not in ("OK", "FAIL"):
            continue
        now = int(epoch)
        last = now
        if rest == "FAIL":
            fail += 1
            start = now if start is None else start
        else:
            ok += 1
            if start is not None:
                outages.append({"start": start, "end": now, "seconds": now - start})
                start = None
    if start is not None:                                   # still failing at the end of the log: open-ended at the last sample
        outages.append({"start": start, "end": last, "seconds": last - start, "open": True})
    return outages, {"ok": ok, "fail": fail, "lost": sum(o["seconds"] for o in outages)}


def relation_of(flow: str) -> tuple[str, str]:
    """``h5-web-icmp4`` -> (``h5-web``, ``icmp4``); a segment of a restarted monitor (``h5-web-icmp6.retry3-exited``) is the same flow."""
    head, _, protocol = flow.split(".", 1)[0].rpartition("-")
    return head, protocol


def evaluate(monitors: dict[str, list[str]], *, outage_flows, windows, cumulative_limit_seconds: int | None = None) -> dict:
    """Judge monitor logs ({flow name: lines}).  ``outage_flows``: relations (``h5-web``) the windows authorize an outage for;
    every other relation is lossless.  -> the report (``SCHEMA``) with ``verdict`` PASS | FAIL and ``violations``."""
    windows = windows_from(windows) if windows and not isinstance(windows[0], Window) else list(windows or [])
    authorized = set(outage_flows or [])
    report = {"schema": SCHEMA, "windows": [w.__dict__ for w in windows], "flows": {}, "per_window": {}, "cumulative": {},
              "coverage": {}, "violations": []}
    for flow in sorted(monitors):
        relation, protocol = relation_of(flow)
        outages, stats = (tcp_outages if protocol.startswith("tcp") else icmp_outages)(monitors[flow])
        report["flows"][flow] = {**stats, "outages": outages, "authorized_outage": relation in authorized}
        report["coverage"].setdefault(relation, set()).add("tcp" if protocol.startswith("tcp") else "icmp")
        if relation not in authorized:
            if outages:
                report["violations"].append(f"LOSSLESS_FLOW_LOSS {flow} {stats['lost']}s")
            continue
        report["cumulative"][flow] = stats["lost"]
        if cumulative_limit_seconds is not None and stats["lost"] > cumulative_limit_seconds:
            report["violations"].append(f"OUTAGE_CUMULATIVE_LIMIT_EXCEEDED {flow} {stats['lost']}>{cumulative_limit_seconds}")
        for outage in outages:
            window = next((w for w in reversed(windows) if w.covers(outage["start"])), None)
            outage["window"] = window.name if window else None
            if window is None:
                report["violations"].append(f"OUTAGE_OUTSIDE_AUTHORIZED_WINDOW {flow} {outage['start']} {outage['seconds']}s")
                continue
            bucket = report["per_window"].setdefault(window.name, {"max_outage_seconds": window.max_outage_seconds, "flows": {}})
            bucket["flows"][flow] = bucket["flows"].get(flow, 0) + outage["seconds"]
    for name, bucket in sorted(report["per_window"].items()):
        for flow, seconds in sorted(bucket["flows"].items()):
            if seconds > bucket["max_outage_seconds"]:
                report["violations"].append(f"OUTAGE_WINDOW_CEILING_EXCEEDED {name} {flow} {seconds}>{bucket['max_outage_seconds']}")
    # a flow monitored in several segments (a restarted monitor): the time between one segment's last sample and the next one's
    # first is UNMEASURED for that flow -- reported per window it overlaps, never counted as loss or as continuity
    segments: dict[str, list[tuple[int, int, str]]] = {}
    for flow, stats in report["flows"].items():
        if stats.get("first") is not None:
            segments.setdefault(flow.split(".", 1)[0], []).append((stats["first"], stats["last"], flow))
    report["unmeasured"] = []
    for base, rows in sorted(segments.items()):
        rows.sort()
        for (_f0, last, before), (first, _l1, after) in zip(rows, rows[1:]):
            if first > last + 1:
                touched = [w.name for w in windows if w.start <= first and last <= w.end or w.covers(last) or w.covers(first)]
                report["unmeasured"].append({"flow": base, "from": last, "to": first, "seconds": first - last, "between": [before, after],
                                             "windows": touched})
    report["coverage"] = {relation: {"icmp": "MEASURED" if "icmp" in kinds else "UNMEASURED",
                                     "tcp": "MEASURED" if "tcp" in kinds else "UNMEASURED"}
                          for relation, kinds in sorted(report["coverage"].items())}
    report["tcp_unmeasured_relations"] = sorted(r for r, c in report["coverage"].items() if c["tcp"] == "UNMEASURED")
    report["verdict"] = "FAIL" if report["violations"] else "PASS"
    return report


def evaluate_directory(directory, *, outage_flows, windows, cumulative_limit_seconds: int | None = None) -> dict:
    """``evaluate`` over every ``*.log`` monitor in ``directory`` (file stem = flow name)."""
    monitors = {path.stem: path.read_text(errors="replace").splitlines() for path in sorted(Path(directory).glob("*.log"))}
    return evaluate(monitors, outage_flows=outage_flows, windows=windows, cumulative_limit_seconds=cumulative_limit_seconds)
