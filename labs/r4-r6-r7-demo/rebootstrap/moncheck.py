#!/usr/bin/env python3
"""Traffic acceptance of a live R6/R7 window from the continuous monitors (``core.services.commissioning.traffic_acceptance``).

    moncheck.py --mon <CHG>/commission/mon --windows windows.json [--outage-flow h5-web ...] [--cumulative-limit N] [--out report.json]

``windows.json``: [{"name", "start", "end", "max_outage_seconds"}] -- one row per AUTHORIZED live scope window (epoch seconds),
each with its own ceiling.  Every relation not named by ``--outage-flow`` must be lossless.  Exit 0 = PASS, 1 = FAIL, 2 = usage.
Replaces the CHG-032 change-directory gate, which compared the cumulative loss of every window with one window's ceiling.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

WEB = Path(__file__).resolve().parents[3] / "web"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--mon", required=True, type=Path)
    parser.add_argument("--windows", required=True, type=Path)
    parser.add_argument("--outage-flow", action="append", default=None, help="relation with an authorized outage (default h5-web)")
    parser.add_argument("--cumulative-limit", type=int, default=None)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    sys.path.insert(0, str(WEB))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    from core.services.commissioning import traffic_acceptance  # pylint: disable=import-outside-toplevel  # pure module, no Django setup

    try:
        windows = json.loads(args.windows.read_text())
        report = traffic_acceptance.evaluate_directory(args.mon, outage_flows=args.outage_flow or ["h5-web"], windows=windows,
                                                       cumulative_limit_seconds=args.cumulative_limit)
    except (OSError, ValueError) as exc:
        print(f"moncheck: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(report, indent=1, sort_keys=True)
    if args.out:
        args.out.write_text(text + "\n")
    print(text)
    return 0 if report["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
