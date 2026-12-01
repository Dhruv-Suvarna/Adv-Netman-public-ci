#!/usr/bin/env python3
"""Poll the NMAS-admitted Lab 8 devices (R6/R7) through NMAS pinned SSH and publish real Influx samples.

Runs from systemd (nmas-demo-telemetry.service) in the deployment checkout with the website's own environment
(/etc/nmas/nmas-web.env) plus the Influx ingest credentials (/etc/nmas-gnmi/ingest.env); prints no secret.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

# The web runtime whose ``manage.py`` runs the collection: the checkout this file sits in, or NMAS_WEB_ROOT when the file is
# installed as a versioned runtime (/opt/nmas-lab-runtime, deploy/scripts/install_lab_runtime.sh) apart from the web checkout.
WEB = Path(os.environ.get("NMAS_WEB_ROOT", "").strip() or Path(__file__).resolve().parents[2] / "web")
PYTHON = sys.executable


def main() -> None:
    env = dict(os.environ)
    for key in ("INFLUXDB_ORG", "INFLUXDB_BUCKET", "INFLUXDB_TOKEN"):
        if not env.get(key):
            raise SystemExit(f"missing {key} (EnvironmentFile=/etc/nmas-gnmi/ingest.env)")
    env["NMAS_INFLUX_TOKEN"] = env["INFLUXDB_TOKEN"]
    shared = [PYTHON, "manage.py", "nmas_infrastructure"]
    destination = ["--url", "http://127.0.0.1:8086", "--org", env["INFLUXDB_ORG"], "--bucket", env["INFLUXDB_BUCKET"]]
    for action in ("collect-ssh", "push-grafana"):
        result = subprocess.run([*shared, action, *destination], cwd=WEB, env=env, capture_output=True, text=True, timeout=45, check=False)
        if result.returncode:
            raise SystemExit(f"{action}: EXIT_{result.returncode}")
        print(result.stdout.strip())


if __name__ == "__main__":
    main()
