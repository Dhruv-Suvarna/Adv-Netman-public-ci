"""Settings for the separate R4/R6/R7 demonstration instance only.

The database remains the demo checkout's SQLite file. DHCP commands address
only the isolated service container, never the host's existing DHCP service.
"""

import os
from pathlib import Path

from .settings import *  # noqa: F401,F403 - start with the ordinary NMAS configuration  # pylint: disable=wildcard-import,unused-wildcard-import

# The Lab 8 runtime directory (ZTP enrollment store, DHCP, declared end hosts, and the R6/R7 flash the containers bind-mount).
# NMAS_DEMO_RUNTIME lets the production checkout use the one directory the running containers already depend on.
DEMO_RUNTIME = Path(os.environ.get("NMAS_DEMO_RUNTIME", "").strip()
                    or Path(__file__).resolve().parents[2] / "monitoring" / "runtime" / "r4-r6-r7-demo")
NMAS_ZTP_PROVIDER_ROOTS = [DEMO_RUNTIME]
NMAS_ZTP_ENROLLMENT_STORE = str(DEMO_RUNTIME / "enrollment-store.json")
NMAS_AUTOMATION_ACTORS = ("nmas-demo-operator",)
NMAS_ZTP_DHCP_COMMANDS = {
    "ISC_DHCP": {
        "validate": ["docker", "exec", "nmas-demo-svc", "dhcpd", "-t", "-cf", "/srv/dhcp/{name}"],
        "status": ["docker", "exec", "nmas-demo-svc", "pgrep", "-x", "dhcpd"],
    }
}
