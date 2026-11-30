"""Django settings for the disposable recoverable re-bootstrap fixture run (``run-harness.sh``).  Never used by a deployment.

The NMAS database, the ZTP enrollment-key store, the device-secret store and the DHCP provider root live in this fixture's
git-ignored ``runtime/``; the DHCP validate / status commands run inside the fixture's own service container.  Nothing points
at the production database, NetBox, DHCP or any production device.
"""

from pathlib import Path

from config.settings import *  # pylint: disable=wildcard-import,unused-wildcard-import  # noqa: F401,F403 - the ordinary settings, then the fixture overrides below

RUNTIME = Path(__file__).resolve().parent / "runtime"
SVC_CONTAINER = "nmasrb-svc"

DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": RUNTIME / "nmas-fixture.sqlite3"}}
NMAS_ZTP_PROVIDER_ROOTS = [RUNTIME]
NMAS_ZTP_ENROLLMENT_STORE = str(RUNTIME / "enrollment-store.json")
NMAS_ZTP_DHCP_COMMANDS = {"ISC_DHCP": {"validate": ["docker", "exec", SVC_CONTAINER, "dhcpd", "-t", "-cf", "/srv/dhcp/{name}"],
                                       "status": ["docker", "exec", SVC_CONTAINER, "pgrep", "-x", "dhcpd"]}}
# SUBSTITUTION (recorded in the evidence README): the external GitHub "Configuration Validation" gate is off for the fixture (no
# token; a fixture candidate is never dispatched to the project's CI).  Every in-NMAS gate still applies.
NMAS_CONFIGURATION_VALIDATION_ENABLED = False
