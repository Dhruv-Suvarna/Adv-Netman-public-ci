#!/usr/bin/env bash
# Run the recoverable re-bootstrap harness (web/core/tests/live_rebootstrap_recovery_fixture.py) INSIDE the network namespace
# of the fixture's NMAS service host (nmasrb-svc: 10.254.92.2 on the bootstrap service link, 192.168.200.100 on its VLAN 200
# management attachment mgmt0), with the fixture settings.  A private mount namespace remounts sysfs so /sys/class/net shows
# the namespace's own interfaces (the NMAS attachment observation reads it); nothing on the host is mounted, routed or changed.
#
# Usage: run-harness.sh migrate | <stage> [<stage> ...]     (stages: see the harness module docstring)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
PY="${NMAS_PYTHON:-/home/student/Scripts/.venv-ci/bin/python}"
EVIDENCE="${NMAS_RB_LIVE_EVIDENCE:-$HERE/runtime/evidence}"
cd "$REPO/web"
if [ "${1:-}" = "migrate" ]; then
  exec env DJANGO_DEBUG=1 PYTHONPATH="$HERE" DJANGO_SETTINGS_MODULE=settings_fixture "$PY" manage.py migrate --noinput
fi
PID="$("$HERE/fixture.sh" svc-pid)"
exec sudo -n nsenter -t "$PID" -n unshare --mount --propagation private sh -c \
  'mount -t sysfs nmasrb-sysfs /sys && exec sudo -n -u "$0" env HOME="$1" PATH="$2" DJANGO_DEBUG=1 PYTHONPATH="$3" DJANGO_SETTINGS_MODULE=settings_fixture NMAS_RB_LIVE_EVIDENCE="$4" NMAS_RB_LIVE_STAGES="$5" "$6" manage.py shell -c "from core.tests.live_rebootstrap_recovery_fixture import main; main()"' \
  "$(id -un)" "$HOME" "$PATH" "$HERE" "$EVIDENCE" "$*" "$PY"
