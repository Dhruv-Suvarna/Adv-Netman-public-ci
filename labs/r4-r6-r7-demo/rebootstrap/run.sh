#!/usr/bin/env bash
# Run web/core/tests/live_r6r7_rebootstrap.py stages inside PRODUCTION NMAS (production checkout, production environment file; values never printed).
#   NMAS_LIVE_CHG=<change dir> run.sh <stage> [<stage> ...]
set -euo pipefail
: "${NMAS_LIVE_CHG:?set NMAS_LIVE_CHG to the change directory}"
DRIVER=$(cd "$(dirname "$0")/../../.." && pwd)/web/core/tests/live_r6r7_rebootstrap.py
cd /home/student/Scripts/clab_dualstack_lab-deploy/web
exec env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME=/home/student NMAS_LIVE_CHG="$NMAS_LIVE_CHG" NMAS_LIVE_STAGES="$*" DRIVER="$DRIVER" \
  bash -c 'set -a; . /etc/nmas/nmas-web.env; set +a; exec /home/student/Scripts/.venv/bin/python manage.py shell -c "import runpy, os; runpy.run_path(os.environ[\"DRIVER\"], run_name=\"__main__\")"'
