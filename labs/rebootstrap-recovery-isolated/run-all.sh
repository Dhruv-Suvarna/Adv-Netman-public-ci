#!/usr/bin/env bash
# Rebuild the fixture from nothing and run every stage in order (one log per stage under runtime/logs/); stops at the first failure.
# Usage: run-all.sh [first-stage]      (resume from a stage without rebuilding)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STAGES=(prepare onboard-r6 onboard-r7 decommission-r7 decommission-r6 reset rebootstrap-r6 rebootstrap-r7 report)
if [ -z "${1:-}" ]; then
  "$HERE/fixture.sh" down || true
  "$HERE/fixture.sh" up
  "$HERE/run-harness.sh" migrate >/dev/null
  start=0
else
  for i in "${!STAGES[@]}"; do [ "${STAGES[$i]}" = "$1" ] && start=$i; done
fi
mkdir -p "$HERE/runtime/logs"
for stage in "${STAGES[@]:$start}"; do
  echo "$(date -u +%FT%TZ) START $stage"
  if "$HERE/run-harness.sh" "$stage" > "$HERE/runtime/logs/$stage.log" 2>&1; then
    echo "$(date -u +%FT%TZ) PASS $stage"
  else
    echo "$(date -u +%FT%TZ) FAIL $stage: $(grep -E 'Error|assert' "$HERE/runtime/logs/$stage.log" | tail -1 | cut -c1-400)"; exit 1
  fi
done
echo "$(date -u +%FT%TZ) ALL STAGES PASSED"
