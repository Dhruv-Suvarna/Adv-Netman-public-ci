#!/usr/bin/env bash
# R4's two static routes towards H5's LAN (Lab 8 changes CHG-20261103-0003 / -0009, runtime only: never in R4's frr.conf).
# Both leave through eth4 -- the port R6's bootstrap isolation filters -- so the isolation correctly refuses the port while they
# exist (ISOLATION_PORT_SHARED "routes already leave through eth4").  They carry ONLY H5's return traffic, which the approved H5
# outage scope already covers; they are withdrawn inside that window (after R6's decommission) and restored after R7's admission.
#
#   r4_h5_routes.sh withdraw | restore | status
set -euo pipefail
R4=clab-srlceos01-R4
V4="ip route 10.254.10.0/24 10.254.90.2"
V6="ipv6 route 2001:db8:254:10::/64 2001:db8:254:90::2"
present() { docker exec "$R4" vtysh -c "show running-config" | grep -cxF -e "$V4" -e "$V6" || true; }
case "${1:-}" in
  withdraw) docker exec "$R4" vtysh -c "configure terminal" -c "no $V4" -c "no $V6" -c "end" >/dev/null
            [ "$(present)" = 0 ] || { echo "withdraw not complete" >&2; exit 4; }; echo "R4 H5 routes withdrawn";;
  restore)  docker exec "$R4" vtysh -c "configure terminal" -c "$V4" -c "$V6" -c "end" >/dev/null
            [ "$(present)" = 2 ] || { echo "restore not complete" >&2; exit 4; }; echo "R4 H5 routes restored";;
  status)   echo "R4 H5 routes present: $(present)/2";;
  *) sed -n '2,7p' "$0"; exit 2;;
esac
