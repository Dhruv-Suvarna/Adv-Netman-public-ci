#!/usr/bin/env bash
# Runtime plumbing for a live native (re)bootstrap in the R4-R6-R7 demo.  A device in its bootstrap configuration routes ONLY the
# NMAS bootstrap-service prefix (10.254.92.0/30), so NMAS's bootstrap-phase SSH must originate from the service address: the host
# DNATs its own (uid 1001) SSH to the device's reserved address onto a TCP byte proxy in the ZTP service namespace (nmas-demo-svc),
# which connects from 10.254.92.2.  SSH authentication and host-key pinning stay end to end inside NMAS.
#
#   bootstrap_transport.sh up      <address> <proxy-port> <bootstrap-prefix>
#                                  service-namespace route to the bootstrap subnet via R4 (10.254.92.1), host nft DNAT (table
#                                  ip nmas_demo_mgmt, uid 1001 only), proxy in the service namespace, and (when the host has none)
#                                  a host /32 route to <address> via R4's management address with source $NMAS: the DNAT happens
#                                  after source selection, and the proxy accepts only $NMAS (without it the host's default route
#                                  picks another source and the SYN is never answered)
#   bootstrap_transport.sh route   <bootstrap-prefix>       only the service-namespace route `up` adds (the isolation's PERMIT flow
#                                                           to the bootstrap service is verified before `up`: replies need it)
#   bootstrap_transport.sh down    <address> <proxy-port>   the DNAT rule, the proxy and the /32 route `up` added (the subnet route
#                                                           stays: the network's; a pre-existing host route is never removed)
#   bootstrap_transport.sh serve   <network> <logfile>      PRODUCTION `nmas_ztp serve` on the service address (stops the legacy
#                                                           demo-checkout serve on the same port first; it serves no prod session)
#   bootstrap_transport.sh unserve                          stop the production serve started by `serve`
#   bootstrap_transport.sh status
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
PROXY=$HERE/../ssh_proxy.py
SERVICE=10.254.92.2
NMAS=192.168.200.100
R4_SVC=10.254.92.1
R4_MGMT=192.168.200.4
PROD=/home/student/Scripts/clab_dualstack_lab-deploy/web
STATE=/home/student/Scripts/nmas-demo-release/monitoring/runtime/r4-r6-r7-demo/rebootstrap
mkdir -p "$STATE"
SVC=$(docker inspect -f '{{.State.Pid}}' nmas-demo-svc)

proxy_pids() { pgrep -f "ssh_proxy.py --listen $SERVICE --port $1 --target $2 " || true; }

case "${1:-}" in
  up)
    addr=${2:?address}; port=${3:?port}; prefix=${4:?bootstrap prefix}
    sudo -n nsenter -t "$SVC" -n ip route replace "$prefix" via "$R4_SVC" dev nmas-ztp0
    sudo -n nft list table ip nmas_demo_mgmt >/dev/null 2>&1 || sudo -n nft -f - <<EOF
table ip nmas_demo_mgmt {
  chain output { type nat hook output priority dstnat; policy accept; }
}
EOF
    sudo -n nft list chain ip nmas_demo_mgmt output | grep "ip daddr $addr tcp dport 22 " >/dev/null || \
      sudo -n nft add rule ip nmas_demo_mgmt output ip daddr "$addr" tcp dport 22 meta skuid 1001 dnat to "$SERVICE:$port"
    if [ -z "$(proxy_pids "$port" "$addr")" ]; then
      sudo -n nsenter -t "$SVC" -n --setuid 1001 --setgid 1001 env HOME=/home/student setsid nohup /usr/bin/python3 "$PROXY" \
        --listen "$SERVICE" --port "$port" --target "$addr" --allow-source "$NMAS" > "$STATE/proxy-$addr.log" 2>&1 < /dev/null &
      sleep 1
    fi
    [ -n "$(proxy_pids "$port" "$addr")" ] || { echo "proxy did not start" >&2; exit 4; }
    if [ -z "$(ip route show exact "$addr/32")" ]; then
      sudo -n ip route replace "$addr/32" via "$R4_MGMT" dev nmas-mgmt src "$NMAS"
      touch "$STATE/route-$addr.added"
    fi
    ip route get "$addr" | grep "src $NMAS " >/dev/null || { echo "host route to $addr does not use source $NMAS" >&2; exit 4; }
    echo "transport up: $addr:22 -> $SERVICE:$port -> $addr:22";;
  route)
    prefix=${2:?bootstrap prefix}
    sudo -n nsenter -t "$SVC" -n ip route replace "$prefix" via "$R4_SVC" dev nmas-ztp0
    echo "service route: $prefix via $R4_SVC";;
  down)
    addr=${2:?address}; port=${3:?port}
    for pid in $(proxy_pids "$port" "$addr"); do sudo -n kill "$pid" 2>/dev/null || true; done
    for handle in $(sudo -n nft -a list chain ip nmas_demo_mgmt output 2>/dev/null | awk -v a="$addr" '$0 ~ "ip daddr "a" tcp dport 22 " {print $NF}'); do
      sudo -n nft delete rule ip nmas_demo_mgmt output handle "$handle"
    done
    if [ -f "$STATE/route-$addr.added" ]; then
      sudo -n ip route del "$addr/32" via "$R4_MGMT" dev nmas-mgmt 2>/dev/null || true
      rm -f "$STATE/route-$addr.added"
    fi
    echo "transport down: $addr";;
  serve)
    network=${2:?network}; log=${3:?logfile}
    # only the listener on THIS service address (Lab 9's bootstrap service 10.254.84.2 shares the namespace)
    for pid in $(sudo -n nsenter -t "$SVC" -n ss -ltnpH "src $SERVICE:8080" | grep -o 'pid=[0-9]*' | cut -d= -f2); do
      echo "stopping the serve on $SERVICE:8080 (pid $pid, cwd $(sudo -n readlink /proc/$pid/cwd))"
      sudo -n kill "$pid"
    done
    sleep 2
    sudo -n bash -c 'set -a; . /etc/nmas/nmas-web.env; set +a; cd "$1"; exec setsid nohup nsenter -t "$2" -n --setuid 1001 --setgid 1001 env HOME=/home/student /home/student/Scripts/.venv/bin/python manage.py nmas_ztp serve --network "$3" --no-tftp > "$4" 2>&1 < /dev/null &' _ "$PROD" "$SVC" "$network" "$log"
    sleep 4
    sudo -n nsenter -t "$SVC" -n ss -ltnpH "src $SERVICE:8080" | grep python >/dev/null || { echo "serve did not start (see $log)" >&2; exit 4; }
    echo "production serve for $network on $SERVICE:8080";;
  unserve)
    for pid in $(pgrep -f "manage.py nmas_ztp serve --network" || true); do
      [ "$(sudo -n readlink /proc/$pid/cwd)" = "$PROD" ] && sudo -n kill "$pid" && echo "stopped production serve pid $pid"
    done;;
  status)
    sudo -n nft list chain ip nmas_demo_mgmt output 2>/dev/null | grep dnat || true
    pgrep -af "ssh_proxy.py --listen $SERVICE" || true
    sudo -n nsenter -t "$SVC" -n ss -ltnpH "src $SERVICE:8080" || true;;
  *) sed -n '2,16p' "$0"; exit 2;;
esac
