#!/usr/bin/env bash
# Recoverable re-bootstrap -- disposable, isolated R4 -> R6 -> R7 fixture (the live demo chain's shape and addressing).
#
#   [prod alpine] eth1 10.254.94.10 ---- eth1 10.254.94.1 [R4: Ubuntu/FRR 8.4.4 + nftables 1.0.9 + ISC dhcrelay, R4's builds]
#   [prot alpine] eth1 10.254.93.10 ---- eth3 10.254.93.1     (prod <-> prot = the protected production flow R4 forwards)
#   [svc] mgmt0 192.168.200.100/24 ----- Vlan200 192.168.200.4/24 (bridge; NMAS's management attachment, R4's VLAN 200 SVI)
#         eth1  10.254.92.2/30 --------- eth5 10.254.92.1/30   (bootstrap service link; ISC dhcpd + NMAS harness run in svc)
#                                        eth4 10.254.90.1/29   PRODUCTION link to R6 (the relay's giaddr)
#                                             10.254.98.1/29   the SEPARATE bootstrap subnet's gateway (never production)
#                                        eth4.251 -> VRF MGMT (table 251) 10.254.251.1/30; table 251: 10.254.251.4/30 via
#                                             10.254.251.2, 192.168.200.100 dev Vlan200; rule 900 from 192.168.200.100
#                                             to 10.254.251.0/29 iif Vlan200 lookup 251
#                                        dhcrelay -4 -a -m discard -id eth4 -iu eth5 10.254.92.2
#   [R6 cEOS] Ethernet1 ==== R4 eth4;  Ethernet2 ==== R7 Ethernet1
#   [R7 cEOS] Ethernet3 ==== [h5 alpine] 10.254.10.10/24 (R7's LAN host)
#
# cEOS devices live in holder namespaces ("<P>-r6-ns", "<P>-r7-ns"), so `reset` (a factory reset: the container and its flash are
# replaced, the hardware identity in ceos-config is kept) never touches a link.  Every container uses Docker's "none" network:
# no Containerlab management bridge, no docker0, no route to the production lab or the host.  Container names start with
# "nmasrb-" (never "clab-").  Keys are generated into runtime/ (git-ignored) and destroyed by `down`.
#
# Usage: fixture.sh up | down | status | svc-pid | boot <r6|r7> | reset <r6|r7> | cli <r6|r7> <command> | hostkey <r6|r7>
#        | wipe <r6|r7> | x <node> <argv...> | sh <node> '<shell>' | ns <node> <argv...> | r4-mgmt-rule <present|absent>
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUNTIME="${NMAS_RB_FX_RUNTIME:-$HERE/runtime}"
FRR_IMAGE="${NMAS_RB_FX_FRR_IMAGE:-nmas-frr-iso-fx:2}"
CEOS_IMAGE="${NMAS_RB_FX_CEOS_IMAGE:-ceos:4.36.2F}"
SVC_IMAGE="${NMAS_RB_FX_SVC_IMAGE:-nmas-ztp-svc:p3}"
P="nmasrb"
CEOS_ENV=(-e CEOS=1 -e EOS_PLATFORM=ceoslab -e container=docker -e INTFTYPE=eth -e ETBA=1
          -e SKIP_ZEROTOUCH_BARRIER_IN_SYSTEMDCHECK=1 -e MAPETH0=0)
CEOS_INIT=(/sbin/init systemd.setenv=INTFTYPE=eth systemd.setenv=ETBA=1 systemd.setenv=SKIP_ZEROTOUCH_BARRIER_IN_SYSTEMDCHECK=1
           systemd.setenv=CEOS=1 systemd.setenv=EOS_PLATFORM=ceoslab systemd.setenv=container=docker systemd.setenv=MAPETH0=0)
R6_SERIAL=RBFXR6SERIAL; R6_MAC=02:5a:78:00:00:06
R7_SERIAL=RBFXR7SERIAL; R7_MAC=02:5a:78:00:00:07

pid_of() { docker inspect -f '{{.State.Pid}}' "$1"; }
ns() { local pid; pid=$(pid_of "$1"); shift; sudo -n nsenter -t "$pid" -n "$@"; }
x() { local n=$1; shift; docker exec "$P-$n" "$@"; }
xsh() { docker exec "$P-$1" sh -c "$2"; }

veth() {  # veth <containerA> <ifA> <containerB> <ifB>
  local a b ta="r${RANDOM}a" tb="r${RANDOM}b"; a=$(pid_of "$1"); b=$(pid_of "$3")
  sudo -n ip link add "$ta" type veth peer name "$tb"
  sudo -n ip link set "$ta" netns "$a"; sudo -n ip link set "$tb" netns "$b"
  sudo -n nsenter -t "$a" -n ip link set "$ta" name "$2"; sudo -n nsenter -t "$b" -n ip link set "$tb" name "$4"
  sudo -n nsenter -t "$a" -n ip link set "$2" up; sudo -n nsenter -t "$b" -n ip link set "$4" up
  # software forwarding (cEOS ETBA, packet-socket DHCP): never leave partial checksums on the wire
  sudo -n nsenter -t "$a" -n ethtool -K "$2" tx off rx off >/dev/null 2>&1 || true
  sudo -n nsenter -t "$b" -n ethtool -K "$4" tx off rx off >/dev/null 2>&1 || true
}

holder() { docker run -d --name "$1" --label nmas-fixture=$P --network none --restart unless-stopped alpine:latest sleep infinity >/dev/null; }

ceos_start() {  # ceos_start <r6|r7>: boot the device from whatever its flash holds (factory default after `reset`)
  local serial mac
  case "$1" in r6) serial=$R6_SERIAL; mac=$R6_MAC;; r7) serial=$R7_SERIAL; mac=$R7_MAC;; *) echo "r6|r7" >&2; exit 2;; esac
  mkdir -p "$RUNTIME/$1-flash"
  printf 'SERIALNUMBER=%s\nSYSTEMMACADDR=%s\n' "$serial" "$mac" > "$RUNTIME/$1-flash/ceos-config"
  docker run -d --name "$P-$1" --label nmas-fixture=$P --privileged --network "container:$P-$1-ns" --restart unless-stopped \
    "${CEOS_ENV[@]}" -v "$RUNTIME/$1-flash:/mnt/flash" "$CEOS_IMAGE" "${CEOS_INIT[@]}" >/dev/null
  echo "$P-$1 booted (serial $serial, mac $mac)"
}

reset_device() {  # reset <r6|r7>: FACTORY RESET -- the running device and every byte of its flash except its hardware identity
  docker rm -f "$P-$1" >/dev/null 2>&1 || true
  sudo -n rm -rf "$RUNTIME/$1-flash"
  ceos_start "$1"
}

frr_conf() { docker exec -i "$P-$1" sh -c 'cat > /etc/frr/frr.conf; chown frr:frr /etc/frr/frr.conf'; }

up() {
  mkdir -p "$RUNTIME/keys" "$RUNTIME/dhcp"
  [ -f "$RUNTIME/keys/nmas-svc" ] || ssh-keygen -q -t ed25519 -N '' -C "nmas-svc@nmasrb" -f "$RUNTIME/keys/nmas-svc"
  docker run -d --name "$P-r4" --hostname R4 --label nmas-fixture=$P --network none --privileged --init \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.disable_ipv6=0 --entrypoint sleep "$FRR_IMAGE" infinity >/dev/null
  docker run -d --name "$P-svc" --label nmas-fixture=$P --network none --restart unless-stopped -v "$RUNTIME/dhcp:/srv/dhcp" "$SVC_IMAGE" >/dev/null
  for n in r6-ns r7-ns prod prot h5; do holder "$P-$n"; done
  veth "$P-r4" eth4 "$P-r6-ns" eth1
  veth "$P-r4" eth5 "$P-svc" eth1
  veth "$P-r4" eth6 "$P-svc" mgmt0
  veth "$P-r4" eth1 "$P-prod" eth1
  veth "$P-r4" eth3 "$P-prot" eth1
  veth "$P-r6-ns" eth2 "$P-r7-ns" eth1
  veth "$P-r7-ns" eth3 "$P-h5" eth1
  # R4: production addressing, the separate bootstrap gateway, VLAN 200 SVI, and the management VRF on eth4.251 (as live)
  xsh r4 'ip link add Vlan200 type bridge && ip link set eth6 master Vlan200 && ip link set Vlan200 up &&
          ip addr add 192.168.200.4/24 dev Vlan200 &&
          ip addr add 10.254.94.1/24 dev eth1 && ip addr add 10.254.93.1/24 dev eth3 && ip addr add 10.254.92.1/30 dev eth5 &&
          ip addr add 10.254.90.1/29 dev eth4 && ip addr add 10.254.98.1/29 dev eth4 && ip addr add 10.254.255.4/32 dev lo &&
          ip link add MGMT type vrf table 251 && ip link set MGMT up &&
          ip link add link eth4 name eth4.251 type vlan id 251 && ip link set eth4.251 master MGMT && ip link set eth4.251 up &&
          ip addr add 10.254.251.1/30 dev eth4.251 &&
          ip route add 10.254.251.4/30 via 10.254.251.2 dev eth4.251 table 251 onlink &&
          ip route add 192.168.200.100/32 dev Vlan200 table 251 &&
          ip rule add pref 900 from 192.168.200.100 to 10.254.251.0/29 iif Vlan200 lookup 251'
  frr_conf r4 <<'CFG'
frr version 8.4.4
frr defaults traditional
hostname R4
service integrated-vtysh-config
interface eth1
 ip ospf area 0.0.0.0
 ip ospf passive
exit
interface eth3
 ip ospf area 0.0.0.0
 ip ospf passive
exit
interface eth4
 ip ospf area 0.0.0.10
exit
interface eth5
 ip ospf area 0.0.0.0
 ip ospf passive
exit
interface lo
 ip ospf area 0.0.0.0
exit
router ospf
 ospf router-id 10.254.255.4
exit
CFG
  xsh r4 'mkdir -p /var/run/frr && chown frr:frr /var/run/frr && /usr/lib/frr/zebra -d -F traditional -A 127.0.0.1 -s 90000000 &&
          /usr/lib/frr/ospfd -d -F traditional -A 127.0.0.1 && /usr/lib/frr/staticd -d -F traditional -A 127.0.0.1 && sleep 2 && vtysh -b >/dev/null'
  # R4's NMAS service account (key-only; may run exactly nft and vtysh as root), host key pinned by the harness
  docker exec -i "$P-r4" sh -c 'useradd -m -s /bin/bash nmas-svc && passwd -l nmas-svc >/dev/null && mkdir -p /home/nmas-svc/.ssh &&
    cat > /home/nmas-svc/.ssh/authorized_keys && chmod 700 /home/nmas-svc/.ssh && chmod 600 /home/nmas-svc/.ssh/authorized_keys &&
    chown -R nmas-svc:nmas-svc /home/nmas-svc/.ssh' < "$RUNTIME/keys/nmas-svc.pub"
  xsh r4 'printf "%s\n" "nmas-svc ALL=(root) NOPASSWD: /usr/sbin/nft, /usr/bin/vtysh" > /etc/sudoers.d/nmas-svc && chmod 440 /etc/sudoers.d/nmas-svc &&
          visudo -cq -f /etc/sudoers.d/nmas-svc &&
          printf "%s\n" "PasswordAuthentication no" "KbdInteractiveAuthentication no" "PermitRootLogin no" "AllowUsers nmas-svc" \
            > /etc/ssh/sshd_config.d/nmas.conf && mkdir -p /run/sshd && ssh-keygen -A >/dev/null && /usr/sbin/sshd'
  x r4 cat /etc/ssh/ssh_host_ed25519_key.pub > "$RUNTIME/keys/r4_host_ed25519.pub"
  xsh r4 'nohup dhcrelay -4 -d -a -m discard -id eth4 -iu eth5 10.254.92.2 >/tmp/dhcrelay.log 2>&1 &'
  # svc: the NMAS host's two attachments -- the bootstrap service link and the VLAN 200 management attachment
  ns "$P-svc" ip addr add 10.254.92.2/30 dev eth1
  ns "$P-svc" ip route add 10.254.0.0/16 via 10.254.92.1
  ns "$P-svc" ip addr add 192.168.200.100/24 dev mgmt0
  ns "$P-svc" ip route add 10.254.251.0/29 via 192.168.200.4 dev mgmt0
  ns "$P-prod" ip addr add 10.254.94.10/24 dev eth1; ns "$P-prod" ip route add default via 10.254.94.1
  ns "$P-prot" ip addr add 10.254.93.10/24 dev eth1; ns "$P-prot" ip route add default via 10.254.93.1
  ns "$P-h5" ip addr add 10.254.10.10/24 dev eth1; ns "$P-h5" ip route add default via 10.254.10.1
  echo "fixture up: $P-r4 (FRR), $P-svc, holders for r6/r7; boot the devices with 'boot r6' / 'boot r7'"
}

down() {
  for c in r6 r7 r4 svc r6-ns r7-ns prod prot h5; do
    if docker inspect "$P-$c" >/dev/null 2>&1; then
      [ "$(docker inspect -f '{{index .Config.Labels "nmas-fixture"}}' "$P-$c")" = "$P" ] || { echo "$P-$c is not a fixture container"; exit 1; }
      docker rm -f "$P-$c" >/dev/null && echo "removed $P-$c"
    fi
  done
  sudo -n rm -rf "$RUNTIME"
}

status() { docker ps -a --filter "label=nmas-fixture=$P" --format '{{.Names}} {{.Status}} {{.Networks}}'; }

# out-of-band console stand-in (observation, the host-key confirmation, the hostile-actor role); NMAS never uses it
cli() { docker exec "$P-$1" Cli -A -p 15 -c "$2"; }
hostkey() { docker exec "$P-$1" Cli -A -p 15 -c "show management ssh hostkey ed25519 public" | awk '/ssh-ed25519/ {print $1" "$2}'; }

r4_mgmt_rule() {  # the injected management-path failure: R4's policy rule steering NMAS into VRF MGMT removed / restored
  case $1 in
    absent) xsh r4 'ip rule del pref 900 2>/dev/null || true';;
    present) xsh r4 'ip rule show pref 900 | grep -q lookup || ip rule add pref 900 from 192.168.200.100 to 10.254.251.0/29 iif Vlan200 lookup 251';;
  esac
}

wipe_device() {  # wipe <r6|r7>: FACTORY RESET without booting (the ZTP stage boots it): container and flash, identity kept
  docker rm -f "$P-$1" >/dev/null 2>&1 || true
  sudo -n rm -rf "$RUNTIME/$1-flash"
}

case "${1:-}" in
  up) up;; down) down;; status) status;;
  svc-pid) pid_of "$P-svc";;
  boot) ceos_start "$2";; reset) reset_device "$2";;
  cli) cli "$2" "$3";; hostkey) hostkey "$2";;
  x) shift; x "$@";; sh) xsh "$2" "$3";;
  ns) shift; n=$1; shift; ns "$P-$n" "$@";;
  r4-mgmt-rule) r4_mgmt_rule "$2";; wipe) wipe_device "$2";;
  *) sed -n '2,25p' "$0"; exit 2;;
esac
