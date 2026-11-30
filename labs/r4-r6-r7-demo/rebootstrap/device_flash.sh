#!/usr/bin/env bash
# Live cEOS factory reset and its OUT-OF-BAND recovery for the R4-R6-R7 demo (R6 / R7 are standalone cEOS containers whose flash
# is bind-mounted from the demo runtime).  Nothing here goes through NMAS: it is the console-equivalent recovery path that must
# exist before a live device is reset.
#
#   device_flash.sh archive <r6|r7> <archive.tar>   whole flash (startup-config, identity, keys) + the RUNNING configuration
#                                                   (./nmas-recovery-running-config) -> 0600 tar   (device untouched: a device
#                                                   whose running differs from startup is archived as it RUNS)
#   device_flash.sh wipe    <r6|r7>                 stop the device; remove every flash entry except ceos-config (hardware
#                                                   identity: serial + system MAC); the device stays STOPPED
#   device_flash.sh start   <r6|r7>                 boot from whatever the flash holds (factory default after wipe -> ZTP)
#   device_flash.sh stop    <r6|r7>
#   device_flash.sh restore <r6|r7> <archive.tar>   stop, wipe, unpack the archive, the archived RUNNING configuration as
#                                                   startup-config, boot: the device comes back as it ran when archived
#   device_flash.sh digest  <r6|r7>                 16-hex digests of running / startup config (non-comment lines) + equal?
#
# Overrides (fixture rehearsal of the same mechanism): NMAS_FLASH_CONTAINER_<NODE>, NMAS_FLASH_DIR_<NODE>.
set -euo pipefail
RUNTIME=/home/student/Scripts/nmas-demo-release/monitoring/runtime/r4-r6-r7-demo

node=${2:-}
case "$node" in r6|r7) ;; *) sed -n '2,16p' "$0"; exit 2;; esac
upper=${node^^}
cvar="NMAS_FLASH_CONTAINER_$upper"; fvar="NMAS_FLASH_DIR_$upper"
CONTAINER=${!cvar:-nmas-demo-$node}
FLASH=${!fvar:-$RUNTIME/$node-flash}

wipe() {
  docker stop -t 20 "$CONTAINER" >/dev/null
  [ -f "$FLASH/ceos-config" ] || { echo "REFUSED: $FLASH/ceos-config (hardware identity) missing" >&2; exit 3; }
  sudo -n find "$FLASH" -mindepth 1 -maxdepth 1 ! -name ceos-config -exec rm -rf {} +
}

digest() {
  local r s
  r=$(docker exec "$CONTAINER" Cli -p 15 -c "show running-config" | grep -v '^!' | grep -v '^> show' | sha256sum | cut -c1-16)
  s=$(docker exec "$CONTAINER" Cli -p 15 -c "show startup-config" | grep -v '^!' | grep -v '^> show' | sha256sum | cut -c1-16)
  echo "$upper running=$r startup=$s equal=$([ "$r" = "$s" ] && echo yes || echo no)"
}

case "$1" in
  archive)
    out=${3:?archive path}
    [ ! -e "$out" ] || { echo "REFUSED: $out exists (archives are never overwritten)" >&2; exit 3; }
    stage=$(mktemp -d); chmod 0700 "$stage"
    docker exec "$CONTAINER" Cli -p 15 -c "show running-config" > "$stage/nmas-recovery-running-config"
    grep -q '^hostname \|^end$' "$stage/nmas-recovery-running-config" || { rm -rf "$stage"; echo "REFUSED: running-config unreadable" >&2; exit 3; }
    sudo -n tar -C "$FLASH" -cpf "$out" .
    sudo -n chown "$(id -u):$(id -g)" "$out"; chmod 0600 "$out"
    tar -C "$stage" -rpf "$out" ./nmas-recovery-running-config; rm -rf "$stage"
    tar -tf "$out" | grep -x './startup-config' >/dev/null || { echo "REFUSED: archive has no startup-config" >&2; exit 3; }
    echo "$upper archived $(sha256sum "$out" | cut -c1-16) entries=$(tar -tf "$out" | wc -l)";;
  wipe) wipe; echo "$upper wiped (identity kept: ceos-config); container stopped";;
  start) docker start "$CONTAINER" >/dev/null; echo "$upper started";;
  stop) docker stop -t 20 "$CONTAINER" >/dev/null; echo "$upper stopped";;
  restore)
    archive=${3:?archive path}
    tar -tf "$archive" | grep -x './startup-config' >/dev/null || { echo "REFUSED: not a flash archive with a startup-config" >&2; exit 3; }
    wipe
    sudo -n tar -C "$FLASH" -xpf "$archive"
    if [ -f "$FLASH/nmas-recovery-running-config" ]; then
      sudo -n mv "$FLASH/startup-config" "$FLASH/startup-config.archived"
      sudo -n mv "$FLASH/nmas-recovery-running-config" "$FLASH/startup-config"
    fi
    docker start "$CONTAINER" >/dev/null
    echo "$upper restored from $(sha256sum "$archive" | cut -c1-16) and started";;
  digest) digest;;
  *) sed -n '2,16p' "$0"; exit 2;;
esac
