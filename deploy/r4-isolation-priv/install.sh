#!/usr/bin/env bash
# Install the NMAS isolation privilege wrapper into an FRR upstream container (production R4: clab-srlceos01-R4).
#   sudo install.sh <container> <backup-dir>
# Writes: /usr/local/sbin/nmas-isolation-priv (0755), /etc/nmas-isolation-priv/policy.json (0644, dir 0755),
#         /etc/sudoers.d/61-nmas-isolation-priv (0440, visudo-checked), /var/log/nmas-isolation-priv.log (0640) -- all root-owned.
# Verifies the grant (wrapper read works, direct nft / unapproved operations are refused); rolls back on any failure.
set -euo pipefail
container=${1:?container}; backup=${2:?backup dir}
here=$(cd "$(dirname "$0")" && pwd)
WRAP=/usr/local/sbin/nmas-isolation-priv POLDIR=/etc/nmas-isolation-priv SUDO=/etc/sudoers.d/61-nmas-isolation-priv
x() { docker exec "$container" "$@"; }
asnmas() { docker exec "$container" su -s /bin/sh nmas-automation -c "$1"; }
umask 077; mkdir -p "$backup"
x sh -c 'ls -la /etc/sudoers.d; sha256sum /etc/sudoers.d/* 2>/dev/null; ls -la /usr/local/sbin' > "$backup/pre-state.txt"
for f in "$WRAP" "$POLDIR/policy.json" "$SUDO"; do
  if x test -e "$f"; then echo "REFUSED: $f already exists (run uninstall.sh first)" >&2; exit 3; fi
done
rollback() { echo "install failed: rolling back" >&2; "$here/uninstall.sh" "$container" >&2 || true; }
trap rollback ERR
docker cp "$here/nmas_isolation_priv.py" "$container:/tmp/nmas-isolation-priv.new"
docker cp "$here/policy.json" "$container:/tmp/nmas-isolation-priv-policy.new"
docker cp "$here/61-nmas-isolation-priv.sudoers" "$container:/tmp/nmas-isolation-priv-sudoers.new"
x sh -c "set -e
  install -o root -g root -m 0755 /tmp/nmas-isolation-priv.new $WRAP
  install -d -o root -g root -m 0755 $POLDIR
  install -o root -g root -m 0644 /tmp/nmas-isolation-priv-policy.new $POLDIR/policy.json
  touch /var/log/nmas-isolation-priv.log; chown root:adm /var/log/nmas-isolation-priv.log; chmod 0640 /var/log/nmas-isolation-priv.log
  visudo -cf /tmp/nmas-isolation-priv-sudoers.new
  install -o root -g root -m 0440 /tmp/nmas-isolation-priv-sudoers.new $SUDO
  rm -f /tmp/nmas-isolation-priv.new /tmp/nmas-isolation-priv-policy.new /tmp/nmas-isolation-priv-sudoers.new
  visudo -c >/dev/null"
# verification (as the NMAS account): approved reads work; nft directly and unapproved operations are refused
asnmas "sudo -n -- $WRAP nft list ruleset >/dev/null" || { echo "wrapper read failed" >&2; false; }
asnmas "sudo -n -- $WRAP vtysh -c 'show running-config' >/dev/null" || { echo "wrapper vtysh show failed" >&2; false; }
if asnmas "sudo -n -- nft list ruleset >/dev/null 2>&1"; then echo "direct nft is granted" >&2; false; fi
rc=0; asnmas "sudo -n -- $WRAP nft flush ruleset >/dev/null 2>&1" || rc=$?
[ "$rc" = 126 ] || { echo "unapproved nft not refused (rc=$rc)" >&2; false; }
rc=0; asnmas "sudo -n -- $WRAP vtysh -c 'configure terminal' >/dev/null 2>&1" || rc=$?
[ "$rc" = 126 ] || { echo "unapproved vtysh not refused (rc=$rc)" >&2; false; }
trap - ERR
x sh -c "sha256sum $WRAP $POLDIR/policy.json $SUDO" > "$backup/installed.sha256"
echo "installed: $(cut -c1-16 "$backup/installed.sha256" | tr '\n' ' ')"
