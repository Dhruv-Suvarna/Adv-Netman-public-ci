#!/usr/bin/env bash
# Roll back install.sh: remove the sudoers grant first (privilege gone), then the wrapper and its policy.  The audit log is kept.
#   sudo uninstall.sh <container>
set -euo pipefail
container=${1:?container}
docker exec "$container" sh -c 'set -e
  rm -f /etc/sudoers.d/61-nmas-isolation-priv
  visudo -c >/dev/null
  rm -f /usr/local/sbin/nmas-isolation-priv /etc/nmas-isolation-priv/policy.json
  rmdir /etc/nmas-isolation-priv 2>/dev/null || true
  rm -f /tmp/nmas-isolation-priv.new /tmp/nmas-isolation-priv-policy.new /tmp/nmas-isolation-priv-sudoers.new'
echo "uninstalled from $container (audit log /var/log/nmas-isolation-priv.log kept)"
