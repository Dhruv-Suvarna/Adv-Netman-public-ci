#!/usr/bin/env bash
# Install a versioned, content-addressed Lab 8 host runtime and point its two units at it (no backup or worktree paths).
#
#   sudo deploy/scripts/install_lab_runtime.sh --ref <commit> --web-root <deploy>/web                 # install + activate
#   sudo deploy/scripts/install_lab_runtime.sh --rollback                                            # re-activate the previous release
#   deploy/scripts/install_lab_runtime.sh --ref <commit> --web-root <dir> --render-only <dir>        # no root, installs nothing
#
# The release is `git archive <commit>` of exactly RUNTIME_FILES, unpacked read-only to $ROOT/releases/<commit>/ with a
# MANIFEST.json of sha256 digests; `current` is flipped atomically and `previous` remembers the release it replaced (rollback).
# Drop-ins repoint nmas-mgmt-vrf-ensure.service and nmas-demo-telemetry.service (ExecStart); their timers keep firing them, so
# nothing is restarted: the next tick runs the new path.  The Management VRF behaviour is unchanged (same script, same flag file).
# nmas-lab-hosts-ensure.{service,timer} (installed + timer enabled) keep the Lab 8/9 end hosts H5/H1-1/H6 attached across restarts.
set -euo pipefail
shopt -s inherit_errexit

ROOT="/opt/nmas-lab-runtime"
REF=""
WEB_ROOT=""
VENV="/home/student/Scripts/.venv"
RENDER_ONLY=""
ROLLBACK=""
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
RUNTIME_FILES=(labs/r4-r6-r7-demo/management_vrf.py labs/r4-r6-r7-demo/mgmt_vrf_ensure.py labs/r4-r6-r7-demo/collect_lab8_telemetry.py
               labs/lab-hosts/lab_hosts_ensure.py labs/lab-hosts/hosts.json)
ENSURE_DROPIN="nmas-mgmt-vrf-ensure.service.d/zz-lab-runtime.conf"
TELEMETRY_DROPIN="nmas-demo-telemetry.service.d/zz-lab-runtime.conf"
HOSTS_UNITS=(nmas-lab-hosts-ensure.service nmas-lab-hosts-ensure.timer)   # Lab 8/9 end hosts survive restarts   # sorts after production.conf, so its ExecStart wins

usage() { sed -n '2,11p' "$0"; exit 2; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --ref) REF="$2"; shift 2 ;;
    --web-root) WEB_ROOT="$2"; shift 2 ;;
    --venv) VENV="$2"; shift 2 ;;
    --root) ROOT="$2"; shift 2 ;;
    --render-only) RENDER_ONLY="$2"; shift 2 ;;
    --rollback) ROLLBACK=1; shift ;;
    -h|--help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

render_dropins() {  # render_dropins <current-link> <dest-dir>
  mkdir -p "$2/nmas-mgmt-vrf-ensure.service.d" "$2/nmas-demo-telemetry.service.d"
  printf '[Service]\nExecStart=\nExecStart=/usr/bin/python3 %s/labs/r4-r6-r7-demo/mgmt_vrf_ensure.py\n' "$1" > "$2/$ENSURE_DROPIN"
  printf '[Service]\nEnvironment=NMAS_WEB_ROOT=%s\nExecStart=\nExecStart=%s/bin/python %s/labs/r4-r6-r7-demo/collect_lab8_telemetry.py\n' \
    "$WEB_ROOT" "$VENV" "$1" > "$2/$TELEMETRY_DROPIN"
  cat > "$2/nmas-lab-hosts-ensure.service" <<UNIT
[Unit]
Description=NMAS Lab 8/9 end hosts (H5, H1-1, H6): holder namespace, link and addressing (idempotent)
After=docker.service
ConditionPathExists=!/etc/nmas/lab-hosts-ensure.disabled
ConditionPathExists=$1/labs/lab-hosts/lab_hosts_ensure.py
[Service]
Type=oneshot
User=student
Group=student
ExecStart=/usr/bin/python3 $1/labs/lab-hosts/lab_hosts_ensure.py
TimeoutStartSec=600
UNIT
  cat > "$2/nmas-lab-hosts-ensure.timer" <<UNIT
[Unit]
Description=NMAS Lab 8/9 end-host re-convergence
[Timer]
OnBootSec=120s
OnUnitInactiveSec=60s
AccuracySec=10s
[Install]
WantedBy=timers.target
UNIT
}

# seal <release>: read-only for everyone, readable and traversable by the units' non-root users.  mktemp -d creates 0700, so
# removing write bits alone left the release root 0500 and both units failed with "Permission denied" (CHG-034).
seal() {
  find "$1" -type d -exec chmod 0555 {} +
  find "$1" -type f -exec chmod a+r,a-w {} +
}

stage_release() {  # stage_release <releases-dir> -> prints the release dir
  local commit dest tmp
  commit="$(git -C "$SRC" rev-parse --verify --quiet "${REF}^{commit}")" || { echo "unknown commit: $REF" >&2; return 1; }
  [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || { echo "unknown commit: $REF" >&2; return 1; }
  dest="$1/$commit"
  if [[ -d "$dest" ]]; then seal "$dest"; echo "$dest"; return; fi
  tmp="$(mktemp -d "$1/.staging.XXXXXX")"
  git -C "$SRC" archive "$commit" "${RUNTIME_FILES[@]}" | tar -x -C "$tmp"
  (cd "$tmp" && python3 - "$commit" "${RUNTIME_FILES[@]}" <<'PY' > MANIFEST.json
import hashlib, json, sys
commit, files = sys.argv[1], sys.argv[2:]
print(json.dumps({"schema": "nmas.lab-runtime/1", "commit": commit,
                  "files": {f: hashlib.sha256(open(f, "rb").read()).hexdigest() for f in files}}, indent=1, sort_keys=True))
PY
  )
  mv "$tmp" "$dest"; seal "$dest"
  echo "$dest"
}

activate() {  # activate <root> <release-dir>: atomic symlink flip, remembering the replaced release
  local old
  old="$(readlink "$1/current" 2>/dev/null || true)"
  if [[ -n "$old" && "$old" != "$2" ]]; then ln -sfn "$old" "$1/previous.new" && mv -T "$1/previous.new" "$1/previous"; fi
  ln -sfn "$2" "$1/current.new" && mv -T "$1/current.new" "$1/current"
}

if [[ -n "$RENDER_ONLY" ]]; then
  [[ -n "$REF" && -n "$WEB_ROOT" ]] || { echo "--ref and --web-root are required" >&2; exit 1; }
  mkdir -p "$RENDER_ONLY/releases" "$RENDER_ONLY/systemd"
  release="$(stage_release "$RENDER_ONLY/releases")"
  activate "$RENDER_ONLY" "$release"
  render_dropins "$RENDER_ONLY/current" "$RENDER_ONLY/systemd"
  echo "rendered $(basename "$release") into $RENDER_ONLY (nothing installed)"
  exit 0
fi

[[ $EUID -eq 0 ]] || { echo "run with sudo (or use --render-only)" >&2; exit 1; }
if [[ -n "$ROLLBACK" ]]; then
  prev="$(readlink "$ROOT/previous" 2>/dev/null || true)"
  [[ -n "$prev" && -d "$prev" ]] || { echo "no previous release to roll back to" >&2; exit 1; }
  activate "$ROOT" "$prev"
  echo "rolled back: current -> $prev"
  exit 0
fi
[[ -n "$REF" && -f "$WEB_ROOT/manage.py" ]] || { echo "--ref and --web-root <dir with manage.py> are required" >&2; exit 1; }
[[ -x "$VENV/bin/python" ]] || { echo "$VENV/bin/python missing" >&2; exit 1; }
install -d -m 0755 -o root -g root "$ROOT" "$ROOT/releases"
release="$(stage_release "$ROOT/releases")"
chown -R root:root "$release"
(cd "$release" && python3 -c "
import hashlib, json, sys
m = json.load(open('MANIFEST.json'))
bad = [f for f, d in m['files'].items() if hashlib.sha256(open(f, 'rb').read()).hexdigest() != d]
sys.exit('manifest mismatch: %s' % bad if bad else 0)")
/usr/bin/python3 -c "import ast, sys; [ast.parse(open(f).read(), f) for f in sys.argv[1:]]" "$release"/labs/r4-r6-r7-demo/*.py "$release"/labs/lab-hosts/*.py
activate "$ROOT" "$release"
staging="$(mktemp -d)"
render_dropins "$ROOT/current" "$staging"
for dropin in "$ENSURE_DROPIN" "$TELEMETRY_DROPIN"; do
  install -D -m 0644 -o root -g root "$staging/$dropin" "/etc/systemd/system/$dropin"
done
for unit in "${HOSTS_UNITS[@]}"; do
  install -D -m 0644 -o root -g root "$staging/$unit" "/etc/systemd/system/$unit"
done
rm -rf "$staging"
systemd-analyze verify /etc/systemd/system/nmas-mgmt-vrf-ensure.service /etc/systemd/system/nmas-demo-telemetry.service \
  /etc/systemd/system/nmas-lab-hosts-ensure.service 2>&1 | grep -v "^$" || true
systemctl daemon-reload
systemctl enable --now nmas-lab-hosts-ensure.timer
systemctl show -p ExecStart nmas-mgmt-vrf-ensure.service nmas-demo-telemetry.service | grep -o "argv\[\]=[^;]*"
echo "active release: $(readlink "$ROOT/current")"
