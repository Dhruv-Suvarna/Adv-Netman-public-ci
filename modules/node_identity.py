"""Persistent identity material of rebuilt lab containers (SSH host keys, telemetry-adapter TLS keypair).

A containerlab redeploy creates fresh containers, which would otherwise generate new SSH host keys (breaking NMAS's
pinned host keys) and a new telemetry certificate (breaking the gNMI collector's pinned CA).  The material is kept in a
0700 host store under the NMAS runtime directory (gitignored, outside containerlab's lab directory so `destroy --cleanup`
does not remove it) and is pushed back before the node's services start.  Verification stays on: the same identity is
restored, nothing is re-trusted.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

STORE = Path(__file__).resolve().parents[1] / "monitoring/runtime/node-identity"
PUBLIC = (".pub", ".crt")


def _docker(*args: str) -> str:
    p = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=120)
    if p.returncode:
        raise RuntimeError(f"docker {' '.join(args[:3])}: {p.stderr.strip()[:300]}")
    return p.stdout


def store_dir(container: str, kind: str, root: Path | None = None) -> Path:
    root = root or STORE
    path = root / container / kind
    path.mkdir(parents=True, exist_ok=True)
    for part in (root, root / container, path):
        part.chmod(0o700)
    return path


def _mode(name: str) -> int:
    return 0o644 if name.endswith(PUBLIC) else 0o600


def push(container: str, kind: str, target: str, root: Path | None = None) -> int:
    """Install the stored files into ``target`` (root-owned; private keys 0600).  Returns the number of files."""
    files = sorted(p for p in store_dir(container, kind, root).iterdir() if p.is_file())
    if not files:
        return 0
    _docker("exec", container, "mkdir", "-p", "-m", "0700", target)
    for item in files:
        _docker("cp", str(item), f"{container}:{target}/{item.name}")
        _docker("exec", container, "sh", "-c",
                f"chown root:root '{target}/{item.name}' && chmod {_mode(item.name):o} '{target}/{item.name}'")
    return len(files)


def pull(container: str, kind: str, source: str, names: tuple[str, ...], root: Path | None = None) -> int:
    """Save the container's identity files into an EMPTY store (first deployment).  Never overwrites a stored identity."""
    store = store_dir(container, kind, root)
    if any(store.iterdir()):
        return 0
    listed = _docker("exec", container, "sh", "-c", f"cd '{source}' 2>/dev/null && ls {' '.join(names)} 2>/dev/null || true").split()
    for name in listed:
        _docker("cp", f"{container}:{source}/{name}", str(store / name))
        (store / name).chmod(_mode(name))
    return len(listed)
