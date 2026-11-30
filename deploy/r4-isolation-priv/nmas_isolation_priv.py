#!/usr/bin/python3 -I
"""Root-side gate for NMAS's FRR trusted isolation on an upstream router (production R4).

Installed as ``/usr/local/sbin/nmas-isolation-priv`` (root:root 0755).  sudoers grants the NMAS automation account THIS program and
nothing else; it runs ``/usr/sbin/nft`` or ``/usr/bin/vtysh`` (``execv``, no shell, clean environment) only for NMAS's fixed
isolation operations (``core/services/execution/executors/frr_isolation.py``):

    nft --version | nft list ruleset | nft -j list ruleset | nft list hooks
    nft [-j] list table inet nmas_iso_devNNNNNN | nft delete table inet nmas_iso_devNNNNNN
    nft -c <the exact capability probe>                          (check only: nothing is applied)
    nft <one table inet nmas_iso_devNNNNNN in the exact grammar of isolation.frr.render_table, on the policy's interfaces only>
    vtysh -c <one of the policy's fixed show commands>

Everything else is refused (exit 126).  Every decision -- allowed or refused -- is appended to the audit log and syslog.
The policy (allowed interfaces, show commands, the probe text) is root-owned and not writable by the NMAS account.
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import os
import re
import sys

POLICY = "/etc/nmas-isolation-priv/policy.json"
NFT, VTYSH = "/usr/sbin/nft", "/usr/bin/vtysh"
DENIED = 126
TABLE = re.compile(r"^nmas_iso_dev\d{6}$")
_IF = r'"(?P<{}>[A-Za-z0-9][A-Za-z0-9_.-]{{0,14}})"'
_V4 = r"(?P<{}>\d{{1,3}}(?:\.\d{{1,3}}){{3}})"
_NET = r"(?P<{}>\d{{1,3}}(?:\.\d{{1,3}}){{3}}/\d{{1,2}})"
_PORT = r"(?P<{}>\d{{1,5}})"


def _rule(template: str) -> re.Pattern:
    fields = {"I": _IF.format("i"), "P": _NET.format("p"), "A": _V4.format("a"), "N": _PORT.format("n")}
    return re.compile("^" + re.sub(r"\b([IPAN])\b", lambda m: fields[m.group(1)], template) + "$")


#: The rule lines ``isolation.frr.chain_rules`` / ``child_rules`` render, per chain (nothing else is ever accepted).
RULES = {
    "forward": [_rule(t) for t in (
        "iifname I ip saddr P ip daddr A tcp dport N accept",
        "iifname I ip saddr P ip daddr A tcp sport 22 ct state established,related accept",
        "iifname I counter drop",
        "oifname I ip saddr A ip daddr P tcp sport N accept",
        "oifname I ip saddr A ip daddr P tcp dport 22 accept",
        "oifname I counter drop",
        "oifname I ip saddr A tcp dport 22 accept",
        "iifname I ip daddr A tcp sport 22 ct state established,related accept")],
    "input": [_rule(t) for t in (
        "iifname I udp sport 68 udp dport 67 accept",
        "iifname I ip6 saddr fe80::/10 icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept",
        "iifname I counter drop")],
    "output": [_rule(t) for t in (
        "oifname I udp sport 67 udp dport 68 accept",
        "oifname I icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept",
        "oifname I counter drop")],
}
CHAINS = ("forward", "input", "output")


class Refused(Exception):
    """The request is not one of the approved operations (the reason is logged, never executed)."""


def load_policy(path: str = POLICY) -> dict:
    """The root-owned policy; refused when missing, malformed, or writable by anyone but root."""
    try:
        st = os.stat(path)
        with open(path, encoding="utf-8") as fh:
            policy = json.load(fh)
    except (OSError, ValueError) as exc:
        raise Refused(f"policy unreadable: {type(exc).__name__}") from None
    if st.st_uid != 0 or st.st_mode & 0o022:
        raise Refused("policy is not root-owned and read-only")
    if not isinstance(policy.get("interfaces"), list) or not isinstance(policy.get("show_commands"), list) \
            or not isinstance(policy.get("capability_probe"), str):
        raise Refused("policy incomplete")
    return policy


def table_problem(text: str, interfaces) -> str:
    """'' when ``text`` is exactly one isolation table of the render grammar on the allowed interfaces, else the reason."""
    lines = text.split("\n")
    if len(lines) < 5 or lines[-1] != "}":
        return "not one table"
    if not re.fullmatch(r"table inet (nmas_iso_dev\d{6}) \{", lines[0]):
        return "not an NMAS isolation table"
    seen, index, body = [], 1, lines[1:-1]
    i = 0
    while i < len(body):
        head = re.fullmatch(r"  chain (forward|input|output) \{", body[i])
        if not head or head.group(1) in seen:
            return f"unexpected line {i + 2}"
        chain = head.group(1)
        seen.append(chain)
        if i + 1 >= len(body) or body[i + 1] != f"    type filter hook {chain} priority filter; policy accept;":
            return f"{chain}: unexpected hook line"
        i += 2
        rules = 0
        while i < len(body) and body[i] != "  }":
            line = body[i]
            if not line.startswith("    "):
                return f"{chain}: unexpected line {i + 2}"
            match = next((m for m in (r.fullmatch(line[4:]) for r in RULES[chain]) if m), None)
            if match is None:
                return f"{chain}: rule not in the isolation grammar"
            fields = match.groupdict()
            if fields.get("i") not in interfaces:
                return f"{chain}: interface not allowed"
            try:
                if fields.get("a"):
                    ipaddress.IPv4Address(fields["a"])
                if fields.get("p"):
                    ipaddress.IPv4Network(fields["p"], strict=True)
                if fields.get("n") and not 0 < int(fields["n"]) < 65536:
                    return f"{chain}: port out of range"
            except ValueError:
                return f"{chain}: malformed address"
            rules += 1
            i += 1
        if i >= len(body) or rules == 0:
            return f"{chain}: unterminated or empty chain"
        i += 1
        index += 1
    if tuple(seen) != CHAINS:
        return "chains must be forward, input, output"
    return ""


def classify(argv: list, policy: dict) -> tuple[str, str]:
    """(binary, operation) for an approved request; raises Refused otherwise.  ``argv`` excludes the wrapper itself."""
    if not argv or any("\x00" in str(a) for a in argv):
        raise Refused("empty or NUL")
    program, args = argv[0], list(argv[1:])
    if program == "nft":
        fixed = {("--version",): "version", ("list", "ruleset"): "list-ruleset", ("-j", "list", "ruleset"): "list-ruleset-json",
                 ("list", "hooks"): "list-hooks"}
        if tuple(args) in fixed:
            return NFT, fixed[tuple(args)]
        tail = args[1:] if args[:1] == ["-j"] else args
        if len(tail) == 4 and tail[:3] in (["list", "table", "inet"], ["delete", "table", "inet"]) and TABLE.fullmatch(tail[3]):
            if tail[0] == "delete" and args[:1] == ["-j"]:
                raise Refused("delete takes no -j")
            return NFT, ("delete-table" if tail[0] == "delete" else "list-table")
        if len(args) == 2 and args[0] == "-c":
            if args[1] != policy["capability_probe"]:
                raise Refused("check of anything but the capability probe")
            return NFT, "capability-check"
        if len(args) == 1:
            problem = table_problem(args[0], set(policy["interfaces"]))
            if problem:
                raise Refused(problem)
            return NFT, "add-table"
        raise Refused("nft operation not approved")
    if program == "vtysh":
        if len(args) == 2 and args[0] == "-c" and args[1] in policy["show_commands"]:
            return VTYSH, "show"
        raise Refused("vtysh operation not approved")
    raise Refused("program not approved")


def audit(policy_log: str, record: dict) -> None:
    line = json.dumps(record, sort_keys=True)
    try:
        with open(policy_log, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        pass
    try:
        import syslog  # pylint: disable=import-outside-toplevel

        syslog.openlog("nmas-isolation-priv", 0, syslog.LOG_AUTHPRIV)
        syslog.syslog(syslog.LOG_NOTICE if record["decision"] == "ALLOW" else syslog.LOG_WARNING, line)
    except Exception:  # pylint: disable=broad-exception-caught  # noqa: BLE001 - logging never changes the decision
        pass


def main(argv=None, *, policy_path: str = POLICY, execv=os.execv) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    record = {"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(), "sudo_user": os.environ.get("SUDO_USER", ""),
              "uid": os.getuid(), "program": argv[0] if argv else "", "args_sha256": hashlib.sha256("\x00".join(argv).encode()).hexdigest()}
    log = "/var/log/nmas-isolation-priv.log"
    try:
        policy = load_policy(policy_path)
        log = policy.get("log", log)
        binary, operation = classify(argv, policy)
    except Refused as exc:
        audit(log, {**record, "decision": "DENY", "reason": str(exc)[:200]})
        print(f"nmas-isolation-priv: DENIED: {exc}", file=sys.stderr)
        return DENIED
    record.update(decision="ALLOW", operation=operation)
    if operation in ("add-table", "delete-table", "list-table"):
        record["table"] = re.search(r"nmas_iso_dev\d{6}", " ".join(argv)).group(0)
    audit(log, record)
    execv(binary, [binary, *argv[1:]])           # replaces this process; returns only in tests
    return 0


if __name__ == "__main__":
    _caller = os.environ.get("SUDO_USER", "")
    os.environ.clear()
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LANG="C.UTF-8", SUDO_USER=_caller)
    sys.exit(main())
