"""Authenticated Active Directory enumeration via rpcclient (SAMR), read-only.

Uses an operator-supplied credential to list domain users and groups and resolve
the members of privileged groups, flagging those members with an "admin" flag in
the identity model. The password is passed to rpcclient through the PASSWD
environment variable (see credentials.run_tool), never on the command line, so it
never reaches the stored argv/evidence. No writes, no spraying — one known cred.
"""
from __future__ import annotations

import re
import shutil
import subprocess

from icepick.credentials import Credential, run_tool

# Groups whose members are effectively domain/host administrators.
_PRIV_GROUPS = {"domain admins", "enterprise admins", "administrators",
                "schema admins", "account operators", "backup operators"}

_USER_RE = re.compile(r"user:\[([^\]]+)\]\s+rid:\[(0x[0-9a-fA-F]+)\]")
_GROUP_RE = re.compile(r"group:\[([^\]]+)\]\s+rid:\[(0x[0-9a-fA-F]+)\]")
_MEM_RE = re.compile(r"rid:\[(0x[0-9a-fA-F]+)\]")
_AUTH_FAIL = ("NT_STATUS_LOGON_FAILURE", "NT_STATUS_ACCESS_DENIED",
              "NT_STATUS_ACCOUNT_LOCKED_OUT", "NT_STATUS_PASSWORD_EXPIRED")


def _rpc(host: str, cred: Credential, command: str, timeout: int = 25) -> tuple[str, str]:
    """Run one rpcclient command. Returns (output, status) where status is
    ok | auth_failed | error. The secret goes via PASSWD, never argv."""
    argv = ["rpcclient", "-U", cred.principal, f"//{host}", "-c", command]
    try:
        p = run_tool(argv, cred.secret, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return "", "error"
    out = (p.stdout or "") + (p.stderr or "")
    if any(f in out for f in _AUTH_FAIL):
        return out, "auth_failed"
    return out, "ok" if p.returncode == 0 else "error"


def available() -> bool:
    return shutil.which("rpcclient") is not None


def enumerate_domain(host: str, cred: Credential) -> dict | None:
    """Enumerate domain users/groups and privileged-group membership over SAMR.

    Returns an identity-facts dict (domain, accounts with an "admin" flag on
    privileged members, group names), or None if auth failed / nothing returned.
    """
    out, st = _rpc(host, cred, "enumdomusers")
    if st != "ok":
        return None
    users = _USER_RE.findall(out)                     # [(name, rid), ...]
    if not users:
        return None
    groups = _GROUP_RE.findall(_rpc(host, cred, "enumdomgroups")[0])
    admin_rids: set[str] = set()
    for gname, grid in groups:
        if gname.lower() in _PRIV_GROUPS:
            admin_rids |= set(_MEM_RE.findall(_rpc(host, cred, f"querygroupmem {grid}")[0]))
    # shortcut: domain is taken from the operator's credential (often NetBIOS,
    # e.g. "north"); the unauth passes key accounts by DNS domain, so the two
    # sources may list under different domain labels until a netbios↔DNS
    # reconciliation pass exists. Accounts still merge per (domain, username).
    domain = cred.domain or ""
    accounts = [{"username": name, "rid": rid, "domain": domain,
                 "flags": ["admin"] if rid.lower() in {r.lower() for r in admin_rids}
                          else []}
                for name, rid in users]
    return {"domain": domain, "naming_contexts": [], "accounts": accounts,
            "groups": [g for g, _ in groups]}
