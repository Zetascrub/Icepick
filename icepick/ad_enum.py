"""Authenticated Active Directory enumeration via rpcclient (SAMR), read-only.

Uses an operator-supplied credential to list domain users and groups and resolve
the members of privileged groups, flagging those members with an "admin" flag in
the identity model. The password is passed to rpcclient through the PASSWD
environment variable (see credentials.run_tool), never on the command line, so it
never reaches the stored argv/evidence. No writes, no spraying - one known cred.
"""
from __future__ import annotations

import base64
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
_DOM_RE = re.compile(r"Domain Name:\s*(\S+)")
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
    # Label accounts with the *target's* own domain (lsaquery), not the operator's
    # credential domain - otherwise a cred used against a DC in another domain (e.g.
    # a parent/child trust) mis-tags that DC's accounts and their RIDs collide with
    # the cred domain's. Returns NetBIOS (e.g. "SEVENKINGDOMS"); identity
    # normalisation maps it to the DNS FQDN seen elsewhere. Falls back to the cred.
    m = _DOM_RE.search(_rpc(host, cred, "lsaquery")[0])
    domain = (m.group(1) if m else cred.domain) or ""
    accounts = [{"username": name, "rid": rid, "domain": domain,
                 "flags": ["admin"] if rid.lower() in {r.lower() for r in admin_rids}
                          else []}
                for name, rid in users]
    return {"domain": domain, "naming_contexts": [], "accounts": accounts,
            "groups": [g for g, _ in groups]}


# --- Credentialed LDAP secret sweep -----------------------------------------
# Plaintext password attributes and LAPS are secrets outright; description/info
# are only flagged when they carry a password-like token (keyword + a value with a
# digit/symbol), so default AD descriptions ("User cannot change password", "All
# domain users") do not false-positive.
_SECRET_ATTRS = ("userpassword", "unixuserpassword", "ms-mcs-admpwd", "mslaps-password")
_SECRET_RE = re.compile(
    r"\b(?:pass(?:word)?|pwd|creds?|secret)\b\s*[:=]?\s*(\S*[\d!@#$%^&*]\S*)", re.I)


def ldapsearch_available() -> bool:
    return shutil.which("ldapsearch") is not None


def _dns_from_basedn(basedn: str) -> str:
    return ".".join(m.group(1) for m in re.finditer(r"DC=([^,]+)", basedn, re.I))


def _ldapsearch(host: str, bind_dn: str | None, secret: str, base: str, filt: str,
                attrs: list[str], *, scope: str | None = None,
                timeout: int = 30) -> tuple[str, int]:
    """One ldapsearch. The bind password is fed via `-y /dev/stdin`, never argv, so
    it never reaches stored evidence. Returns (stdout, returncode)."""
    argv = ["ldapsearch", "-x", "-LLL", "-o", "ldif-wrap=no", "-H", f"ldap://{host}"]
    if scope:
        argv += ["-s", scope]
    if bind_dn:
        argv += ["-D", bind_dn, "-y", "/dev/stdin"]
    argv += ["-b", base, filt, *attrs]
    try:
        p = run_tool(argv, "", timeout=timeout, input_text=(secret if bind_dn else None))
    except (OSError, subprocess.TimeoutExpired):
        return "", 1
    return (p.stdout or ""), p.returncode


def _parse_ldif(text: str) -> list[dict]:
    """LDIF (ldif-wrap=no) -> list of {attr(lowercased): [values]}; decodes base64
    (`attr:: ...`) values."""
    entries: list[dict] = []
    cur: dict = {}
    for line in text.splitlines():
        if not line.strip():
            if cur:
                entries.append(cur)
                cur = {}
            continue
        if line.startswith(("#", "dn:")) or ":" not in line:
            continue
        attr, _, val = line.partition(":")
        attr, val = attr.strip().lower(), val.lstrip()
        if val.startswith(":"):                        # base64-encoded value
            try:
                val = base64.b64decode(val[1:].strip()).decode("utf-8", "replace")
            except ValueError:
                val = ""
        cur.setdefault(attr, []).append(val)
    if cur:
        entries.append(cur)
    return entries


def ldap_secrets(host: str, cred: Credential, timeout: int = 30) -> list[dict]:
    """Authenticated LDAP sweep for credentials stashed in directory attributes:
    plaintext userPassword/LAPS, and description/info carrying a password-like value.
    Read-only. Returns [{username, attribute, value}] - the caller loots the values;
    they are never logged or written to evidence."""
    root, _ = _ldapsearch(host, None, "", "", "(objectclass=*)",
                          ["defaultNamingContext"], scope="base", timeout=15)
    m = re.search(r"(?mi)^defaultNamingContext:\s*(.+?)\s*$", root)
    if not m:
        return []
    basedn = m.group(1).strip()
    dns = _dns_from_basedn(basedn)
    if not dns:
        return []
    # shortcut: bind UPN uses the target DC's own DNS domain, correct when the
    # credential belongs to that domain (the normal case); a cross-domain cred
    # fails the bind and returns []. Upgrade to cred-domain UPN resolution if
    # multi-domain forests become a routine target.
    filt = ("(|(description=*)(info=*)(userPassword=*)(unixUserPassword=*)"
            "(ms-Mcs-AdmPwd=*)(msLAPS-Password=*))")
    attrs = ["sAMAccountName", "cn", "description", "info", "userPassword",
             "unixUserPassword", "ms-Mcs-AdmPwd", "msLAPS-Password"]
    out, _ = _ldapsearch(host, f"{cred.username}@{dns}", cred.secret, basedn,
                        filt, attrs, timeout=timeout)
    found: list[dict] = []
    for e in _parse_ldif(out):
        name = (e.get("samaccountname") or e.get("cn") or ["?"])[0]
        for attr in _SECRET_ATTRS:
            found += [{"username": name, "attribute": attr, "value": v}
                      for v in e.get(attr, []) if v]
        for attr in ("description", "info"):
            found += [{"username": name, "attribute": attr, "value": v}
                      for v in e.get(attr, []) if _SECRET_RE.search(v)]
    return found
