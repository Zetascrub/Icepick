"""Authenticated SMB enumeration via smbclient (read-only).

Lists shares and the top-level contents of each readable disk share, flagging
notable files (scripts, configs, credential-bearing names). The password is passed
through the PASSWD environment variable (credentials.run_tool), never on argv, so
it never reaches the stored evidence. One known credential, no spraying.
"""
from __future__ import annotations

import re
import shutil
import subprocess

from icepick.credentials import Credential, run_tool

_SHARE_RE = re.compile(r"^\s+(\S+)\s+(Disk|IPC|Printer)\s*(.*?)\s*$", re.M)
# smbclient `ls`: "  NAME<padding> ATTRS  SIZE  Www Mmm DD HH:MM:SS YYYY"
_LS_RE = re.compile(
    r"^\s+(.*?)\s+([DAHSRN]+)\s+(\d+)\s+\w{3}\s+\w{3}\s+\d+\s+[\d:]+\s+\d{4}\s*$", re.M)
_AUTH_FAIL = ("NT_STATUS_LOGON_FAILURE", "NT_STATUS_ACCESS_DENIED",
              "NT_STATUS_ACCOUNT_LOCKED_OUT", "NT_STATUS_PASSWORD_EXPIRED")
_ADMIN_SHARES = {"ADMIN$", "IPC$", "PRINT$"}
_NOTABLE = re.compile(
    r"\.(ps1|bat|cmd|vbs|conf|config|xml|ini|txt|kdbx|ppk|pem|key|ya?ml|json|bak|"
    r"vhdx?|vmdk|pfx|rdp|ovpn|sql|csv|log)$|pass|cred|secret|unattend|sysprep",
    re.I)
_MAX_FILES = 200
_MAX_SHARES = 40


def available() -> bool:
    return shutil.which("smbclient") is not None


def _smb(args: list[str], cred: Credential, timeout: int = 25) -> tuple[str, str]:
    argv = ["smbclient", *args, "-U", cred.principal]
    try:
        p = run_tool(argv, cred.secret, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return "", "error"
    out = (p.stdout or "") + (p.stderr or "")
    if any(f in out for f in _AUTH_FAIL):
        return out, "auth_failed"
    return out, "ok"


def parse_shares(text: str) -> list[tuple[str, str, str]]:
    return [(n, t, c.strip()) for n, t, c in _SHARE_RE.findall(text)]


def parse_files(text: str) -> list[str]:
    return [m[0].strip() for m in _LS_RE.findall(text)
            if m[0].strip() not in (".", "..")]


def notable(files: list[str]) -> list[str]:
    return [f for f in files if _NOTABLE.search(f)]


def enumerate_shares(host: str, cred: Credential) -> dict | None:
    """Share list + top-level files of each readable disk share. None if auth
    failed or the host returned nothing."""
    out, st = _smb(["-L", f"//{host}"], cred)
    if st != "ok":
        return None
    shares = []
    for name, typ, comment in parse_shares(out)[:_MAX_SHARES]:
        rec = {"name": name, "type": typ, "comment": comment,
               "readable": False, "files": [], "notable": []}
        if typ == "Disk" and name.upper() not in _ADMIN_SHARES:
            lout, lst = _smb([f"//{host}/{name}", "-c", "ls"], cred)
            if lst == "ok" and "NT_STATUS" not in lout:
                rec["readable"] = True
                rec["files"] = parse_files(lout)[:_MAX_FILES]
                rec["notable"] = notable(rec["files"])
        shares.append(rec)
    if not shares:
        return None
    return {"host": host, "shares": shares,
            "readable": [s["name"] for s in shares if s["readable"]],
            "notable": sorted({f"{s['name']}/{n}"
                               for s in shares for n in s["notable"]})}
