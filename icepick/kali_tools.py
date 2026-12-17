"""Optional wrappers for credentialed AD tools found in Exegol / Kali.

Each wrapper activates only when its tool is on PATH (`icepick doctor` reports which
are present); a missing tool just means that enumeration is skipped - never fatal.
Passwords are fed to the tool on stdin (impacket prompts for them), never on argv, so
they never reach the stored evidence. Read-only enumeration only: kerberoasting
requests service tickets and saves the hashes for *offline* cracking - it does not
crack them, and genuinely aggressive tools (secretsdump/DCSync, evil-winrm) are
surfaced for the operator but never auto-run.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from icepick.credentials import Credential, run_tool

# Human label -> candidate executable names (Exegol and Kali name them differently).
TOOLSET: dict[str, list[str]] = {
    "kerberoast (GetUserSPNs)": ["GetUserSPNs.py", "impacket-GetUserSPNs", "GetUserSPNs"],
    "asrep-roast (GetNPUsers)": ["GetNPUsers.py", "impacket-GetNPUsers", "GetNPUsers"],
    "secretsdump": ["secretsdump.py", "impacket-secretsdump", "secretsdump"],
    "netexec (nxc)": ["nxc", "netexec", "crackmapexec", "cme"],
    "kerbrute": ["kerbrute"],
    "ldapsearch": ["ldapsearch"],
    "smbmap": ["smbmap"],
    "enum4linux-ng": ["enum4linux-ng", "enum4linux-ng.py"],
    "evil-winrm": ["evil-winrm"],
    "certipy (ADCS)": ["certipy", "certipy-ad"],
    "mssql (mssqlclient)": ["mssqlclient.py", "impacket-mssqlclient", "mssqlclient"],
}

_GETUSERSPNS = TOOLSET["kerberoast (GetUserSPNs)"]
_CERTIPY = TOOLSET["certipy (ADCS)"]
_MSSQLCLIENT = TOOLSET["mssql (mssqlclient)"]
_TGS_RE = re.compile(r"^\$krb5tgs\$.*$", re.M)
_TGS_USER_RE = re.compile(r"\$krb5tgs\$\d+\$\*([^$]+)\$")
_TPL_NAME_RE = re.compile(r"Template Name\s*:\s*(.+?)\s*$")
_ESC_RE = re.compile(r"\bESC\d+\b")


def _which(names: list[str]) -> str | None:
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    return None


def toolset_status() -> list[tuple[str, bool]]:
    """(label, present) for each Exegol/Kali credentialed tool, for `doctor`."""
    return [(label, _which(names) is not None) for label, names in TOOLSET.items()]


def kerberoast_available() -> bool:
    return _which(_GETUSERSPNS) is not None


def tgs_users(hashes: list[str]) -> list[str]:
    """SPN account names parsed from $krb5tgs$ lines."""
    out, seen = [], set()
    for h in hashes:
        m = _TGS_USER_RE.search(h)
        if m and m.group(1) not in seen:
            seen.add(m.group(1))
            out.append(m.group(1))
    return out


def kerberoast(dc_ip: str, realm: str, cred: Credential, timeout: int = 120) -> list[str]:
    """Kerberoast via impacket GetUserSPNs (needs valid creds). Returns the captured
    $krb5tgs$ hash lines. The password is supplied on stdin, never argv."""
    exe = _which(_GETUSERSPNS)
    if not exe:
        return []
    with tempfile.TemporaryDirectory() as td:
        outfile = Path(td) / "tgs.txt"
        argv = [exe, f"{realm.lower()}/{cred.username}", "-dc-ip", dc_ip,
                "-request", "-outputfile", str(outfile)]
        try:
            run_tool(argv, "", timeout=timeout, input_text=cred.secret + "\n")
        except (OSError, subprocess.TimeoutExpired):
            return []
        try:
            text = outfile.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []
    return _TGS_RE.findall(text)


def certipy_available() -> bool:
    return _which(_CERTIPY) is not None


def _parse_certipy(text: str) -> list[dict]:
    """Pull (template, ESCn) pairs from `certipy find -vulnerable -stdout` output.
    certipy prints a 'Template Name : X' line per template and lists its ESC issues
    under a Vulnerabilities block; we attribute each ESCn token to the current
    template. Best-effort text parse - needs live validation against a real CA."""
    out, name = [], "?"
    for line in text.splitlines():
        m = _TPL_NAME_RE.search(line)
        if m:
            name = m.group(1)
            continue
        for esc in _ESC_RE.findall(line):
            out.append({"template": name, "esc": esc, "detail": line.strip()})
    return out


def certipy_find(host: str, dns: str, cred: Credential, timeout: int = 180) -> list[dict]:
    """Authoritative ADCS check via certipy find -vulnerable (read-only; never requests
    a certificate). The password is supplied on stdin (certipy prompts when -p is
    omitted), never on argv. Returns [{template, esc, detail}]."""
    exe = _which(_CERTIPY)
    if not exe:
        return []
    argv = [exe, "find", "-u", f"{cred.username}@{dns}", "-dc-ip", host,
            "-vulnerable", "-stdout"]
    try:
        p = run_tool(argv, "", timeout=timeout, input_text=cred.secret + "\n")
    except (OSError, subprocess.TimeoutExpired):
        return []
    return _parse_certipy((p.stdout or "") + (p.stderr or ""))


def mssql_available() -> bool:
    return _which(_MSSQLCLIENT) is not None


def _mssql_col(text: str, alias: str) -> list[str]:
    """Values of a single-column result whose header is *alias*. impacket prints
    the column header, a dashes separator, then one value per line, blank-terminated.
    Each query is aliased (ipk_db/ipk_link/ipk_sa) so parsing is anchored and not
    confused by banners or other output."""
    vals: list[str] = []
    grab = 0                       # 0 before header, 1 after header, 2 reading values
    for ln in text.splitlines():
        s = ln.strip()
        if grab == 0:
            if s == alias:
                grab = 1
            continue
        if grab == 1:              # skip the dashes separator if present
            grab = 2
            if set(s) <= set("- ") and s:
                continue
        if grab == 2:
            if not s:
                break
            vals.append(s)
    return vals


def mssql_enum(host: str, cred: Credential, timeout: int = 120) -> dict | None:
    """Authenticated MSSQL enumeration via impacket mssqlclient (Windows auth):
    confirm login, then read-only list databases, linked servers, and sysadmin
    membership. The password is supplied on stdin (mssqlclient prompts), never on
    argv. No command execution (no xp_cmdshell) - enumeration only. Best-effort
    output parse; needs live validation against a real MSSQL instance. Returns
    {auth, databases, links, sysadmin} or None if the tool is absent."""
    exe = _which(_MSSQLCLIENT)
    if not exe:
        return None
    target = (f"{cred.domain}/{cred.username}@{host}" if cred.domain
              else f"{cred.username}@{host}")
    argv = [exe, target, "-windows-auth"]
    script = (cred.secret + "\n"
              "SELECT name AS ipk_db FROM sys.databases;\n"
              "SELECT name AS ipk_link FROM sys.servers WHERE server_id<>0;\n"
              "SELECT IS_SRVROLEMEMBER('sysadmin') AS ipk_sa;\n"
              "exit\n")
    try:
        p = run_tool(argv, "", timeout=timeout, input_text=script)
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = (p.stdout or "") + (p.stderr or "")
    if "Login failed" in text or (
            "ipk_" not in text and "Changed database context" not in text):
        return {"auth": False, "databases": [], "links": [], "sysadmin": False}
    return {"auth": True,
            "databases": _mssql_col(text, "ipk_db"),
            "links": _mssql_col(text, "ipk_link"),
            "sysadmin": "1" in _mssql_col(text, "ipk_sa")}
