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
}

_GETUSERSPNS = TOOLSET["kerberoast (GetUserSPNs)"]
_CERTIPY = TOOLSET["certipy (ADCS)"]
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
