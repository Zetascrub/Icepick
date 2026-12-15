"""Offline-crack captured hashes into live credentials, so the engine's existing
credential-reuse wave can escalate on its own - no operator step between capturing a
hash and reusing the account.

This deliberately relaxes the "nothing cracks anything" stance of hashes.py, but only
for loot already captured on disk: cracking is offline (no target traffic) and bounded
by a wall-clock timeout. It self-skips when hashcat or a wordlist is absent, like every
other optional tool. Only hash kinds whose cracked line identifies the account are turned
into credentials here - Kerberos AS-REP / Kerberoast (user@realm) and MySQL / PostgreSQL
(local DB user) - so each recovered password maps to a known account. Other loot (NTLM,
NetNTLM) still lands in loot/ for manual cracking, and is not captured yet anyway.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

from icepick.credentials import Credential
from icepick.hashes import MODES

# kind -> (regex pulling the account from a cracked hash line, whether hashcat needs
# --username to carry the account column through). Group 1 is the user; optional group 2
# is the realm (empty for local DB accounts). Only kinds whose cracked line names the
# account appear here. Postgres mode 12 carries the user as the salt in the hash format
# itself (<hash>:user); mysql is stored as user:hash so hashcat needs --username.
_SPEC = {
    "krb5asrep": (re.compile(r"\$krb5asrep\$\d+\$([^@]+)@([^:]+):"), False),
    "krb5tgs": (re.compile(r"\$krb5tgs\$\d+\$\*([^$*]+)\$([^$*]+)\$"), False),
    "postgres": (re.compile(r"^[0-9a-f]{32}:(.+)$"), False),
    "mysql": (re.compile(r"^([^:]+):[0-9a-fA-F]{40}$"), True),
}

_WORDLISTS = ("/usr/share/wordlists/rockyou.txt", "/opt/lists/rockyou.txt")


def available() -> bool:
    return shutil.which("hashcat") is not None


def default_wordlist() -> str | None:
    return next((p for p in _WORDLISTS if Path(p).is_file()), None)


def crack_loot(loot_dir, wordlist: str | None = None,
               timeout: int = 300) -> list[Credential]:
    """Crack supported hash files under ``loot_dir/hashes`` and return recovered
    credentials (service "*", so the reuse wave tests them against every service).
    Best-effort: a missing tool/wordlist/loot or a hashcat error yields no creds and
    never raises. De-duplicated on (user, realm)."""
    hdir = Path(loot_dir) / "hashes"
    wl = wordlist or default_wordlist()
    if not available() or not wl or not hdir.is_dir():
        return []
    pot = Path(loot_dir) / ".hashcat.pot"
    creds: dict[tuple, Credential] = {}
    for kind, (pat, with_user) in _SPEC.items():
        mode = MODES.get(kind, (None, ""))[0]
        f = hdir / f"{kind}_{mode}.txt"
        if mode is None or not f.is_file():
            continue
        for line, pw in _run_hashcat(f, mode, wl, pot, timeout, username=with_user):
            m = pat.search(line)
            if not m:
                continue
            user = m.group(1)
            realm = m.group(2) if m.lastindex and m.lastindex >= 2 else ""
            creds[(user.lower(), realm.lower())] = Credential(
                "*", user, pw, domain=realm.lower(), source=f"discovered:cracked_{kind}")
    return list(creds.values())


def _run_hashcat(hashfile: Path, mode: int, wordlist: str, pot: Path,
                 timeout: int, username: bool = False) -> list[tuple[str, str]]:
    """Crack one file with a straight wordlist attack, then read the cracked pairs
    back from ``--show`` (which also returns anything already in the potfile). Returns
    [(hash_line, password)]; swallows tool failures. shortcut: password containing ':'
    mis-splits on the final colon - rare for wordlist hits, revisit if it bites."""
    base = ["hashcat", "-m", str(mode), "-a", "0", "--force",
            "--potfile-path", str(pot), "--quiet"]
    if username:                 # loot stores 'user:hash'; let hashcat ignore the user column
        base.append("--username")
    try:
        subprocess.run(base + [str(hashfile), wordlist],
                       capture_output=True, timeout=timeout, check=False)
        show = subprocess.run(base + ["--show", str(hashfile)],
                              capture_output=True, text=True, timeout=60, check=False)
    except (subprocess.TimeoutExpired, OSError):
        return []
    out: list[tuple[str, str]] = []
    for ln in show.stdout.splitlines():
        ln = ln.rstrip("\n")
        h, sep, pw = ln.rpartition(":")
        if sep and h:
            out.append((h, pw))
    return out
