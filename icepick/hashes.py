"""Organise captured hashes into per-type files ready for hashcat.

Each hash kind maps to its hashcat mode; captured lines are appended (de-duplicated)
to ``<run>/loot/hashes/<kind>_<mode>.txt`` and a README is regenerated listing every
present file with the hashcat command to crack it. Capturing hashes for *offline*
cracking is enumeration/evidence - nothing here cracks anything.
"""
from __future__ import annotations

import re
from pathlib import Path

_HEXRUN = re.compile(r"[0-9a-fA-F]{20,}")


def fingerprint(line: str) -> str:
    """A short, non-crackable fragment of a captured hash, for display next to the
    account (e.g. '3175bce1d3…3f9d'). Shows the longest hex run truncated; the full
    hash stays in loot."""
    line = line or ""
    runs = _HEXRUN.findall(line)
    if runs:
        m = max(runs, key=len)
        return f"{m[:10]}…{m[-4:]}" if len(m) > 16 else m
    return (line[:16] + "…") if len(line) > 16 else line

# kind -> (hashcat mode, one-line description)
MODES: dict[str, tuple[int, str]] = {
    "krb5asrep": (18200, "Kerberos AS-REP (AS-REP roasting, etype 23)"),
    "krb5tgs": (13100, "Kerberos TGS-REP (Kerberoasting, etype 23)"),
    "ntlm": (1000, "NTLM / NT hash"),
    "netntlmv2": (5600, "NetNTLMv2"),
    "netntlmv1": (5500, "NetNTLMv1"),
    "dcc2": (2100, "Domain Cached Credentials 2 (mscash2)"),
    "mysql": (300, "MySQL 4.1+ (SHA1, '*' prefix stripped)"),
    "postgres": (12, "PostgreSQL MD5 (<hash>:user, no 'md5' prefix)"),
}

# Kinds stored as 'user:hash' (user kept so a crack maps to an account); hashcat needs
# --username to skip that column.
_USERNAME_KINDS = {"mysql"}


def _write_readme(hdir: Path) -> None:
    lines = ["# Captured hashes - ready for hashcat", "",
             "One file per hash type, named `<kind>_<mode>.txt`. Crack with your",
             "wordlist of choice (e.g. SecLists / rockyou):", ""]
    for f in sorted(hdir.glob("*.txt")):
        kind = f.stem.rsplit("_", 1)[0]
        mode, desc = MODES.get(kind, (0, "unknown"))
        n = sum(1 for ln in f.read_text(encoding="utf-8").splitlines() if ln.strip())
        uflag = "--username " if kind in _USERNAME_KINDS else ""
        lines.append(f"## {f.name}  ({n} hash(es)) - {desc}")
        lines.append(f"    hashcat -m {mode} {uflag}{f.name} /usr/share/wordlists/rockyou.txt")
        lines.append("")
    (hdir / "README.md").write_text("\n".join(lines), encoding="utf-8")


def record_loot(root, filename: str, lines: list[str],
                header: str | None = None) -> str | None:
    """Append *lines* to ``root/loot/<filename>``, de-duplicated. For captured
    secrets that are not hashcat hashes (e.g. plaintext creds from AD attributes).
    *header* (``#``-prefixed lines) documenting the file is written once, on
    creation, so the loot is self-documenting like the hashes README.
    Returns the path relative to *root*."""
    if not lines:
        return None
    root = Path(root)
    d = root / "loot"
    d.mkdir(parents=True, exist_ok=True)
    f = d / filename
    first = not f.exists()
    existing = set() if first else set(f.read_text(encoding="utf-8").splitlines())
    new = [ln for ln in lines if ln and ln not in existing]
    if not new:
        return str(f.relative_to(root))
    with f.open("a", encoding="utf-8") as fh:
        if first and header:
            fh.write(header.rstrip() + "\n")
        fh.write("\n".join(new) + "\n")
    return str(f.relative_to(root))


def record(root, kind: str, lines: list[str]) -> str | None:
    """Append *lines* for hash *kind* under ``root/loot/hashes``, de-duplicated.
    Returns the file path relative to *root*, or None if nothing was written."""
    mode = MODES.get(kind)
    if not mode or not lines:
        return None
    root = Path(root)
    hdir = root / "loot" / "hashes"
    hdir.mkdir(parents=True, exist_ok=True)
    f = hdir / f"{kind}_{mode[0]}.txt"
    existing = set(f.read_text(encoding="utf-8").splitlines()) if f.exists() else set()
    new = [ln for ln in lines if ln and ln not in existing]
    if new:
        with f.open("a", encoding="utf-8") as fh:
            fh.write("\n".join(new) + "\n")
    _write_readme(hdir)
    return str(f.relative_to(root))
