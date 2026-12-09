"""Organise captured hashes into per-type files ready for hashcat.

Each hash kind maps to its hashcat mode; captured lines are appended (de-duplicated)
to ``<run>/loot/hashes/<kind>_<mode>.txt`` and a README is regenerated listing every
present file with the hashcat command to crack it. Capturing hashes for *offline*
cracking is enumeration/evidence — nothing here cracks anything.
"""
from __future__ import annotations

from pathlib import Path

# kind -> (hashcat mode, one-line description)
MODES: dict[str, tuple[int, str]] = {
    "krb5asrep": (18200, "Kerberos AS-REP (AS-REP roasting, etype 23)"),
    "krb5tgs": (13100, "Kerberos TGS-REP (Kerberoasting, etype 23)"),
    "ntlm": (1000, "NTLM / NT hash"),
    "netntlmv2": (5600, "NetNTLMv2"),
    "netntlmv1": (5500, "NetNTLMv1"),
    "dcc2": (2100, "Domain Cached Credentials 2 (mscash2)"),
}


def _write_readme(hdir: Path) -> None:
    lines = ["# Captured hashes — ready for hashcat", "",
             "One file per hash type, named `<kind>_<mode>.txt`. Crack with your",
             "wordlist of choice (e.g. SecLists / rockyou):", ""]
    for f in sorted(hdir.glob("*.txt")):
        kind = f.stem.rsplit("_", 1)[0]
        mode, desc = MODES.get(kind, (0, "unknown"))
        n = sum(1 for ln in f.read_text(encoding="utf-8").splitlines() if ln.strip())
        lines.append(f"## {f.name}  ({n} hash(es)) — {desc}")
        lines.append(f"    hashcat -m {mode} {f.name} /usr/share/wordlists/rockyou.txt")
        lines.append("")
    (hdir / "README.md").write_text("\n".join(lines), encoding="utf-8")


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
