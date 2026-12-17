"""Passive username harvesting from a target's own surface.

Kerberos AS-REQ user-enumeration is only as good as its candidate list. Rather
than guess from a static wordlist alone, harvest real identities the target
publishes itself - email addresses on its web pages - and turn them into
username candidates (first.last, flast, the bare local-part). Read-only: a single
GET per web host with a generic User-Agent; no form posts, no SMTP probing.
"""
from __future__ import annotations

import re
import ssl
import urllib.error
import urllib.request

_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_MAX_BYTES = 512 * 1024                 # don't slurp large/binary bodies
_UA = "IcePick"                          # generic; never leak the operator's identity


def _variants(local: str):
    """Username candidates from an email local-part: the local-part itself, and
    for a first.last local-part also the flast form."""
    yield local
    parts = local.split(".")
    if len(parts) == 2 and parts[0] and parts[1]:
        yield parts[0][0] + parts[1]     # jon.snow -> jsnow


def usernames_from_text(text: str) -> list[str]:
    """Deduped, lower-cased username candidates from every email address in *text*."""
    out: list[str] = []
    seen: set[str] = set()
    for addr in _EMAIL.findall(text or ""):
        local = addr.split("@", 1)[0].lower().split("+", 1)[0]
        for cand in _variants(local):
            if cand and cand not in seen:
                seen.add(cand)
                out.append(cand)
    return out


def _get(url: str, timeout: float) -> str:
    """Best-effort GET; returns body text (empty on any failure). TLS verification
    is relaxed because target web servers are routinely self-signed."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent": _UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:  # noqa: S310
            return r.read(_MAX_BYTES).decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, ValueError):
        return ""


def harvest_web(urls: list[str], timeout: float = 8.0, cap: int = 100) -> list[str]:
    """Username candidates harvested from the landing page of each web URL."""
    out: list[str] = []
    seen: set[str] = set()
    for url in urls:
        for cand in usernames_from_text(_get(url, timeout)):
            if cand not in seen:
                seen.add(cand)
                out.append(cand)
        if len(out) >= cap:
            break
    return out[:cap]
