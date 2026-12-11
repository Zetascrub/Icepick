"""Explicit verification of observations (design §8 - Ghost Protocol).

Auto-verification does an independent, lightweight corroboration of a tracked
service: a direct TCP connect and banner read, compared against what nmap
reported. This is a second, separate signal from the nmap -sV hint - it never
asserts a vulnerability, only whether the service is independently reachable and
its identity corroborated.

    confirmed    reachable and the banner corroborates the product/version
    inconclusive reachable but identity could not be corroborated (no banner)
    not_verified could not reach the port during verification
"""
from __future__ import annotations

import socket

# A few services speak only after a client sends something; a minimal nudge
# elicits a banner (HTTP especially). Keyed by service name.
_NUDGE = {
    "http": b"HEAD / HTTP/1.0\r\n\r\n",
    "https": b"HEAD / HTTP/1.0\r\n\r\n",
}


def probe_banner(host: str, port: int, service: str = "",
                 timeout: float = 5.0) -> tuple[bool, str]:
    """Connect and read a banner. Returns (reachable, banner_text)."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            try:
                nudge = _NUDGE.get(service)
                if nudge:
                    sock.sendall(nudge)
                data = sock.recv(512)
            except (TimeoutError, OSError):
                data = b""
            return True, data.decode("latin-1", "replace").strip()
    except (OSError, ValueError):
        return False, ""


def decide(obs: dict, reachable: bool, banner: str) -> tuple[str, str]:
    """Return (verification_status, note) for a tracked observation."""
    if not reachable:
        return "not_verified", "port not reachable during verification"
    # Only product/version corroborate identity - the bare service name (e.g.
    # "http") would confirm any reachable service of that kind and over-claim.
    tokens = [t for t in (obs.get("product"), obs.get("version")) if t]
    low = banner.lower()
    for tok in tokens:
        # Version tokens like "4.7p1 Debian 8ubuntu1" - match the leading atom.
        # Require >= 3 chars so a stray short atom can't match coincidentally.
        atom = str(tok).split()[0].lower()
        if len(atom) >= 3 and atom in low:
            return "confirmed", f"banner corroborates '{atom}': {banner[:120]}"
    if banner:
        return "inconclusive", f"reachable, banner did not match: {banner[:120]}"
    return "inconclusive", "reachable but returned no banner"


def auto_verify(observations: list[dict], timeout: float = 5.0,
                emit=None) -> list[tuple[str, str, str | None]]:
    """Probe each observation; return (key, status, note) updates."""
    updates: list[tuple[str, str, str | None]] = []
    for obs in observations:
        reachable, banner = probe_banner(obs["asset"], obs["port"],
                                         obs.get("service", ""), timeout)
        status, note = decide(obs, reachable, banner)
        updates.append((obs["key"], status, note))
        if emit:
            emit({"type": "verify", "asset": obs["asset"], "port": obs["port"],
                  "status": status})
    return updates
