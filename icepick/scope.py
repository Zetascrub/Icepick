"""Target validation and scope resolution (design §4.1, §9.3).

Scope is resolved and validated *before* any tool runs; invalid or out-of-scope
targets are rejected here, failing closed on ambiguity. No automatic expansion
into assets beyond the authorised set.
"""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path

MAX_EXPANDED_TARGETS = 4096

_HOSTNAME = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)


class ScopeError(ValueError):
    """Raised when a target is invalid or resolution would exceed limits."""


def validate_target(target: str) -> bool:
    """True if *target* is a valid IPv4/IPv6 address or hostname."""
    if not target or len(target) > 253:
        return False
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        pass
    # A dotted all-numeric string that isn't a valid IP (e.g. "999.999.999.999"
    # or "1.2.3") must not slip through the hostname pattern.
    if target.replace(".", "").isdigit():
        return False
    return bool(_HOSTNAME.match(target))


def expand_targets(targets: list[str], limit: int = MAX_EXPANDED_TARGETS) -> list[str]:
    """Expand CIDR networks to hosts; validate plain IPs/hostnames.

    Order is preserved and duplicates kept out. Raises ScopeError on an invalid
    entry or if the result would exceed *limit* hosts (fail closed).
    """
    out: list[str] = []
    seen: set[str] = set()

    def _add(addr: str) -> None:
        if addr in seen:
            return
        if len(out) >= limit:
            raise ScopeError(f"Target limit is {limit} hosts")
        seen.add(addr)
        out.append(addr)

    for raw in targets:
        target = raw.strip()
        if not target or target.startswith("#"):
            continue
        if "/" in target:
            try:
                net = ipaddress.ip_network(target, strict=False)
            except ValueError as exc:
                raise ScopeError(f"Invalid network target: {target}") from exc
            hosts = list(net.hosts()) or [net.network_address]  # /32 and /128
            if len(out) + len(hosts) > limit:
                raise ScopeError(f"Target limit is {limit} hosts")
            for ip in hosts:
                _add(str(ip))
        else:
            if not validate_target(target):
                raise ScopeError(f"Invalid target: {target}")
            _add(target)
    return out


def read_scope_file(path: str | Path) -> list[str]:
    """Read targets from a scope file (one per line, '#' comments allowed)."""
    p = Path(path).expanduser()
    if not p.is_file():
        raise ScopeError(f"Scope file not found: {p}")
    lines = [ln.strip() for ln in p.read_text(encoding="utf-8").splitlines()]
    return [ln for ln in lines if ln and not ln.startswith("#")]


def resolve_scope(targets: list[str], exclusions: list[str] | None = None,
                  limit: int = MAX_EXPANDED_TARGETS) -> list[str]:
    """Return the validated, in-scope host list to scan.

    Exclusions are expanded and removed. Raises ScopeError if nothing remains.
    """
    included = expand_targets(targets, limit=limit)
    excluded = set(expand_targets(exclusions or [], limit=limit))
    resolved = [t for t in included if t not in excluded]
    if not resolved:
        raise ScopeError("No in-scope targets after applying exclusions")
    return resolved
