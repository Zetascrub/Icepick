"""Core data model (design §4.3).

For v0.1 (First Contact) the normalised scan result is a set of Assets, each
carrying the Services discovered on it. The atomic Observations required by the
spec are derived from that single source of truth via ``ScanResult.observations``.

Issue / Finding / Recheck (correlation and verification) are later milestones
and deliberately absent here.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any

from icepick import PARSER_VERSION

# Verification status, kept separate from confidence (design §4.3, §8).
VERIFICATION_STATES = ("not_verified", "suspected", "confirmed", "inconclusive")


def _addr_sort_key(address: str) -> tuple[int, Any]:
    """Sort IPs numerically, hostnames lexically, IPs before names."""
    try:
        return (0, int(ipaddress.ip_address(address)))
    except ValueError:
        return (1, address)


@dataclass
class Service:
    port: int
    protocol: str = "tcp"
    state: str = "open"
    name: str = "unknown"
    product: str | None = None
    version: str | None = None
    extrainfo: str | None = None
    cpes: list[str] = field(default_factory=list)
    tunnel: str | None = None

    @property
    def banner(self) -> str:
        return " ".join(x for x in (self.product, self.version, self.extrainfo) if x)

    def to_dict(self) -> dict:
        return {
            "port": self.port,
            "protocol": self.protocol,
            "state": self.state,
            "name": self.name,
            "product": self.product,
            "version": self.version,
            "extrainfo": self.extrainfo,
            "cpes": list(self.cpes),
            "tunnel": self.tunnel,
            "banner": self.banner or None,
        }


@dataclass
class Asset:
    address: str
    hostname: str | None = None
    status: str = "up"
    services: list[Service] = field(default_factory=list)
    timed_out: bool = False  # nmap aborted this host (--host-timeout hit)

    def to_dict(self) -> dict:
        return {
            "address": self.address,
            "hostname": self.hostname,
            "status": self.status,
            "timed_out": self.timed_out,
            "services": [s.to_dict() for s in sorted(
                self.services, key=lambda s: (s.port, s.protocol))],
        }


@dataclass
class ScanResult:
    """Normalised, deterministic output of a capability run."""

    assets: list[Asset] = field(default_factory=list)
    parser_version: int = PARSER_VERSION

    def to_dict(self) -> dict:
        return {
            "parser_version": self.parser_version,
            "assets": [a.to_dict() for a in sorted(
                self.assets, key=lambda a: _addr_sort_key(a.address))],
        }

    def observations(self, source_execution: str = "") -> list[dict]:
        """Atomic assertions, one per discovered service (design §4.3, §9.7).

        A version is a hint, not a confirmed fact, so service observations are
        marked ``suspected`` (design §8); the open-port state itself is
        ``confirmed`` by the connect probe.
        """
        obs: list[dict] = []
        for asset in sorted(self.assets, key=lambda a: _addr_sort_key(a.address)):
            for svc in sorted(asset.services, key=lambda s: (s.port, s.protocol)):
                obs.append({
                    "asset": asset.address,
                    "hostname": asset.hostname,
                    "port": svc.port,
                    "protocol": svc.protocol,
                    "state": svc.state,
                    "service": svc.name,
                    "product": svc.product,
                    "version": svc.version,
                    "cpes": list(svc.cpes),
                    "banner": svc.banner or None,
                    "confidence": "suspected" if svc.version else "confirmed",
                    # Verification is separate from confidence (design §4.3) and
                    # starts unverified; the verify step (v0.2) sets it.
                    "verification": "not_verified",
                    "source_execution": source_execution,
                })
        return obs

    @property
    def service_count(self) -> int:
        return sum(len(a.services) for a in self.assets)

    @property
    def timed_out_assets(self) -> list[str]:
        """Addresses whose scan nmap aborted before completing (incomplete)."""
        return [a.address for a in self.assets if a.timed_out]


@dataclass
class Execution:
    """A single tool invocation with full provenance (design §4.3, §4.4)."""

    id: str
    module: str
    tool: str
    tool_version: str
    argv: list[str]
    started_at: str
    ended_at: str
    exit_code: int | None
    status: str
    stdout_sha256: str | None = None
    raw_outputs: list[dict] = field(default_factory=list)  # {path, sha256}
    stderr_path: str | None = None
    env: dict = field(default_factory=dict)  # redacted
    message: str | None = None

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "module": self.module,
            "tool": self.tool,
            "tool_version": self.tool_version,
            "argv": list(self.argv),
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "exit_code": self.exit_code,
            "status": self.status,
            "stdout_sha256": self.stdout_sha256,
            "raw_outputs": self.raw_outputs,
            "stderr_path": self.stderr_path,
            "env": self.env,
            "message": self.message,
        }
