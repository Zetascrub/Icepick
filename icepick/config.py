"""Versioned assessment configuration (design §4.1).

One schema, shared by the interactive wizard and the ``scan --config`` path.
Validation happens up front so scope and policy are settled before execution.
"""
from __future__ import annotations

import datetime as _dt
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

from icepick.scope import ScopeError, resolve_scope

CONFIG_VERSION = 1

# Top 100 common TCP ports (nmap-ordered); carried over from the baseline.
TOP_100_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
    143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080,
    20, 69, 123, 137, 138, 161, 389, 631, 1433, 1434,
    3268, 5060, 5061, 8443, 9100, 514, 873, 1900, 3269, 5357,
    49152, 49153, 49154, 8000, 8008, 8081, 8888, 9200, 9300, 5432,
    27017, 6379, 11211, 5672, 15672, 61613, 61614, 1521, 1830, 50000,
    5000, 5001, 8082, 8083, 8084, 8085, 8086, 8087, 8089, 9000,
    9001, 9002, 9090, 9091, 9092, 9093, 9094, 9095, 9096, 9097,
    9098, 9099, 10000, 10001, 10002, 10003, 10004, 10005, 10006, 10007,
    10008, 10009, 10010, 3000, 4000, 4443, 7000, 7001, 7002, 7003,
]

# Scan profiles. v0.1 ships only "safe": service/version detection, no
# intrusive NSE scripts, bounded per-host. More profiles are future work (§11).
PROFILES = {
    "safe": {
        "description": "Service/version detection, no intrusive scripts.",
        # Connect scan (-sT): completes the TCP handshake, so it is reliable
        # through stateful firewalls that silently drop SYN probes, and needs
        # no raw sockets. -sV adds service/version detection. -T4 raises timing
        # parallelism without forcing a packet rate (which would drop responses
        # on a lossy link), so it is safe on a reachable LAN.
        # shortcut: single pass runs -sV across the whole range, so on a full
        # (-p-) scan of a real network a few slow/filtered IoT hosts hit
        # --host-timeout and lose data (measured: 27 hosts full-port 16:52 with
        # -sV vs 9:03 port-only, and 6 vs 2 hosts skipped). The complete fix is
        # two-phase scanning (discover open ports, then -sV only on those);
        # upgrade here when full-port scans of large/IoT-heavy scopes matter.
        "nmap_args": ["-sT", "-sV", "-T4"],
    },
}

CAPABILITIES = {"enumerate_services"}

# Common UDP services worth a quick sweep (nmap needs root for -sU). Kept small:
# UDP scanning is slow, so this is a high-value top set, not a full range.
TOP_UDP_PORTS = [53, 67, 69, 123, 137, 138, 161, 162, 500, 514, 520, 623,
                 1434, 1900, 4500, 5353, 5060, 11211]


class ConfigError(ValueError):
    pass


@dataclass
class Limits:
    host_timeout: int = 900          # per-host nmap budget, seconds
    max_targets: int = 4096


@dataclass
class Scope:
    targets: list[str] = field(default_factory=list)
    exclusions: list[str] = field(default_factory=list)


@dataclass
class AssessmentConfig:
    name: str
    scope: Scope
    assessment_id: str | None = None
    profile: str = "safe"
    capabilities: list[str] = field(default_factory=lambda: ["enumerate_services"])
    ports: str = "top-100"
    udp: bool = False               # also sweep TOP_UDP_PORTS (needs root)
    output_dir: str = "runs"
    limits: Limits = field(default_factory=Limits)
    config_version: int = CONFIG_VERSION

    # ---- construction -------------------------------------------------
    @classmethod
    def from_dict(cls, data: dict) -> AssessmentConfig:
        try:
            scope_raw = data.get("scope") or {}
            scope = Scope(
                targets=list(scope_raw.get("targets", []) or []),
                exclusions=list(scope_raw.get("exclusions", []) or []),
            )
            limits_raw = data.get("limits") or {}
            limits = Limits(
                host_timeout=int(limits_raw.get("host_timeout", 900)),
                max_targets=int(limits_raw.get("max_targets", 4096)),
            )
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"Malformed config: {exc}") from exc
        return cls(
            name=data.get("name") or "unnamed-assessment",
            scope=scope,
            assessment_id=data.get("assessment_id"),
            profile=data.get("profile", "safe"),
            capabilities=list(data.get("capabilities") or ["enumerate_services"]),
            ports=str(data.get("ports", "top-100")),
            udp=bool(data.get("udp", False)),
            output_dir=data.get("output_dir", "runs"),
            limits=limits,
        )

    @classmethod
    def from_yaml(cls, path: str | Path) -> AssessmentConfig:
        p = Path(path).expanduser()
        if not p.is_file():
            raise ConfigError(f"Config file not found: {p}")
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        if not isinstance(data, dict):
            raise ConfigError("Config root must be a mapping")
        return cls.from_dict(data)

    # ---- validation ---------------------------------------------------
    def validate(self) -> None:
        """Raise ConfigError on any invalid setting. Call before running."""
        if self.profile not in PROFILES:
            raise ConfigError(
                f"Unknown profile '{self.profile}'. Available: {sorted(PROFILES)}")
        unknown = set(self.capabilities) - CAPABILITIES
        if unknown:
            raise ConfigError(f"Unknown capabilities: {sorted(unknown)}")
        if not self.capabilities:
            raise ConfigError("No capabilities requested")
        if not self.scope.targets:
            raise ConfigError("Scope has no targets")
        self.port_list()  # raises on a bad port spec
        try:
            self.resolved_targets()  # raises ScopeError on invalid/empty scope
        except ScopeError as exc:
            raise ConfigError(str(exc)) from exc

    # ---- derived values ----------------------------------------------
    def port_list(self) -> list[int]:
        spec = self.ports.strip().lower()
        if spec in ("top-100", "top100", ""):
            return sorted(set(TOP_100_PORTS))
        if spec in ("all", "-", "1-65535"):
            return list(range(1, 65536))
        return _parse_port_spec(self.ports)

    def port_spec_for_nmap(self) -> str:
        # Compact all-ports form keeps the argv small (nmap -p 1-65535).
        if self.ports.strip().lower() in ("all", "-", "1-65535"):
            return "1-65535"
        return ",".join(str(p) for p in self.port_list())

    def udp_port_spec(self) -> str:
        """Comma-separated top UDP ports, or '' when UDP is disabled."""
        return ",".join(str(p) for p in TOP_UDP_PORTS) if self.udp else ""

    def resolved_targets(self) -> list[str]:
        return resolve_scope(self.scope.targets, self.scope.exclusions,
                             limit=self.limits.max_targets)

    def ensure_id(self) -> str:
        if not self.assessment_id:
            self.assessment_id = _make_assessment_id(self.name)
        return self.assessment_id

    def snapshot(self) -> dict:
        """Serialisable config snapshot stored with every run (design §4.4)."""
        data = asdict(self)
        data["assessment_id"] = self.assessment_id
        return data


def _parse_port_spec(spec: str) -> list[int]:
    """Parse "80", "80,443", "8000-8100" or a mix into sorted unique ports."""
    if not spec or not spec.strip():
        raise ConfigError("Empty port specification")
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, _, b = part.partition("-")
            try:
                start, end = int(a), int(b)
            except ValueError:
                raise ConfigError(f"Invalid port range: {part}") from None
            if not (1 <= start <= 65535 and 1 <= end <= 65535):
                raise ConfigError(f"Port range {part} outside 1-65535")
            if start > end:
                raise ConfigError(f"Invalid port range {part} (start > end)")
            ports.update(range(start, end + 1))
        else:
            try:
                port = int(part)
            except ValueError:
                raise ConfigError(f"Invalid port number: {part}") from None
            if not (1 <= port <= 65535):
                raise ConfigError(f"Port {port} outside 1-65535")
            ports.add(port)
    if not ports:
        raise ConfigError("No valid ports in specification")
    return sorted(ports)


def _make_assessment_id(name: str) -> str:
    import secrets

    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "assessment"
    slug = slug[:32]
    stamp = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    return f"{stamp}-{slug}-{secrets.token_hex(2)}"
