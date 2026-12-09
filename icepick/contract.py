"""The module/adapter contract (design §4.2).

A capability module declares what it provides and what it needs, checks its
dependencies, and runs against a validated context, emitting events and
returning normalised observations plus execution provenance. The orchestrator
owns scheduling, scope and lifecycle; a module owns one tool's invocation and
parsing.
"""
from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from icepick.model import Execution, ScanResult
from icepick.workspace import Workspace

# An event is a small dict with a "type" key; see dashboard.py for the vocabulary.
Emit = Callable[[dict], None]


@dataclass
class Dependency:
    name: str              # executable, e.g. "nmap"
    present: bool
    version: str | None = None
    hint: str | None = None  # how to install when missing


@dataclass
class ModuleContext:
    assessment_id: str
    targets: list[str]     # already scope-validated and expanded
    profile: str
    profile_args: list[str]
    ports: str             # nmap port spec, e.g. "22,80,443"
    host_timeout: int
    workspace: Workspace
    emit: Emit
    run_id: str = "r1"     # unique per run; keeps rechecks' evidence distinct
    udp_ports: str = ""    # top UDP ports to add with -sU (root only); "" = off
    discover_args: list[str] = field(default_factory=list)  # phase-1 override; [] = default
    cancel: threading.Event = field(default_factory=threading.Event)


@dataclass
class ModuleResult:
    result: ScanResult
    executions: list[Execution]
    status: str            # completed | partial | failed
    message: str | None = None


@runtime_checkable
class Module(Protocol):
    id: str
    version: str
    capabilities: tuple[str, ...]
    required_tools: tuple[str, ...]

    def dependencies(self) -> list[Dependency]: ...
    def run(self, ctx: ModuleContext) -> ModuleResult: ...
