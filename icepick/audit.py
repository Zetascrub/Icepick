"""Per-run audit trail: what IcePick did and the choices the operator made.

Timestamped lines are collected during a run and written to ``<output_dir>/icepick.log``
so each assessment's evidence carries a plain-text record of the invocation, the
resolved configuration / interactive choices, and every phase, check, warning and
finding the run emitted. Secrets are never written - the config dict and the event
stream this consumes never carry them.
"""
from __future__ import annotations

import datetime
from pathlib import Path


def _ts() -> str:
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


class AuditLog:
    def __init__(self) -> None:
        self._lines: list[str] = []

    def line(self, text: str) -> None:
        self._lines.append(f"{_ts()}  {text}")

    def choice(self, label: str, value: object) -> None:
        """Record an operator choice / resolved setting."""
        self.line(f"choice: {label} = {value}")

    def event(self, ev: dict) -> None:
        """Record a run event from the engine's emit stream."""
        t = ev.get("type")
        if t == "phase":
            self.line(f"phase: {ev.get('phase')}")
        elif t == "check":
            self.line(f"check: {ev.get('asset')}:{ev.get('port')} "
                      f"{ev.get('check')} -> {ev.get('verdict')}")
        elif t == "warn":
            self.line(f"warn: {ev.get('message')}")
        elif t == "done" and ev.get("status"):
            self.line(f"done: {ev.get('status')}")

    def text(self) -> str:
        return "\n".join(self._lines) + ("\n" if self._lines else "")

    def write(self, path: str | Path) -> None:
        Path(path).write_text(self.text(), encoding="utf-8")
