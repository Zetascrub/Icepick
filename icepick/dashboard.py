"""Readable terminal dashboard (design §5, §9.5).

Subscribes to engine events and renders a compact single-screen status plus a
final summary. It only consumes events, so the engine never depends on it; with
no TTY (or --quiet) it degrades to plain line output.
"""
from __future__ import annotations

import time

from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from icepick import __codename__, __version__

_SEV = {"open": "cyan"}


class Dashboard:
    """Pass ``.handle`` as the engine's ``emit`` callback."""

    def __init__(self, quiet: bool = False, console: Console | None = None):
        self.console = console or Console()
        self.quiet = quiet or not self.console.is_terminal
        self.name = ""
        self.phase = "starting"
        self.message = ""
        self.fraction: float | None = None
        self.targets = 0
        self.ports = 0
        self.services: list[tuple[str, int, str]] = []
        self.deps: list[dict] = []
        self.errors: list[str] = []
        self.started = time.monotonic()
        self._live: Live | None = None

    # ---- lifecycle ----------------------------------------------------
    def __enter__(self) -> Dashboard:
        if not self.quiet:
            self._live = Live(self._render(), console=self.console,
                              refresh_per_second=8, transient=False)
            self._live.__enter__()
        return self

    def __exit__(self, *exc) -> None:
        if self._live is not None:
            self._live.update(self._render())
            self._live.__exit__(*exc)
            self._live = None

    # ---- event sink ---------------------------------------------------
    def handle(self, ev: dict) -> None:
        kind = ev.get("type")
        if kind == "start":
            self.name = ev.get("name", "")
            self.targets = ev.get("targets", 0)
            self.ports = ev.get("ports", 0)
            self.phase = "scope validated"
        elif kind == "deps":
            self.deps = ev.get("dependencies", [])
        elif kind == "phase":
            self.phase = ev.get("phase", self.phase)
            self.message = ev.get("message", "")
        elif kind == "command":
            self.message = " ".join(ev.get("argv", []))
        elif kind == "progress":
            self.fraction = ev.get("fraction")
            self.message = ev.get("label", self.message)
        elif kind == "service":
            self.services.append((ev["asset"], ev["port"], ev["name"]))
        elif kind == "error":
            self.errors.append(ev.get("message", ""))
        elif kind == "done":
            self.phase = f"done ({ev.get('status')})"
            self.fraction = 1.0

        if self._live is not None:
            self._live.update(self._render())
        elif self.quiet and kind in ("deps", "phase", "service", "error", "done"):
            self._print_plain(ev)

    # ---- rendering ----------------------------------------------------
    def _render(self):
        elapsed = int(time.monotonic() - self.started)
        header = Text()
        header.append("ICEPICK ", style="bold cyan")
        header.append(f"v{__version__} · {__codename__}\n", style="dim")
        header.append(f"{self.name}\n", style="bold")

        status = Table.grid(padding=(0, 2))
        status.add_row("Phase:", Text(self.phase, style="yellow"))
        pct = f"{self.fraction * 100:4.0f}%" if self.fraction is not None else "  — "
        status.add_row("Progress:", f"{pct}   elapsed {elapsed}s")
        status.add_row("Scope:", f"{self.targets} target(s), {self.ports} port(s)")
        status.add_row("Services:", str(len(self.services)))
        if self.message:
            status.add_row("Now:", Text(self.message[:70], style="dim"))

        deps = Text()
        for d in self.deps:
            ok = d.get("present")
            deps.append(f"{d['name']}", style="green" if ok else "red")
            deps.append(f" {('v' + d['version']) if ok else 'missing'}  ", style="dim")

        recent = Table.grid(padding=(0, 1))
        for asset, port, name in self.services[-8:]:
            recent.add_row(Text(f"{asset}:{port}", style="cyan"), Text(name, style="green"))

        body = [header, status]
        if deps.plain:
            body.append(deps)
        if self.services:
            body.append(Text("recent services", style="dim"))
            body.append(recent)
        for e in self.errors[-3:]:
            body.append(Text(f"! {e}", style="red"))
        return Panel(Group(*body), border_style="cyan", title="mission control")

    def _print_plain(self, ev: dict) -> None:
        kind = ev["type"]
        if kind == "deps":
            for d in ev["dependencies"]:
                state = (f"v{d['version']}" if d.get("present")
                         else "MISSING — " + (d.get("hint") or ""))
                self.console.print(f"[dep] {d['name']}: {state}")
        elif kind == "phase":
            self.console.print(f"[phase] {ev.get('message', ev.get('phase'))}")
        elif kind == "service":
            self.console.print(f"[svc] {ev['asset']}:{ev['port']} {ev['name']}")
        elif kind == "error":
            self.console.print(f"[error] {ev.get('message')}")
        elif kind == "done":
            self.console.print(
                f"[done] {ev['status']}: {ev['services']} service(s) on "
                f"{ev['assets']} host(s) -> {ev['output_dir']}")

    def final_summary(self, assessment) -> None:
        """Print a closing summary table after the Live context exits."""
        data = assessment.to_dict()
        table = Table(title=f"Results — {data['name']} [{data['status']}]",
                      border_style="cyan")
        table.add_column("Host", style="cyan")
        table.add_column("Port")
        table.add_column("Service", style="green")
        table.add_column("Product / version", style="dim")
        for asset in data["assets"]:
            for s in asset["services"]:
                pv = " ".join(x for x in (s.get("product"), s.get("version")) if x)
                table.add_row(asset["address"], f"{s['port']}/{s['protocol']}",
                              s["name"], pv)
        if data["assets"]:
            self.console.print(table)
        self.console.print(f"[bold]Output:[/bold] {data.get('output_dir', assessment.output_dir)}")
        self.console.print(
            f"  summary.md · assessment.json · evidence/  "
            f"({len(data['observations'])} observation(s))")
