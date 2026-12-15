"""Readable terminal dashboard (design §5, §9.5).

Subscribes to engine events and renders a compact single-screen status plus a
final summary. It only consumes events, so the engine never depends on it; with
no TTY (or --quiet) it degrades to plain line output.

A background ticker re-renders a few times a second so the clock, spinner and
progress bar stay alive even during long single tool runs that emit no events
(e.g. a 2-minute nuclei pass) - the screen never looks frozen.
"""
from __future__ import annotations

import threading
import time

from rich import box
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from icepick import __codename__, __version__

# Cyberpunk palette - neon on the terminal's own background.
_NEON = "bright_cyan"
_HOT = "bright_magenta"
_LIVE = "bright_green"
_DIM = "grey42"
_WARN = "bright_yellow"
_BAD = "bright_red"

_SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
_BAR_W = 26
# The ordered deep stages run_deep emits as `phase` events, matched by PREFIX of the
# actual emitted string (self-announcing stages emit their own text, e.g.
# "SMB share spider", "kerberos AS-REQ probe (69 principals)"). Keep these in sync with
# engine.run_deep's emitted phases, or the live stage counter [n/N] stalls or vanishes on
# the stages that don't match (the slow crack/authed tail is why this matters).
_DEEP_STAGES = ("web recon", "service checks", "follow-up", "research",
                "SMB share spider", "DB loot", "kerberos AS-REQ probe", "crack",
                "AD authed enum", "SMB authed enum", "kerberoast")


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
        self.total: int | None = None       # jobs in the current stage, if known
        self.completed = 0                   # jobs finished in the current stage
        self.stage_idx: int | None = None    # index into _DEEP_STAGES, if matched
        self.services: list[tuple[str, int, str]] = []
        self.activity: list[tuple[str, str]] = []   # (text, style) recent feed
        self.deps: list[dict] = []
        self.errors: list[str] = []
        self.started = time.monotonic()
        self._tick = 0
        self._live: Live | None = None
        self._stop = threading.Event()
        self._ticker: threading.Thread | None = None

    # ---- lifecycle ----------------------------------------------------
    def __enter__(self) -> Dashboard:
        if not self.quiet:
            self._live = Live(self._render(), console=self.console,
                              refresh_per_second=10, transient=False)
            self._live.__enter__()
            self._ticker = threading.Thread(target=self._animate, daemon=True)
            self._ticker.start()
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        if self._ticker is not None:
            self._ticker.join(timeout=1)
            self._ticker = None
        if self._live is not None:
            self._live.update(self._render())
            self._live.__exit__(*exc)
            self._live = None

    def _animate(self) -> None:
        """Re-render on a timer so time-based UI (clock/spinner/bar) keeps moving
        between events. Guarded so a render hiccup never kills the run."""
        while not self._stop.wait(0.12):
            self._tick += 1
            try:
                if self._live is not None:
                    self._live.update(self._render())
            except Exception:  # noqa: BLE001 - the UI must never break the scan
                pass

    # ---- event sink ---------------------------------------------------
    def handle(self, ev: dict) -> None:
        kind = ev.get("type")
        if kind == "start":
            self.name = ev.get("name", self.name)
            self.targets = ev.get("targets", 0)
            self.ports = ev.get("ports", 0)
            self.total = ev.get("ports") or None   # stage job count (deep) / ports
            self.completed = 0
            if self.phase == "starting":
                self.phase = "scope validated"
        elif kind == "deps":
            self.deps = ev.get("dependencies", [])
        elif kind == "phase":
            self.phase = ev.get("phase", self.phase)
            self.message = ev.get("message", "")
            self.fraction = None
            self.total = None
            self.completed = 0
            self.stage_idx = next(
                (i for i, s in enumerate(_DEEP_STAGES) if self.phase.startswith(s)), None)
        elif kind == "command":
            self.message = " ".join(ev.get("argv", []))
        elif kind == "progress":
            self.fraction = ev.get("fraction")
            self.message = ev.get("label", self.message)
        elif kind == "service":
            self.services.append((ev["asset"], ev["port"], ev["name"]))
            self._log(f"◉ {ev['asset']}:{ev['port']} {ev['name']}", _NEON)
        elif kind == "check":
            self.completed += 1
            v = ev.get("verdict", "")
            style = _LIVE if v == "confirmed" else _DIM
            mark = "✔" if v == "confirmed" else "·"
            self._log(f"{mark} {ev.get('check')} @ {ev['asset']}:{ev['port']} [{v}]", style)
        elif kind in ("web", "verify"):
            self.completed += 1
            self._log(f"▸ {kind} @ {ev.get('asset')}:{ev.get('port')}", _DIM)
        elif kind == "research":
            self.completed += 1
            self._log(f"⌕ {ev.get('product')} {ev.get('version') or ''} "
                      f"→ {ev.get('hits', 0)} exploit(s)", _HOT)
        elif kind == "warn":
            self.errors.append(ev.get("message", ""))
        elif kind == "error":
            self.errors.append(ev.get("message", ""))
        elif kind == "done":
            self.phase = f"done ({ev.get('status')})"
            self.fraction = 1.0
            self.stage_idx = None

        if self._live is not None:
            self._live.update(self._render())
        elif self.quiet and kind in ("deps", "phase", "service", "check", "warn", "error", "done"):
            self._print_plain(ev)

    def _log(self, text: str, style: str) -> None:
        self.activity.append((text, style))
        del self.activity[:-8]   # keep the last 8

    # ---- rendering ----------------------------------------------------
    def _bar(self) -> Text:
        """Determinate bar from an explicit fraction or stage completion;
        otherwise an animated 'scanning' sweep so progress is never a dead bar."""
        frac = self.fraction
        if frac is None and self.total:
            frac = min(self.completed / self.total, 1.0)
        bar = Text()
        bar.append("▐", style=_HOT)
        if frac is not None:
            filled = int(frac * _BAR_W)
            bar.append("█" * filled, style=_LIVE)
            bar.append("░" * (_BAR_W - filled), style=_DIM)
            bar.append("▌", style=_HOT)
            bar.append(f" {frac * 100:3.0f}%", style=_NEON)
            if self.total:
                bar.append(f"  {self.completed}/{self.total}", style=_DIM)
        else:
            pos = self._tick % _BAR_W
            cells = ["░"] * _BAR_W
            for off, ch in ((0, "█"), (-1, "▓"), (-2, "▒")):
                cells[(pos + off) % _BAR_W] = ch
            for ch in cells:
                bar.append(ch, style=_LIVE if ch != "░" else _DIM)
            bar.append("▌", style=_HOT)
            bar.append("  SCANNING", style=f"{_NEON} blink")
        return bar

    def _phase_text(self) -> Text:
        t = Text()
        if self.stage_idx is not None:
            t.append(f"[{self.stage_idx + 1}/{len(_DEEP_STAGES)}] ", style=_HOT)
        t.append(self.phase.upper(), style=f"bold {_WARN}")
        return t

    def _render(self):
        spin = _SPINNER[self._tick % len(_SPINNER)]
        elapsed = int(time.monotonic() - self.started)
        running = not self.phase.startswith("done")

        header = Text()
        header.append("▞▞ ", style=_HOT)
        header.append("I C E P I C K", style=f"bold {_NEON}")
        header.append(" ▞▞ ", style=_HOT)
        header.append(f"v{__version__} · {__codename__}\n", style=_DIM)
        header.append(self.name or "-", style=f"bold {_HOT}")

        status = Table.grid(padding=(0, 2))
        status.add_row(Text("[ PHASE ]", style=_NEON), self._phase_text())
        status.add_row(Text("[ PROG  ]", style=_NEON), self._bar())
        status.add_row(Text("[ CLOCK ]", style=_NEON),
                       Text(f"{elapsed // 60:02d}:{elapsed % 60:02d} elapsed", style=_LIVE))
        status.add_row(Text("[ SCOPE ]", style=_NEON),
                       Text(f"{self.targets} host(s) · {self.ports} port(s) · "
                            f"{len(self.services)} service(s)", style=_DIM))
        if self.message:
            now = Text()
            now.append(f"{spin if running else '■'} ", style=_LIVE)
            now.append(self.message[:64], style=_DIM)
            if running and self._tick % 2:
                now.append("█", style=_LIVE)
            status.add_row(Text("[ NOW   ]", style=_NEON), now)

        deps = Text()
        for d in self.deps:
            ok = d.get("present")
            deps.append(f"{d['name']}", style=_LIVE if ok else _BAD)
            deps.append(f"{('·v' + d['version']) if ok else ':missing'} ", style=_DIM)

        feed = Table.grid()
        for text, style in self.activity:
            feed.add_row(Text(text, style=style))

        body = [header, Text("━" * 46, style=_DIM), status]
        if deps.plain:
            body += [Text("[ TOOLS ]", style=_NEON), deps]
        if self.activity:
            body += [Text("[ FEED  ]", style=_NEON), feed]
        for e in self.errors[-3:]:
            body.append(Text(f"⚠ {e}", style=_WARN))
        return Panel(Group(*body), border_style=_HOT, box=box.DOUBLE,
                     title="// MISSION CONTROL //", title_align="left",
                     subtitle=f"[{_DIM}]⟩ live[/]", subtitle_align="right")

    def _print_plain(self, ev: dict) -> None:
        kind = ev["type"]
        lines: list[str] = []
        if kind == "deps":
            for d in ev["dependencies"]:
                state = (f"v{d['version']}" if d.get("present")
                         else "MISSING - " + (d.get("hint") or ""))
                lines.append(f"[dep] {d['name']}: {state}")
        elif kind == "phase":
            lines.append(f"[phase] {ev.get('message', ev.get('phase'))}")
        elif kind == "service":
            lines.append(f"[svc] {ev['asset']}:{ev['port']} {ev['name']}")
        elif kind == "check":
            lines.append(f"[check] {ev.get('asset', '')}:{ev.get('port', '')} "
                         f"{ev.get('check', '')} -> {ev.get('verdict', '')}")
        elif kind in ("warn", "error"):
            lines.append(f"[{kind}] {ev.get('message')}")
        elif kind == "done" and "services" in ev:
            # Only the assessment summary carries service/host counts; the deep
            # stages also emit bare "done" events - skip those (they're noise).
            lines.append(f"[done] {ev['status']}: {ev['services']} service(s) on "
                         f"{ev.get('assets', '?')} host(s) -> {ev['output_dir']}")
        # markup=False: the bracket labels are literal text, not rich style tags
        # (otherwise "[phase] scan" renders as " scan", eating the label).
        for line in lines:
            self.console.print(line, markup=False, highlight=False)

    def final_summary(self, assessment) -> None:
        """Print a closing summary table after the Live context exits."""
        data = assessment.to_dict()
        table = Table(title=f"// RESULTS - {data['name']} [{data['status']}] //",
                      border_style=_HOT, box=box.DOUBLE)
        table.add_column("Host", style=_NEON)
        table.add_column("Port")
        table.add_column("Service", style=_LIVE)
        table.add_column("Product / version", style=_DIM)
        for asset in data["assets"]:
            for s in asset["services"]:
                pv = " ".join(x for x in (s.get("product"), s.get("version")) if x)
                table.add_row(asset["address"], f"{s['port']}/{s['protocol']}",
                              s["name"], pv)
        if data["assets"]:
            self.console.print(table)
        self.console.print(f"[bold]Output:[/bold] {data.get('output_dir', assessment.output_dir)}")
        self.console.print(
            f"  report.html · summary.md · assessment.json · evidence/  "
            f"({len(data['observations'])} observation(s))")
