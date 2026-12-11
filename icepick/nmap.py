"""Nmap service-enumeration module - the v0.1 `enumerate_services` capability.

Builds a bounded nmap argv (no shell interpolation), runs it with a hard
timeout, preserves raw XML + stderr as evidence, and parses the XML into
normalised host/port/service observations.
"""
from __future__ import annotations

import datetime as _dt
import re
import shutil
import subprocess
import threading
import xml.etree.ElementTree as ET
from functools import lru_cache

from icepick.contract import Dependency, ModuleContext, ModuleResult
from icepick.model import Asset, Execution, ScanResult, Service

_PERCENT = re.compile(r"About ([\d.]+)% done")
_INSTALL_HINT = ("Install nmap: `apt install nmap` (Debian/Kali/Exegol) or "
                 "`dnf install nmap` (Fedora/Nobara).")


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


@lru_cache(maxsize=1)
def nmap_version() -> str | None:
    """Return the nmap version string, or None if nmap is unavailable.

    Cached: the binary does not change within a run, and this is called several
    times per scan (dependency check, execution record, checks).
    """
    if not shutil.which("nmap"):
        return None
    try:
        out = subprocess.run(["nmap", "--version"], capture_output=True,
                             text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    m = re.search(r"Nmap version (\S+)", out.stdout)
    return m.group(1) if m else out.stdout.splitlines()[0].strip() or "unknown"


def parse_nmap_xml(xml_text: str) -> ScanResult:
    """Parse nmap XML into a normalised ScanResult (design §9.7).

    Deterministic: given the same XML it returns equal content. Raises
    ET.ParseError on malformed XML so the caller can record a partial failure.
    """
    root = ET.fromstring(xml_text)
    assets: list[Asset] = []
    for host in root.findall("host"):
        addr = None
        for a in host.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                addr = a.get("addr")
                break
        if addr is None:
            addr_elem = host.find("address")
            addr = addr_elem.get("addr") if addr_elem is not None else None
        if not addr:
            continue

        hostname = None
        hn = host.find("hostnames/hostname")
        if hn is not None:
            hostname = hn.get("name")

        status_elem = host.find("status")
        status = status_elem.get("state", "up") if status_elem is not None else "up"
        timed_out = host.get("timedout") == "true"

        services: list[Service] = []
        for port_elem in host.findall("ports/port"):
            state_elem = port_elem.find("state")
            if state_elem is None or state_elem.get("state") != "open":
                continue
            svc_elem = port_elem.find("service")
            name = "unknown"
            product = version = extrainfo = tunnel = None
            cpes: list[str] = []
            if svc_elem is not None:
                name = svc_elem.get("name", "unknown")
                tunnel = svc_elem.get("tunnel")
                if tunnel == "ssl" and name == "http":
                    name = "https"
                product = svc_elem.get("product")
                version = svc_elem.get("version")
                extrainfo = svc_elem.get("extrainfo")
                cpes = [c.text for c in svc_elem.findall("cpe") if c.text]
            services.append(Service(
                port=int(port_elem.get("portid")),
                protocol=port_elem.get("protocol", "tcp"),
                state="open",
                name=name,
                product=product,
                version=version,
                extrainfo=extrainfo,
                cpes=cpes,
                tunnel=tunnel,
            ))
        assets.append(Asset(address=addr, hostname=hostname, status=status,
                            services=services, timed_out=timed_out))
    return ScanResult(assets=assets)


# Below this host count a ping pre-pass isn't worth the extra nmap round-trip.
_DISCOVERY_MIN_HOSTS = 8


class NmapServiceEnum:
    id = "nmap_service_enum"
    version = "0.1.0"
    capabilities = ("enumerate_services",)
    required_tools = ("nmap",)

    def dependencies(self) -> list[Dependency]:
        ver = nmap_version()
        return [Dependency("nmap", present=ver is not None, version=ver,
                          hint=None if ver else _INSTALL_HINT)]

    def _build_argv(self, ctx: ModuleContext, targets_file: str, *,
                    ports: str | None = None, discover_only: bool = False) -> list[str]:
        port_arg = ctx.ports if ports is None else ports
        if discover_only:
            # Phase 1 (two-phase scan): fast TCP port discovery, no -sV.
            # --min-rate/--max-retries push probes through filtered hosts so slow
            # IoT devices don't burn the whole --host-timeout before any port is
            # found; the connect scan (-sT) still confirms each open port with a
            # full handshake, so a forced rate can't invent one. A profile may
            # override this (e.g. "gentle" drops the forced rate).
            flags = list(ctx.discover_args) or [
                "-sT", "-T4", "--min-rate", "1000", "--max-retries", "2"]
        else:
            flags = list(ctx.profile_args)
            if ctx.udp_ports:
                # Combined TCP+UDP: -sU alongside the connect scan, mixed T:/U:.
                flags.append("-sU")
                port_arg = f"T:{port_arg},U:{ctx.udp_ports}"
        return ["nmap", *flags, "-p", port_arg,
                "--host-timeout", f"{ctx.host_timeout}s",
                "--stats-every", "2s", "-oX", "-", "-iL", targets_file]

    def _scan_pass(self, ctx: ModuleContext, argv: list[str], suffix: str):
        """Run one nmap pass; return (result, execution, status, message, timed_out).
        Does not emit 'service' events - the caller does, for the final result."""
        exec_id = f"{self.id}-{suffix}-{ctx.run_id}" if suffix else f"{self.id}-{ctx.run_id}"
        ws = ctx.workspace
        overall_timeout = ctx.host_timeout * len(ctx.targets) + 120
        ctx.emit({"type": "command", "argv": argv})
        started = _now()
        stdout, stderr, exit_code, timed_out = self._invoke(argv, overall_timeout, ctx)
        ended = _now()
        xml_rel, xml_sha = ws.write_evidence(self.id, f"{exec_id}.xml",
                                             stdout.encode("utf-8", "replace"))
        err_rel, _ = ws.write_evidence(self.id, f"{exec_id}.stderr",
                                       stderr.encode("utf-8", "replace"))
        result = ScanResult()
        parse_msg = None
        if stdout.strip():
            try:
                result = parse_nmap_xml(stdout)
            except ET.ParseError as exc:
                parse_msg = f"XML parse error: {exc}"
                ctx.emit({"type": "error", "message": parse_msg})
        stalled = result.timed_out_assets
        if timed_out:
            status = "partial" if result.assets else "failed"
            message = f"nmap wall-clock timeout after {overall_timeout}s"
        elif stalled:
            # nmap exits 0 even when it aborts a host on --host-timeout; the
            # host's ports are then incomplete, so never call this "completed".
            status = "partial"
            message = (f"host(s) {', '.join(stalled)} hit --host-timeout "
                       f"({ctx.host_timeout}s); results incomplete - raise host_timeout")
        elif exit_code == 0:
            status = "completed"
            message = None
        else:
            status = "partial" if result.assets else "failed"
            message = f"nmap exited {exit_code}"
        message = message or parse_msg
        execution = Execution(
            id=exec_id, module=self.id, tool="nmap",
            tool_version=nmap_version() or "unknown", argv=argv,
            started_at=started, ended_at=ended, exit_code=exit_code, status=status,
            stdout_sha256=xml_sha, raw_outputs=[{"path": xml_rel, "sha256": xml_sha}],
            stderr_path=err_rel,
            env={"privileged": _is_privileged(), "nmap_path": shutil.which("nmap")},
            message=message)
        return result, execution, status, message, timed_out

    def run(self, ctx: ModuleContext) -> ModuleResult:
        ws = ctx.workspace
        targets_path = ws.path("evidence", self.id, f"targets-{ctx.run_id}.txt")
        targets_path.parent.mkdir(parents=True, exist_ok=True)
        targets_path.write_text("\n".join(ctx.targets) + "\n", encoding="utf-8")
        tf = str(targets_path)

        # Large scope: ping-sweep first so the heavy scan only touches responding
        # hosts. Without it, host_timeout * targets budgets hours for a mostly-dead
        # /24 and every live host still gets a full -sV pass. Only narrow to a strict
        # subset (never to zero), so a scope where discovery finds all/none is scanned
        # whole. shortcut: a host that blocks every -sn probe but has open ports is
        # dropped - raise _DISCOVERY_MIN_HOSTS or pass a smaller scope to force a full
        # scan of such a target.
        if len(ctx.targets) >= _DISCOVERY_MIN_HOSTS:
            live = self._discover_live(ctx, tf)
            if live is not None and 0 < len(live) < len(ctx.targets):
                ctx.emit({"type": "phase", "phase": "discovery",
                          "message": f"{len(live)} of {len(ctx.targets)} host(s) responding"})
                ctx.targets = live
                targets_path.write_text("\n".join(live) + "\n", encoding="utf-8")

        ctx.emit({"type": "phase", "phase": "scan",
                  "message": f"Enumerating services on {len(ctx.targets)} target(s)"})

        # Two-phase TCP scan: discover open ports fast (no -sV), then version-scan
        # only those ports. -sV across a full range makes slow hosts hit the
        # host-timeout and lose data; confining it to open ports avoids that and
        # is much faster. UDP uses a small top-set, so it stays single-pass.
        if not ctx.udp_ports:
            r1, ex1, st1, msg1, _ = self._scan_pass(
                ctx, self._build_argv(ctx, tf, discover_only=True), "disco")
            open_ports = sorted({svc.port for a in r1.assets for svc in a.services})
            if st1 != "failed" and open_ports:
                port_list = ",".join(str(p) for p in open_ports)
                r2, ex2, st2, msg2, _ = self._scan_pass(
                    ctx, self._build_argv(ctx, tf, ports=port_list), "svc")
                status = "partial" if "partial" in (st1, st2) else st2
                message = "; ".join(m for m in (msg1, msg2) if m) or None
                self._emit_services(ctx, r2)
                return ModuleResult(result=r2, executions=[ex1, ex2],
                                    status=status, message=message)
            # No open ports anywhere (or discovery failed): phase 1 stands.
            self._emit_services(ctx, r1)
            return ModuleResult(result=r1, executions=[ex1], status=st1, message=msg1)

        r, ex, st, msg, _ = self._scan_pass(ctx, self._build_argv(ctx, tf), "")
        self._emit_services(ctx, r)
        return ModuleResult(result=r, executions=[ex], status=st, message=msg)

    def _discover_live(self, ctx: ModuleContext, tf: str) -> list[str] | None:
        """Fast ping/ARP sweep (-sn) to find responding hosts; returns their
        addresses, or None if discovery failed (caller then scans the full list)."""
        argv = ["nmap", "-sn", "-T4", "--stats-every", "5s", "-oX", "-", "-iL", tf]
        ctx.emit({"type": "command", "argv": argv})
        overall = min(len(ctx.targets) * 2 + 60, 1800)
        stdout, _stderr, _rc, timed_out = self._invoke(argv, overall, ctx)
        if timed_out or not stdout.strip():
            return None
        try:
            res = parse_nmap_xml(stdout)
        except ET.ParseError:
            return None
        return [a.address for a in res.assets if a.status == "up"]

    @staticmethod
    def _emit_services(ctx: ModuleContext, result: ScanResult) -> None:
        for asset in result.assets:
            for svc in asset.services:
                ctx.emit({"type": "service", "asset": asset.address,
                          "port": svc.port, "name": svc.name})

    def _invoke(self, argv: list[str], timeout: int,
                ctx: ModuleContext) -> tuple[str, str, int | None, bool]:
        """Run nmap, streaming stderr for progress. Returns (stdout, stderr, rc, timed_out)."""
        try:
            proc = subprocess.Popen(
                argv, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        except OSError as exc:
            return "", f"failed to launch nmap: {exc}", None, False

        stderr_lines: list[str] = []

        def _pump_stderr() -> None:
            assert proc.stderr is not None
            for line in proc.stderr:
                stderr_lines.append(line)
                m = _PERCENT.search(line)
                if m:
                    ctx.emit({"type": "progress",
                              "fraction": float(m.group(1)) / 100.0,
                              "label": line.strip()})

        t = threading.Thread(target=_pump_stderr, daemon=True)
        t.start()

        def _watch_cancel() -> None:
            while proc.poll() is None:
                if ctx.cancel.wait(0.5):
                    proc.terminate()
                    return

        watcher = threading.Thread(target=_watch_cancel, daemon=True)
        watcher.start()

        timed_out = False
        try:
            stdout, _ = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.kill()
            stdout, _ = proc.communicate()
        t.join(timeout=2)
        return stdout, "".join(stderr_lines), proc.returncode, timed_out


def _is_privileged() -> bool:
    import os

    return getattr(os, "geteuid", lambda: 1)() == 0
