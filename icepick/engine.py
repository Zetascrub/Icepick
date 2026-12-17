"""Assessment orchestrator (design §4, §9).

Validates config and scope, checks dependencies, schedules the requested
capability modules, collects observations with provenance, and writes exports.
The engine emits events but does not depend on any UI (design §5).
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from icepick import (
    __codename__,
    __version__,
    ad_enum,
    checks,
    crack,
    harvest,
    hashes,
    kali_tools,
    kerberos,
    smb_enum,
    tools,
    verify,
    webrecon,
)
from icepick.config import PROFILES, AssessmentConfig
from icepick.contract import Dependency, Emit, ModuleContext
from icepick.credentials import Credentials, harvest_from_view
from icepick.export import write_exports
from icepick.model import VERIFICATION_STATES, Execution, ScanResult
from icepick.nmap import NmapServiceEnum, nmap_version
from icepick.store import AssessmentStore
from icepick.workspace import Workspace

# Capability -> module class (design §4.2). One capability ships in v0.1.
REGISTRY: dict[str, type] = {"enumerate_services": NmapServiceEnum}

# Per-service checks and web probes are subprocess/network I/O bound, so they run
# on a bounded thread pool; results are still collected in submission order, so
# output stays deterministic.
# ICEPICK_MAX_WORKERS caps parallel tool processes - lower it on memory-tight hosts.
def _env_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name) or default))
    except (TypeError, ValueError):     # a non-numeric value must not crash the CLI
        return default


_MAX_WORKERS = _env_int("ICEPICK_MAX_WORKERS", 10)


class EngineError(RuntimeError):
    pass


@dataclass
class Assessment:
    id: str
    name: str
    config: dict
    started_at: str
    ended_at: str
    status: str
    result: ScanResult
    executions: list[Execution]
    dependencies: list[Dependency]
    output_dir: str
    messages: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        # Observations reference the execution that produced them.
        observations: list[dict] = []
        for cap_result, exec_id in self._result_sources():
            observations.extend(cap_result.observations(exec_id))
        return {
            "icepick_version": __version__,
            "codename": __codename__,
            "assessment_id": self.id,
            "name": self.name,
            "status": self.status,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "config": self.config,
            "dependencies": [d.__dict__ for d in self.dependencies],
            "executions": [e.to_dict() for e in self.executions],
            "assets": self.result.to_dict()["assets"],
            "observations": observations,
            "messages": self.messages,
        }

    def _result_sources(self):
        # v0.1: a single module run; all observations credit its execution.
        exec_id = self.executions[0].id if self.executions else ""
        return [(self.result, exec_id)]


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def _is_root() -> bool:
    import os
    return getattr(os, "geteuid", lambda: 1)() == 0


def check_dependencies(config: AssessmentConfig) -> list[Dependency]:
    """Dependency status for every requested capability (design §4.5, §9.1)."""
    deps: list[Dependency] = []
    seen: set[str] = set()
    for cap in config.capabilities:
        module = REGISTRY[cap]()
        for dep in module.dependencies():
            if dep.name not in seen:
                seen.add(dep.name)
                deps.append(dep)
    return deps


def run_assessment(config: AssessmentConfig, emit: Emit | None = None,
                   cancel: threading.Event | None = None) -> Assessment:
    emit = emit or (lambda ev: None)
    cancel = cancel or threading.Event()

    config.validate()                       # raises ConfigError before anything runs
    targets = config.resolved_targets()
    assessment_id = config.ensure_id()

    ws = Workspace(config.output_dir, assessment_id)
    ws.write_text("config.yaml", yaml.safe_dump(config.snapshot(), sort_keys=False))

    emit({"type": "start", "assessment_id": assessment_id, "name": config.name,
          "targets": len(targets), "ports": len(config.port_list())})

    # Dependency check up front; report availability (design §9.1).
    deps = check_dependencies(config)
    emit({"type": "deps", "dependencies": [d.__dict__ for d in deps]})
    missing = [d for d in deps if not d.present]
    if missing:
        names = ", ".join(d.name for d in missing)
        raise EngineError(
            f"Required tool(s) unavailable: {names}. "
            + " ".join(d.hint for d in missing if d.hint))

    store = AssessmentStore.create(ws, config.name, config.snapshot(),
                                   [d.__dict__ for d in deps])
    run_id = _make_run_id(store)
    result, executions, status, messages = _run_capabilities(
        config, targets, config.port_spec_for_nmap(), ws, run_id, emit, cancel)

    store.record_scan_run(run_id, "initial", status, result, executions,
                          targets, config.port_list(), messages)
    view = store.current_view()
    write_exports(ws, view)
    emit({"type": "done", "status": status, "output_dir": str(ws.root),
          "assets": len(result.assets), "services": result.service_count})
    return Assessment(
        id=assessment_id, name=config.name, config=config.snapshot(),
        started_at=view["runs"][-1]["timestamp"],
        ended_at=view["runs"][-1]["timestamp"], status=status, result=result,
        executions=executions, dependencies=deps, output_dir=str(ws.root),
        messages=messages,
    )


def _run_capabilities(config: AssessmentConfig, targets: list[str], ports_spec: str,
                      ws: Workspace, run_id: str, emit: Emit,
                      cancel: threading.Event):
    """Run every requested capability over *targets*; aggregate the result."""
    executions: list[Execution] = []
    result = ScanResult()
    messages: list[str] = []
    status = "completed"
    profile_args = list(PROFILES[config.profile]["nmap_args"])
    discover_args = list(PROFILES[config.profile].get("discover_args", []))
    udp_ports = config.udp_port_spec()
    if udp_ports and not _is_root():
        emit({"type": "warn", "message":
              "UDP scan requested but not running as root; skipping UDP (-sU needs "
              "privileges). Re-run with sudo or inside a privileged container."})
        udp_ports = ""
    for cap in config.capabilities:
        if cancel.is_set():
            status = "cancelled"
            messages.append("Cancelled before all capabilities ran")
            break
        module = REGISTRY[cap]()
        ctx = ModuleContext(
            assessment_id=ws.root.name, targets=targets, profile=config.profile,
            profile_args=profile_args, ports=ports_spec,
            host_timeout=config.limits.host_timeout, workspace=ws,
            emit=emit, run_id=run_id, udp_ports=udp_ports, cancel=cancel,
            discover_args=discover_args)
        mod_result = module.run(ctx)
        executions.extend(mod_result.executions)
        # shortcut: assets are concatenated, not merged by address, so two
        # capabilities reporting the same host would duplicate its Asset.
        # Fine while only enumerate_services exists; merge when a second lands.
        result.assets.extend(mod_result.result.assets)
        if mod_result.message:
            messages.append(f"{cap}: {mod_result.message}")
        if mod_result.status == "failed":
            status = "failed"
        elif mod_result.status == "partial" and status == "completed":
            status = "partial"
    return result, executions, status, messages


# ---- Ghost Protocol: rechecks + verification (v0.2) ------------------

def _make_run_id(store: AssessmentStore) -> str:
    seq = len(store.runs) + 1
    return f"{seq:03d}-{_dt.datetime.now().strftime('%Y%m%d-%H%M%S')}"


def _resolve_ws(ref: str, runs_dir: str) -> Workspace:
    """Locate an existing assessment by directory path or by id under runs_dir."""
    direct = Path(ref)
    if (direct / AssessmentStore.FILE).is_file():
        return Workspace(direct.parent, direct.name)
    nested = Path(runs_dir) / ref
    if (nested / AssessmentStore.FILE).is_file():
        return Workspace(runs_dir, ref)
    raise EngineError(f"No assessment found for '{ref}' (looked in {runs_dir}/)")


def _load(ref: str, runs_dir: str) -> tuple[Workspace, AssessmentStore, AssessmentConfig]:
    ws = _resolve_ws(ref, runs_dir)
    store = AssessmentStore.load(ws)
    config = AssessmentConfig.from_yaml(ws.path("config.yaml"))
    return ws, store, config


def _check_scope(config: AssessmentConfig, targets: list[str] | None) -> None:
    """Reject any explicitly requested target outside the authorised scope.

    Scope validation must apply to every operation, not just the initial scan
    (design §4.1); fail closed rather than silently scan nothing.
    """
    if not targets:
        return
    authorised = set(config.resolved_targets())
    out_of_scope = [t for t in targets if t not in authorised]
    if out_of_scope:
        raise EngineError("Target(s) out of the assessment's authorised scope: "
                          f"{out_of_scope}")


def run_recheck(ref: str, runs_dir: str = "runs", targets: list[str] | None = None,
                ports: list[int] | None = None, do_verify: bool = False,
                emit: Emit | None = None, cancel: threading.Event | None = None) -> dict:
    """Re-run a saved assessment, preserving prior state and diffing (design §8)."""
    emit = emit or (lambda ev: None)
    cancel = cancel or threading.Event()
    ws, store, config = _load(ref, runs_dir)
    config.validate()

    authorised = set(config.resolved_targets())
    use_targets = targets or sorted(authorised)
    out_of_scope = [t for t in use_targets if t not in authorised]
    if out_of_scope:  # never scan beyond the originally authorised scope
        raise EngineError(f"Target(s) out of the assessment's authorised scope: "
                          f"{out_of_scope}")
    use_ports = ports or config.port_list()
    ports_spec = ",".join(str(p) for p in use_ports)

    deps = check_dependencies(config)
    emit({"type": "deps", "dependencies": [d.__dict__ for d in deps]})
    missing = [d for d in deps if not d.present]
    if missing:
        raise EngineError("Required tool(s) unavailable: "
                          + ", ".join(d.name for d in missing))

    emit({"type": "start", "assessment_id": ws.root.name, "name": config.name,
          "targets": len(use_targets), "ports": len(use_ports)})
    run_id = _make_run_id(store)
    store.snapshot_history()                       # preserve the prior report
    result, executions, status, messages = _run_capabilities(
        config, use_targets, ports_spec, ws, run_id, emit, cancel)
    diff = store.record_scan_run(run_id, "recheck", status, result, executions,
                                 use_targets, use_ports, messages)

    if do_verify:
        sel = store.select(use_targets, use_ports, open_only=True)
        updates = verify.auto_verify(sel, emit=emit)
        store.apply_verification(_make_run_id(store), updates, source="auto")

    view = store.current_view()
    write_exports(ws, view)
    emit({"type": "done", "status": status, "output_dir": str(ws.root),
          "assets": len(view["assets"]),
          "services": sum(len(a["services"]) for a in view["assets"]),
          "diff": diff.to_dict()})
    return view


def run_verify(ref: str, runs_dir: str = "runs", targets: list[str] | None = None,
               ports: list[int] | None = None, set_status: str | None = None,
               note: str | None = None, emit: Emit | None = None) -> dict:
    """Verify observations: auto-probe, or set a status as the operator (design §8)."""
    emit = emit or (lambda ev: None)
    ws, store, config = _load(ref, runs_dir)
    _check_scope(config, targets)
    sel = store.select(targets, ports, open_only=True)
    run_id = _make_run_id(store)
    store.snapshot_history()

    if set_status is not None:
        if set_status not in VERIFICATION_STATES:
            raise EngineError(f"Invalid status '{set_status}'. "
                              f"One of: {', '.join(VERIFICATION_STATES)}")
        updates = [(o["key"], set_status, note or "operator override") for o in sel]
        store.apply_verification(run_id, updates, source="operator")
        for o in sel:
            emit({"type": "verify", "asset": o["asset"], "port": o["port"],
                  "status": set_status})
    else:
        updates = verify.auto_verify(sel, emit=emit)
        store.apply_verification(run_id, updates, source="auto")

    view = store.current_view()
    write_exports(ws, view)
    emit({"type": "done", "status": "completed", "output_dir": str(ws.root),
          "verified": len(updates)})
    return view


def _http_candidate(o: dict) -> bool:
    """Worth an HTTP sniff: an open TCP port nmap left to no handler we recognise.

    Skips ports a specific NSE check or a non-web adapter (dns/smb) already owns,
    so we only probe the genuinely unidentified ones (where nmap's service label
    is just a port-number guess)."""
    if o.get("protocol") != "tcp":
        return False
    svc, port = o.get("service") or "", o["port"]
    if checks.select_checks(svc, port, confirm=True):
        return False
    nonweb = {"dns_recon", "enum4linux"}
    return not any(a.id in nonweb and a.applies(svc, port) for a in tools.ADAPTERS)


def run_web_recon(ref: str, runs_dir: str = "runs", targets: list[str] | None = None,
                  ports: list[int] | None = None, timeout: float = 5.0,
                  emit: Emit | None = None,
                  cancel: threading.Event | None = None) -> dict:
    """Probe the web services an assessment already discovered (v0.4 Neon Mirage)."""
    emit = emit or (lambda ev: None)
    cancel = cancel or threading.Event()
    ws, store, config = _load(ref, runs_dir)
    _check_scope(config, targets)

    # Classified web services keep nmap's label; an unclassified open port is
    # sniffed and kept only if it answers HTTP, so a web app on a non-standard
    # port (Transmission :9091, Webmin :10000) is caught, not silently dropped.
    candidates = [o for o in store.select(targets, ports, open_only=True)
                  if o["port"] not in webrecon.WINRM_PORTS
                  and (webrecon.is_web_service(o["service"], o["port"])
                       or _http_candidate(o))]
    if not candidates:
        raise EngineError("No web services (http/https/ajp13) found in this assessment")

    emit({"type": "start", "assessment_id": ws.root.name, "name": store.data["name"],
          "targets": len({o["asset"] for o in candidates}), "ports": len(candidates)})
    run_id = _make_run_id(store)
    store.snapshot_history()
    started = _now()

    def _probe(o: dict) -> dict | None:
        if cancel.is_set():
            return None
        if webrecon.is_web_service(o["service"], o["port"]):
            scheme = o["service"]
        else:                                    # unclassified -> sniff for HTTP
            scheme = webrecon.sniff_http(o["asset"], o["port"], timeout)
            if not scheme:
                return None
        return webrecon.recon_service(o["asset"], o["port"], scheme, timeout)

    updates: list[tuple[str, dict]] = []
    with ThreadPoolExecutor(max_workers=min(_MAX_WORKERS, len(candidates))) as pool:
        for o, web in zip(candidates, pool.map(_probe, candidates), strict=True):
            if web is None:                      # cancelled, or sniffed non-HTTP
                continue
            updates.append((o["key"], web))
            emit({"type": "web", "asset": o["asset"], "port": o["port"],
                  "reachable": web.get("reachable"), "status": web.get("status"),
                  "findings": len(web.get("paths") or []) + len(
                      (web.get("methods") or {}).get("dangerous") or [])})

    raw = json.dumps([{"key": k, **w} for k, w in updates], indent=2).encode()
    rel, sha = ws.write_evidence("web_recon", f"web_recon-{run_id}.json", raw)
    execution = Execution(
        id=f"web_recon-{run_id}", module="web_recon", tool="icepick-webrecon",
        tool_version=__version__, argv=["(native)"] + [w.get("url", "") for _, w in updates],
        started_at=started, ended_at=_now(), exit_code=0, status="completed",
        stdout_sha256=sha, raw_outputs=[{"path": rel, "sha256": sha}])
    store.record_web_run(run_id, updates, execution)

    view = store.current_view()
    write_exports(ws, view)
    emit({"type": "done", "status": "completed", "output_dir": str(ws.root),
          "web_services": len(updates)})
    return view


def _execute_check_job(ws: Workspace, run_id: str, nmap_ver: str, o: dict, spec,
                       timeout: float, gentle: bool, cancel: threading.Event):
    """Run one check/adapter and persist its evidence. Returns (Execution,
    (obs_key, result)) or None if cancelled before it started. Safe to call from
    a worker thread: it only writes its own distinct evidence file and returns
    data for the caller to record (no shared-state mutation)."""
    if cancel.is_set():
        return None
    if isinstance(spec, checks.NseCheck):
        r = checks.run_check(o["asset"], o["port"], spec, timeout)
    else:
        r = spec.run(o["asset"], o["port"], o["service"], timeout, gentle)
    module, ext = r.get("module", "nse_check"), r.get("ext", "xml")
    raw_obj = r.get("raw") or r.get("xml") or ""
    # An adapter may return binary evidence (e.g. a screenshot PNG) as bytes.
    raw = (raw_obj if isinstance(raw_obj, (bytes, bytearray))
           else raw_obj.encode("utf-8", "replace"))
    rel, sha = ws.write_evidence(
        module, f"{spec.id}-{_slug(o['asset'])}-{o['port']}-{run_id}.{ext}", raw)
    tool = r.get("tool", "nmap")
    ex = Execution(
        id=f"{module}-{spec.id}-{o['port']}-{run_id}", module=module,
        tool=tool, tool_version=(nmap_ver if tool == "nmap" else None) or "unknown",
        argv=r["argv"], started_at=r["started_at"], ended_at=r["ended_at"],
        exit_code=r["exit_code"], status="completed", stdout_sha256=sha,
        raw_outputs=[{"path": rel, "sha256": sha}],
        message=(r.get("stderr") or "")[:200] or None)
    result = {
        "check_id": spec.id, "title": spec.title, "active": spec.active,
        "tool": tool, "detail": r.get("detail", r.get("scripts", [])),
        "verdict": r["verdict"], "output": r["output"], "execution_id": ex.id}
    # Structured extras some adapters attach beyond the text output: AD identity
    # facts (v0.7), nuclei per-template hits (#118), content-discovery paths
    # (#121). Without this they are dropped on the way to the store and the
    # findings that consume them silently never fire.
    for k in ("identity", "hits", "paths"):
        if r.get(k):
            result[k] = r[k]
    return ex, (o["key"], result)


def run_checks(ref: str, runs_dir: str = "runs", confirm: bool = False,
               targets: list[str] | None = None, ports: list[int] | None = None,
               timeout: float = 120, gentle: bool = False, emit: Emit | None = None,
               cancel: threading.Event | None = None) -> dict:
    """NSE-backed verification of discovered services (v0.5 Live Wire).

    Safe checks run by default; active (trigger/exploit) checks run only with
    confirm=True. Each check's raw nmap XML is kept as evidence; a 'confirmed'
    verdict upgrades the observation's verification.
    """
    emit = emit or (lambda ev: None)
    cancel = cancel or threading.Event()
    ws, store, config = _load(ref, runs_dir)
    _check_scope(config, targets)

    nse_ok = checks.nmap_present()
    sel = store.select(targets, ports, open_only=True)
    jobs: list[tuple[dict, object]] = []
    missing: set[str] = set()
    for o in sel:
        if nse_ok:
            jobs += [(o, c) for c in checks.select_checks(o["service"], o["port"], confirm)]
        adapters = tools.select_adapters(o["service"], o["port"], confirm)
        # sqlmap can't inject without a form or query parameter; if web recon
        # reached the service and saw neither, skip it (static sites, e.g. a
        # default IIS page) instead of spawning a no-op crawl.
        web = o.get("web")
        if web and web.get("reachable") and not webrecon.has_injectable_surface(web):
            adapters = [a for a in adapters if a.id != "sqlmap"]
        jobs += [(o, a) for a in adapters]
        missing.update(tools.missing_adapters(o["service"], o["port"], confirm))
    if not jobs:
        extra = "" if confirm else " (pass --confirm to enable active checks)"
        raise EngineError(f"No applicable checks for this assessment{extra}")

    emit({"type": "start", "assessment_id": ws.root.name, "name": store.data["name"],
          "targets": len({o["asset"] for o, _ in jobs}), "ports": len(jobs)})
    if not nse_ok:
        emit({"type": "warn", "message": "nmap not found; NSE checks skipped"})
    if missing:
        emit({"type": "warn", "message":
              f"tools not installed, skipped: {', '.join(sorted(missing))}"})
    run_id = _make_run_id(store)
    store.snapshot_history()
    nmap_ver = nmap_version()

    executions: list[Execution] = []
    results: list[tuple[str, dict]] = []
    # Run the jobs on a thread pool but read the futures back in submission order,
    # so the recorded order (and emitted events) match the serial version.
    with ThreadPoolExecutor(max_workers=min(_MAX_WORKERS, len(jobs))) as pool:
        futs = [(o, spec, pool.submit(_execute_check_job, ws, run_id, nmap_ver,
                                      o, spec, timeout, gentle, cancel))
                for o, spec in jobs]
        for o, spec, fut in futs:
            out = fut.result()
            if out is None:                 # cancelled before it started
                continue
            ex, res = out
            executions.append(ex)
            results.append(res)
            emit({"type": "check", "asset": o["asset"], "port": o["port"],
                  "check": spec.id, "verdict": res[1]["verdict"], "active": spec.active})

    store.record_checks_run(run_id, results, executions, confirm)
    view = store.current_view()
    write_exports(ws, view)
    confirmed = sum(1 for _, r in results if r["verdict"] == "confirmed")
    emit({"type": "done", "status": "completed", "output_dir": str(ws.root),
          "checks": len(results), "confirmed": confirmed})
    return view


_FOLLOWUP_MAX_DIRS = 6  # bound the extra fan-out per web service


def _followup_dirs(obs: dict) -> list[str]:
    """Directory URLs the first-pass content discovery found for this observation.

    A segment with no file extension is treated as a directory; the site root is
    excluded. Capped, so a noisy first pass can't explode the follow-up.
    """
    from urllib.parse import urlparse
    dirs: list[str] = []
    for c in obs.get("checks", []):
        if c.get("check_id") != "content_discovery":
            continue
        for u in c.get("detail", []):
            if not isinstance(u, str):
                continue
            path = urlparse(u).path.rstrip("/")
            if not path:                                   # site root, nothing to deepen
                continue
            last = path.rsplit("/", 1)[-1]
            base = u if u.endswith("/") else u + "/"
            if "." not in last and base not in dirs:       # looks like a directory
                dirs.append(base)
    return dirs[:_FOLLOWUP_MAX_DIRS]


def run_followup(ref: str, runs_dir: str = "runs", gentle: bool = False,
                 emit: Emit | None = None,
                 cancel: threading.Event | None = None) -> dict:
    """Second wave: re-enumerate under directories the first pass discovered.

    Findings-driven - it does nothing unless an earlier content-discovery pass
    found sub-directories, then it fuzzes under each (one wave, no recursion).
    """
    emit = emit or (lambda ev: None)
    cancel = cancel or threading.Event()
    ws, store, _ = _load(ref, runs_dir)
    cd = next((a for a in tools.ADAPTERS if a.id == "content_discovery"), None)
    if cd is None or not cd.available():
        return store.current_view()

    jobs = [(o, base) for o in store.select(None, None, open_only=True)
            for base in _followup_dirs(o)]
    if not jobs:
        return store.current_view()

    emit({"type": "phase", "phase": "follow-up (deeper web enumeration)"})
    run_id = _make_run_id(store)
    store.snapshot_history()
    executions: list[Execution] = []
    results: list[tuple[str, dict]] = []
    for i, (o, base) in enumerate(jobs):
        if cancel.is_set():
            break
        r = cd.run(o["asset"], o["port"], o["service"], 120, gentle, base_url=base)
        raw = (r.get("raw") or "").encode("utf-8", "replace")
        rel, sha = ws.write_evidence(
            r.get("module", "tool_check"),
            f"followup-{_slug(o['asset'])}-{o['port']}-{i}-{run_id}.txt", raw)
        ex = Execution(
            id=f"followup-content_discovery-{o['port']}-{i}-{run_id}",
            module=r.get("module", "tool_check"), tool=r.get("tool", "feroxbuster"),
            tool_version="unknown", argv=r["argv"], started_at=r["started_at"],
            ended_at=r["ended_at"], exit_code=r["exit_code"], status="completed",
            stdout_sha256=sha, raw_outputs=[{"path": rel, "sha256": sha}],
            message=f"under {base}")
        executions.append(ex)
        results.append((o["key"], {
            "check_id": "content_discovery", "title": f"content discovery under {base}",
            "active": False, "tool": r.get("tool", "feroxbuster"),
            "detail": r.get("detail", []), "verdict": r["verdict"],
            "output": r["output"], "execution_id": ex.id}))
        emit({"type": "check", "asset": o["asset"], "port": o["port"],
              "check": "content_discovery", "verdict": r["verdict"], "active": False})

    store.record_checks_run(run_id, results, executions, confirm=False)
    view = store.current_view()
    write_exports(ws, view)
    emit({"type": "done", "status": "completed", "output_dir": str(ws.root),
          "followups": len(results)})
    return view


def _slug(s: str) -> str:
    return "".join(c if c.isalnum() else "-" for c in s)[:40].strip("-") or "x"


def run_research(ref: str, runs_dir: str = "runs", emit: Emit | None = None,
                 cancel: threading.Event | None = None) -> dict:
    """Second-wave research: for each discovered product+version, record whether a
    public exploit exists (searchsploit). A lead on the *suspected* version, not a
    verified vuln - offline and safe; recorded inconclusive so it never reads as a
    confirmation, and surfaced as its own exploit-lead finding.
    """
    emit = emit or (lambda ev: None)
    cancel = cancel or threading.Event()
    ws, store, _ = _load(ref, runs_dir)
    if not tools.searchsploit_available():
        return store.current_view()

    by_pv: dict[tuple[str, str], list[dict]] = {}
    for o in store.select(None, None, open_only=True):
        prod, ver = o.get("product"), o.get("version")
        # Skip protocol-version services (e.g. NTP "v3"): the number is the
        # protocol, not a product release, so exploit lookup only yields noise.
        if (o.get("service") or "").lower() == "ntp":
            continue
        if prod and ver:
            by_pv.setdefault((prod, ver), []).append(o)
    if not by_pv:
        return store.current_view()

    emit({"type": "phase", "phase": "research (public-exploit lookup)"})
    run_id = _make_run_id(store)
    store.snapshot_history()
    executions: list[Execution] = []
    results: list[tuple[str, dict]] = []
    for (prod, ver), obs_list in by_pv.items():
        if cancel.is_set():
            break
        r = tools.searchsploit(prod, ver)
        titles = [h["title"] for h in r["hits"]]
        refs = [f"EDB-{h['id']}" for h in r["hits"] if h.get("id")]
        etypes = sorted({h.get("type") for h in r["hits"] if h.get("type")})
        rel, sha = ws.write_evidence(
            "exploit_research", f"searchsploit-{_slug(prod + '-' + ver)}-{run_id}.json",
            (r["raw"] or "").encode("utf-8", "replace"))
        ex = Execution(
            id=f"exploit_research-{_slug(prod)}-{run_id}", module="exploit_research",
            tool="searchsploit", tool_version="unknown", argv=r["argv"],
            started_at=r["started_at"], ended_at=r["ended_at"],
            exit_code=r["exit_code"], status="completed", stdout_sha256=sha,
            raw_outputs=[{"path": rel, "sha256": sha}])
        executions.append(ex)
        emit({"type": "research", "product": prod, "version": ver, "hits": len(titles)})
        if not titles:
            continue
        for o in obs_list:
            # inconclusive on purpose: a matching exploit does not verify this
            # host is vulnerable; _exploit_lead surfaces it as a lead instead.
            results.append((o["key"], {
                "check_id": "exploit_research",
                "title": f"Public exploit for {prod} {ver}", "active": False,
                "tool": "searchsploit", "detail": titles[:20], "refs": refs[:20],
                "etypes": etypes,
                "verdict": "inconclusive", "output": "\n".join(titles[:20]),
                "execution_id": ex.id}))

    store.record_checks_run(run_id, results, executions, confirm=False)
    view = store.current_view()
    write_exports(ws, view)
    emit({"type": "done", "status": "completed", "output_dir": str(ws.root),
          "research": len(results)})
    return view


_SMB_SERVICES = ("netbios-ssn", "microsoft-ds", "smb")


def _smb_null_confirmed(obs: dict) -> bool:
    """True when a first-pass SMB check confirmed a readable null/guest session."""
    if (obs.get("service") or "").lower() not in _SMB_SERVICES:
        return False
    return any(c.get("verdict") == "confirmed"
               and c.get("check_id") in ("smb_enum", "enum4linux")
               for c in obs.get("checks", []))


def run_smb_spider(ref: str, runs_dir: str = "runs", emit: Emit | None = None,
                   cancel: threading.Event | None = None) -> dict:
    """Second wave: where a null SMB session was confirmed, list the shares and
    their contents anonymously. Directly verified (we read them with no creds),
    so a readable share is a confirmed finding, not a lead."""
    emit = emit or (lambda ev: None)
    cancel = cancel or threading.Event()
    ws, store, _ = _load(ref, runs_dir)
    if not tools.smb_spider_available():
        return store.current_view()

    by_host: dict[str, dict] = {}                      # one spider per host
    for o in store.select(None, None, open_only=True):
        if _smb_null_confirmed(o):
            by_host.setdefault(o["asset"], o)
    if not by_host:
        return store.current_view()

    emit({"type": "phase", "phase": "SMB share spider"})
    run_id = _make_run_id(store)
    store.snapshot_history()
    executions: list[Execution] = []
    results: list[tuple[str, dict]] = []
    for host, o in by_host.items():
        if cancel.is_set():
            break
        r = tools.smb_spider(host)
        rel, sha = ws.write_evidence(
            "smb_spider", f"smb-spider-{_slug(host)}-{run_id}.txt",
            (r["raw"] or "").encode("utf-8", "replace"))
        ex = Execution(
            id=f"smb_spider-{_slug(host)}-{run_id}", module="smb_spider",
            tool="smbclient", tool_version="unknown", argv=r["argv"],
            started_at=r["started_at"], ended_at=r["ended_at"],
            exit_code=r["exit_code"], status="completed", stdout_sha256=sha,
            raw_outputs=[{"path": rel, "sha256": sha}])
        executions.append(ex)
        readable = r["readable"]
        emit({"type": "check", "asset": host, "port": o["port"],
              "check": "smb_spider", "active": False,
              "verdict": "confirmed" if readable else "inconclusive"})
        if not readable:
            continue
        detail = [f"{sh} ({len(files)} item(s))" for sh, files in readable.items()]
        results.append((o["key"], {
            "check_id": "smb_spider",
            "title": f"Anonymous SMB share(s) readable: {', '.join(readable)}",
            "active": False, "tool": "smbclient", "detail": detail,
            "verdict": "confirmed",
            "output": "; ".join(detail), "execution_id": ex.id}))

    store.record_checks_run(run_id, results, executions, confirm=False)
    view = store.current_view()
    write_exports(ws, view)
    emit({"type": "done", "status": "completed", "output_dir": str(ws.root),
          "smb_spider": len(results)})
    return view


# trigger check_id -> (client tool, result check_id, lister, finding title, hash kind)
_DB_LOOT = {
    "mysql_empty_password": ("mysql", "mysql_databases", "mysql",
                             "Accessible MySQL databases (empty root password)", "mysql"),
    "postgres_default_creds": ("psql", "pgsql_databases", "postgres",
                               "Accessible PostgreSQL databases (default credentials)",
                               "postgres"),
}
_DB_HASHERS = {"mysql": tools.mysql_hashes, "postgres": tools.postgres_hashes}
# service name -> its _DB_LOOT trigger. A DB service is looted on sight: the direct
# default-credential login below is the real test (it self-skips on auth failure), so
# we do not depend on the NSE default-cred check's verdict - pgsql-brute in particular
# does not confirm against older PostgreSQL even when 'postgres:postgres' works.
_DB_SERVICE = {"mysql": "mysql_empty_password", "postgresql": "postgres_default_creds"}


def run_db_loot(ref: str, runs_dir: str = "runs", emit: Emit | None = None,
                cancel: threading.Event | None = None) -> dict:
    """Second wave: where weak DB credentials were confirmed, enumerate the
    databases they expose. Directly read with the confirmed login, so an
    accessible database list is a confirmed finding - the impact of the weakness.
    """
    import shutil
    emit = emit or (lambda ev: None)
    cancel = cancel or threading.Event()
    ws, store, _ = _load(ref, runs_dir)

    jobs = []                                          # (obs, trigger_check_id)
    for o in store.select(None, None, open_only=True):
        cid = _DB_SERVICE.get((o.get("service") or "").lower())
        if cid:
            jobs.append((o, cid))
    if not jobs:
        return store.current_view()

    emit({"type": "phase", "phase": "DB loot (enumerate exposed databases)"})
    run_id = _make_run_id(store)
    store.snapshot_history()
    executions: list[Execution] = []
    results: list[tuple[str, dict]] = []
    listers = {"mysql_databases": tools.mysql_databases,
               "pgsql_databases": tools.postgres_databases}
    for o, cid in jobs:
        if cancel.is_set():
            break
        client, res_id, _svc, title, hkind = _DB_LOOT[cid]
        if not shutil.which(client):
            emit({"type": "warn", "message": f"{client} not installed; skipping DB loot"})
            continue
        r = listers[res_id](o["asset"], o["port"])
        rel, sha = ws.write_evidence(
            "db_loot", f"{res_id}-{_slug(o['asset'])}-{o['port']}-{run_id}.txt",
            (r["raw"] or "").encode("utf-8", "replace"))
        ex = Execution(
            id=f"{res_id}-{_slug(o['asset'])}-{o['port']}-{run_id}", module="db_loot",
            tool=client, tool_version="unknown", argv=r["argv"],
            started_at=r["started_at"], ended_at=r["ended_at"],
            exit_code=r["exit_code"], status="completed", stdout_sha256=sha,
            raw_outputs=[{"path": rel, "sha256": sha}])
        executions.append(ex)
        dbs = r["dbs"]
        emit({"type": "check", "asset": o["asset"], "port": o["port"],
              "check": res_id, "active": False,
              "verdict": "confirmed" if dbs else "inconclusive"})
        if not dbs:
            continue
        results.append((o["key"], {
            "check_id": res_id, "title": f"{title}: {', '.join(dbs)}", "active": False,
            "tool": client, "detail": dbs, "verdict": "confirmed",
            "output": ", ".join(dbs), "execution_id": ex.id}))

        # Capture credential-table hashes with the confirmed login (offline cracking).
        hr = _DB_HASHERS[hkind](o["asset"], o["port"])
        if hr["hashes"]:
            # mysql loot stores 'user:hash' so a crack maps to the account (postgres
            # hashes already embed the user); crack.py reads both back as credentials.
            loot_lines = ([f"{u}:{h}" for u, h in zip(hr["users"], hr["hashes"], strict=False)]
                          if hkind == "mysql" else hr["hashes"])
            loot_rel = hashes.record(ws.root, hkind, loot_lines)
            hrel, hsha = ws.write_evidence(
                "db_loot", f"{hkind}-hashes-{_slug(o['asset'])}-{o['port']}-{run_id}.txt",
                (hr["raw"] or "").encode("utf-8", "replace"))
            hex_ = Execution(
                id=f"{hkind}-hashes-{_slug(o['asset'])}-{o['port']}-{run_id}",
                module="db_loot", tool=client, tool_version="unknown", argv=hr["argv"],
                started_at=hr["started_at"], ended_at=hr["ended_at"],
                exit_code=hr["exit_code"], status="completed", stdout_sha256=hsha,
                raw_outputs=[{"path": hrel, "sha256": hsha}])
            executions.append(hex_)
            mode = hashes.MODES[hkind][0]
            emit({"type": "check", "asset": o["asset"], "port": o["port"],
                  "check": f"{hkind}_hashes", "active": False, "verdict": "confirmed"})
            results.append((o["key"], {
                "check_id": f"{hkind}_hashes", "active": False,
                "title": f"{hkind.upper()} password hashes captured "
                         f"({len(hr['hashes'])}): {', '.join(hr['users'][:8])}",
                "tool": client, "detail": hr["users"], "verdict": "confirmed",
                "output": f"{len(hr['hashes'])} hash(es) saved to {loot_rel} "
                          f"(hashcat -m {mode})", "execution_id": hex_.id,
                "credentials": [{"username": u, "secret": hashes.fingerprint(h),
                                 "type": hkind}
                                for u, h in zip(hr["users"], hr["hashes"], strict=False)]}))

    store.record_checks_run(run_id, results, executions, confirm=False)
    view = store.current_view()
    write_exports(ws, view)
    emit({"type": "done", "status": "completed", "output_dir": str(ws.root),
          "db_loot": len(results)})
    return view


_KRB_SERVICES = ("kerberos-sec", "kerberos", "kpasswd5", "kpasswd")


def _realms_from_view(view: dict) -> list[str]:
    """Uppercased Kerberos realms from the identity model (learned in the LDAP pass)."""
    return sorted({d["domain"].upper()
                   for d in (view.get("identity") or {}).get("domains", [])
                   if d.get("domain")})


# Bounded blind first.last/flast sweep added to the Kerberos probe only on the
# thorough tier (complete / --confirm, and not --gentle), so the default standard
# run keeps its probe volume. Widens the common-name floor on any domain; an
# operator with real OSINT names passes a precise --userlist instead. Tunable -
# larger catches rarer name pairs at the cost of more AS-REQ volume.
_KRB_NAME_SWEEP = 5000


def run_kerberos_userenum(ref: str, runs_dir: str = "runs",
                          userlist: str | None = None, emit: Emit | None = None,
                          cancel: threading.Event | None = None,
                          name_sweep: int = 0) -> dict:
    """Second wave: on hosts exposing Kerberos (88), enumerate which candidate
    accounts exist via a no-pre-auth AS-REQ - read-only, no password sent, so no
    lockout - and flag AS-REP-roastable ones. Needs the realm, which the identity
    model learned from the LDAP pass, so it runs after service checks."""
    emit = emit or (lambda ev: None)
    cancel = cancel or threading.Event()
    ws, store, _ = _load(ref, runs_dir)
    view = store.current_view()
    realms = _realms_from_view(view)
    krb_obs: dict[str, dict] = {}                 # one kerberos obs per host
    for o in store.select(None, None, open_only=True):
        if (o.get("service") or "").lower() in _KRB_SERVICES or o["port"] == 88:
            krb_obs.setdefault(o["asset"], o)
    users = kerberos.load_userlist(userlist, name_sweep=name_sweep)
    # Feed back accounts this run already discovered (enum4linux/nxc/ldap null
    # session, which run before this stage) so the AS-REP probe tests the real
    # directory, not only the static shortlist - this is where roastable service
    # accounts surface. A no-pre-auth AS-REQ sends no password, so extra
    # candidates add wire noise but no lockout risk.
    discovered = [a["username"] for a in (view.get("identity") or {}).get("accounts", [])
                  if a.get("username")]
    if discovered:
        seen = {u.lower() for u in users}
        extra = [u for u in dict.fromkeys(discovered) if u.lower() not in seen]
        users += extra[:1500]  # shortcut: cap feedback at 1500, raise for a huge directory
    # Harvest usernames the target publishes on its own web surface (email
    # local-parts -> first.last / flast) and feed them to the probe. Passive: one
    # GET per web host; a no-pre-auth AS-REQ never locks an account out.
    web_urls = sorted({tools.web_url(o["asset"], o["port"], o.get("service") or "")
                       for o in store.select(None, None, open_only=True)
                       if webrecon.is_web_service(o.get("service"), o["port"])})
    if web_urls:
        harvested = harvest.harvest_web(web_urls)
        if harvested:
            seen = {u.lower() for u in users}
            new = [u for u in harvested if u.lower() not in seen]
            if new:
                emit({"type": "info", "message": f"harvested {len(new)} username "
                      "candidate(s) from the target's web surface"})
                users += new[:500]
    if not realms or not krb_obs or not users:
        return view

    emit({"type": "phase", "phase": f"kerberos AS-REQ probe ({len(users)} principals)"})
    run_id = _make_run_id(store)
    store.snapshot_history()
    executions: list[Execution] = []
    results: list[tuple[str, dict]] = []
    for host, o in krb_obs.items():
        if cancel.is_set():
            break
        for realm in realms:
            started = _now()
            accounts = kerberos.enumerate_users(host, realm, users)
            names = [a["username"] for a in accounts]
            roastable = [a["username"] for a in accounts
                         if "asrep_roastable" in a["flags"]]
            asrep_hashes = [a["asrep_hash"] for a in accounts if a.get("asrep_hash")]
            loot_rel = hashes.record(ws.root, "krb5asrep", asrep_hashes)
            for a in accounts:
                a.pop("asrep_hash", None)         # hash lives only in the loot file,
            #                                       never in identity facts / evidence
            raw = json.dumps({"host": host, "realm": realm,
                              "accounts": accounts}, indent=2).encode()
            rel, sha = ws.write_evidence(
                "kerberos", f"krb-userenum-{_slug(host)}-{_slug(realm)}-{run_id}.json", raw)
            ex = Execution(
                id=f"kerberos-{_slug(host)}-{_slug(realm)}-{run_id}", module="kerberos",
                tool="icepick-kerberos", tool_version=__version__,
                argv=["(native)", f"as-req krbtgt/{realm}", f"users={len(users)}"],
                started_at=started, ended_at=_now(), exit_code=0, status="completed",
                stdout_sha256=sha, raw_outputs=[{"path": rel, "sha256": sha}])
            executions.append(ex)
            emit({"type": "check", "asset": host, "port": o["port"],
                  "check": "kerberos_userenum", "active": False,
                  "verdict": "confirmed" if names else "inconclusive"})
            if not names:
                continue
            results.append((o["key"], {
                "check_id": "kerberos_userenum", "active": False,
                "title": f"Kerberos accounts discovered in {realm} ({len(names)})",
                "tool": "icepick-kerberos", "detail": names[:50], "verdict": "confirmed",
                "output": ", ".join(names[:50]), "execution_id": ex.id,
                "identity": {"domain": realm.lower(), "naming_contexts": [],
                             "accounts": accounts}}))
            if roastable:
                out = ", ".join(roastable)
                if loot_rel:
                    out += f" - hashes saved to {loot_rel} (hashcat -m 18200)"
                results.append((o["key"], {
                    "check_id": "kerberos_asrep", "active": False,
                    "title": f"AS-REP-roastable account(s): {', '.join(roastable)}",
                    "tool": "icepick-kerberos", "detail": roastable, "verdict": "confirmed",
                    "output": out, "execution_id": ex.id}))

    store.record_checks_run(run_id, results, executions, confirm=False)
    view = store.current_view()
    write_exports(ws, view)
    users_found = sum(len(r["detail"]) for _, r in results
                      if r["check_id"] == "kerberos_userenum")
    emit({"type": "done", "status": "completed", "output_dir": str(ws.root),
          "kerberos_users": users_found})
    return view


_AD_CRED_SERVICES = ("smb", "ldap", "ad", "cifs", "microsoft-ds", "*")

# Second-wave run_deep stages that announce their own phase only when they have
# work; run_deep skips the generic phase line for these so a run with nothing to
# do doesn't print a column of empty phases.
_SELF_ANNOUNCING = {"follow-up", "research", "smb spider", "db loot",
                    "kerberos user-enum", "crack", "AD authed enum", "SMB authed enum",
                    "MSSQL authed enum", "kerberoast"}


def _authed_creds(credentials: Credentials | None, view: dict) -> list:
    """Operator-supplied credentials plus any the run itself discovered (auto-
    escalation), filtered to those usable for AD/SMB authenticated enumeration.
    Discovered creds carry service "*", so they are reuse-tested everywhere."""
    items = list(credentials.items) if credentials else []
    items += harvest_from_view(view)
    return [c for c in items if c.service in _AD_CRED_SERVICES]


def run_ad_authed_enum(ref: str, runs_dir: str = "runs",
                       credentials: Credentials | None = None,
                       emit: Emit | None = None,
                       cancel: threading.Event | None = None) -> dict:
    """Credentialed second wave: on SMB hosts (445), use an operator-supplied
    credential to enumerate domain users/groups over SAMR (rpcclient) and flag
    members of privileged groups as admins. Read-only; the secret is passed via
    the environment, never argv, so it never reaches the stored evidence."""
    emit = emit or (lambda ev: None)
    cancel = cancel or threading.Event()
    ws, store, _ = _load(ref, runs_dir)
    view = store.current_view()
    creds = _authed_creds(credentials, view)
    if not creds or not ad_enum.available():
        return view
    smb_obs: dict[str, dict] = {}
    for o in store.select(None, None, open_only=True):
        if o["port"] == 445 or (o.get("service") or "").lower() in ("microsoft-ds", "smb"):
            smb_obs.setdefault(o["asset"], o)
    if not smb_obs:
        return view

    discovered = [c for c in creds if c.source.startswith("discovered:")]
    if discovered:
        emit({"type": "warn", "message": f"escalating: {len(discovered)} credential(s) "
              "discovered this run will be reused against authenticated services"})
    emit({"type": "phase", "phase": f"AD authed enum ({len(smb_obs)} host(s))"})
    run_id = _make_run_id(store)
    store.snapshot_history()
    executions: list[Execution] = []
    results: list[tuple[str, dict]] = []
    trusts_done: set[str] = set()      # trusts are domain-wide: enumerate once per host
    for host, o in smb_obs.items():
        if cancel.is_set():
            break
        for cred in creds:
            facts = ad_enum.enumerate_domain(host, cred)
            if not facts:
                continue
            accounts = facts["accounts"]
            admins = [a["username"] for a in accounts if "admin" in a["flags"]]
            raw = json.dumps({"host": host, "domain": facts["domain"],
                              "accounts": accounts, "groups": facts["groups"]},
                             indent=2).encode()
            rel, sha = ws.write_evidence(
                "ad_enum", f"ad-authed-{_slug(host)}-{run_id}.json", raw)
            # argv carries the operator's username (not secret) for provenance.
            ex = Execution(
                id=f"ad-enum-{_slug(host)}-{run_id}", module="ad_enum",
                tool="rpcclient", tool_version=nmap_version() or "unknown",
                argv=["rpcclient", "-U", cred.principal, f"//{host}",
                      "-c", "enumdomusers;enumdomgroups;querygroupmem"],
                started_at=_now(), ended_at=_now(), exit_code=0, status="completed",
                stdout_sha256=sha, raw_outputs=[{"path": rel, "sha256": sha}])
            executions.append(ex)
            names = [a["username"] for a in accounts]
            emit({"type": "check", "asset": host, "port": o["port"],
                  "check": "ad_authed_enum", "active": False, "verdict": "confirmed"})
            title = (f"Authenticated AD enumeration ({facts['domain'] or 'domain'}): "
                     f"{len(names)} accounts, {len(admins)} privileged")
            results.append((o["key"], {
                "check_id": "ad_authed_enum", "active": False, "title": title,
                "tool": "rpcclient", "detail": names[:100], "verdict": "confirmed",
                "output": ("admins: " + ", ".join(admins)) if admins else ", ".join(names[:50]),
                "execution_id": ex.id, "identity": facts}))
            # Credentialed LDAP sweep: credentials stashed in directory attributes
            # (description/info/userPassword/LAPS). Values are looted to a file only -
            # never into the finding text, audit log or evidence.
            if ad_enum.ldapsearch_available():
                secrets = ad_enum.ldap_secrets(host, cred)
                if secrets:
                    lines = [f"{host}\t{s['username']}\t{s['attribute']}\t{s['value']}"
                             for s in secrets]
                    cred_header = (
                        "# IcePick captured credentials - plaintext values read from AD "
                        "attributes\n"
                        "# (description/info/userPassword/LAPS) during authorised "
                        "enumeration.\n"
                        "# Tab-separated columns: host<TAB>username<TAB>attribute<TAB>value\n"
                        "# These are live secrets: use only within engagement scope and "
                        "rotate every one.")
                    loot_rel = hashes.record_loot(ws.root, "credentials.txt", lines,
                                                  header=cred_header)
                    users = sorted({s["username"] for s in secrets})
                    emit({"type": "check", "asset": host, "port": o["port"],
                          "check": "ldap_secrets", "active": False, "verdict": "confirmed"})
                    results.append((o["key"], {
                        "check_id": "ldap_secrets", "active": False,
                        "title": f"Credential(s) in AD attributes: {', '.join(users[:8])}",
                        "tool": "ldapsearch", "verdict": "confirmed",
                        "detail": [f"{s['username']} ({s['attribute']})" for s in secrets],
                        "output": f"{len(secrets)} credential value(s) in AD attribute(s) "
                                  f"saved to {loot_rel}", "execution_id": ex.id}))
                # Who are we? classify the authenticating account and its privilege.
                who = ad_enum.whoami(host, cred)
                if who:
                    label = {"domain_admin": "DOMAIN ADMIN", "privileged": "privileged account",
                             "standard": "standard account"}[who["privilege"]]
                    detail = [f"type: {who['type']}", f"privilege: {who['privilege']}"]
                    if who["groups"]:
                        detail.append("groups: " + ", ".join(who["groups"][:15]))
                    if who["flags"]:
                        detail.append("flags: " + ", ".join(who["flags"]))
                    token = {"domain_admin": "critical", "privileged": "high"}.get(who["privilege"])
                    if token:                           # lift severity above the low base
                        detail.append(token)
                    emit({"type": "check", "asset": host, "port": o["port"],
                          "check": "ad_credential_identity", "active": False,
                          "verdict": "confirmed"})
                    results.append((o["key"], {
                        "check_id": "ad_credential_identity", "active": False,
                        "title": f"Authenticated as {who['domain']}\\{who['username']} - {label}",
                        "tool": "ldapsearch", "verdict": "confirmed", "detail": detail,
                        "output": f"{who['type']}, {who['privilege']}"
                                  + ("; groups: " + ", ".join(who["groups"][:8])
                                     if who["groups"] else ""),
                        "execution_id": ex.id}))
                # AD attack-surface: delegation + risky account settings (read-only).
                asf = ad_enum.attack_surface(host, cred)
                if asf:
                    _deleg = {"unconstrained_delegation", "constrained_delegation", "rbcd"}
                    _risky = {"passwd_notreqd", "admincount", "sid_history",
                              "shadow_credentials"}
                    attached = False
                    for cid, wanted, label in (
                        ("ad_delegation", _deleg, "AD delegation exposure"),
                        ("ad_kerberoastable", {"kerberoastable"},
                         "Kerberoastable account(s) (SPN on a user)"),
                        ("ad_risky_accounts", _risky, "Risky AD account settings")):
                        hit = [a for a in asf["accounts"] if wanted & set(a["flags"])]
                        if not hit:
                            continue
                        detail = [f"{a['username']} "
                                  f"({', '.join(sorted(wanted & set(a['flags'])))})"
                                  for a in hit]
                        emit({"type": "check", "asset": host, "port": o["port"],
                              "check": cid, "active": False, "verdict": "confirmed"})
                        res = {"check_id": cid, "active": False,
                               "title": f"{label}: {len(hit)} account(s)",
                               "tool": "ldapsearch", "verdict": "confirmed",
                               "detail": detail, "output": "; ".join(detail[:20]),
                               "execution_id": ex.id}
                        if not attached:            # merge the flags into identity once
                            res["identity"] = asf
                            attached = True
                        results.append((o["key"], res))
                # Domain/forest trust topology (read-only), once per host.
                if host not in trusts_done:
                    trusts_done.add(host)
                    trusts = ad_enum.domain_trusts(host, cred)
                    if trusts:
                        detail = [f"{t['partner']} ({t['direction']}, {t['kind']}"
                                  + (", transitive)" if t["transitive"] else ")")
                                  for t in trusts]
                        emit({"type": "check", "asset": host, "port": o["port"],
                              "check": "ad_domain_trust", "active": False,
                              "verdict": "confirmed"})
                        results.append((o["key"], {
                            "check_id": "ad_domain_trust", "active": False,
                            "title": f"Domain/forest trust(s): {len(trusts)}",
                            "tool": "ldapsearch", "verdict": "confirmed",
                            "detail": detail, "output": "; ".join(detail[:20]),
                            "execution_id": ex.id}))
                # Domain-wide AD hygiene (machine-account quota, krbtgt age, dup SPNs).
                for dc in ad_enum.domain_checks(host, cred):
                    emit({"type": "check", "asset": host, "port": o["port"],
                          "check": dc["check_id"], "active": False, "verdict": "confirmed"})
                    results.append((o["key"], {**dc, "active": False, "tool": "ldapsearch",
                                               "verdict": "confirmed", "execution_id": ex.id}))
                # DCSync: non-default principals granted the replication rights.
                dcs = ad_enum.dcsync_rights(host, cred)
                if dcs:
                    names = [d["name"] for d in dcs]
                    emit({"type": "check", "asset": host, "port": o["port"],
                          "check": "ad_dcsync_rights", "active": False, "verdict": "confirmed"})
                    results.append((o["key"], {
                        "check_id": "ad_dcsync_rights", "active": False,
                        "title": f"Non-default principals with DCSync rights: {len(dcs)}",
                        "tool": "ldapsearch", "verdict": "confirmed",
                        "detail": [f"{d['name']} ({d['sid']})" for d in dcs],
                        "output": ", ".join(names), "execution_id": ex.id}))
                # gMSAs and who can read their managed passwords.
                gmsa = ad_enum.gmsa_readers(host, cred)
                if gmsa:
                    emit({"type": "check", "asset": host, "port": o["port"],
                          "check": "ad_gmsa_readers", "active": False, "verdict": "confirmed"})
                    results.append((o["key"], {
                        "check_id": "ad_gmsa_readers", "active": False,
                        "title": f"Group Managed Service Account(s): {len(gmsa)}",
                        "tool": "ldapsearch", "verdict": "confirmed",
                        "detail": [f"{g['gmsa']} <- {', '.join(g['readers']) or '(none readable)'}"
                                   for g in gmsa],
                        "output": "; ".join(f"{g['gmsa']}: {', '.join(g['readers'][:5])}"
                                            for g in gmsa[:10]), "execution_id": ex.id}))
                # AD Certificate Services: native inventory, certipy for accurate ESC.
                adcs = ad_enum.adcs_enum(host, cred)
                if adcs:
                    emit({"type": "check", "asset": host, "port": o["port"],
                          "check": "ad_cs_present", "active": False, "verdict": "confirmed"})
                    results.append((o["key"], {
                        "check_id": "ad_cs_present", "active": False,
                        "title": f"AD Certificate Services present: {len(adcs['cas'])} CA(s), "
                                 f"{len(adcs['templates'])} template(s)",
                        "tool": "ldapsearch", "verdict": "confirmed",
                        "detail": adcs["cas"] + adcs["templates"][:60],
                        "output": "CAs: " + (", ".join(adcs["cas"]) or "(none named)"),
                        "execution_id": ex.id}))
                    vulns = (kali_tools.certipy_find(host, adcs["dns"], cred)
                             if kali_tools.certipy_available() else [])
                    if vulns:
                        detail = [f"{v['template']} ({v['esc']})" for v in vulns]
                        emit({"type": "check", "asset": host, "port": o["port"],
                              "check": "ad_adcs_vulnerable", "active": False,
                              "verdict": "confirmed"})
                        results.append((o["key"], {
                            "check_id": "ad_adcs_vulnerable", "active": False,
                            "title": f"Vulnerable certificate template(s): {len(vulns)} "
                                     "(certipy)",
                            "tool": "certipy", "verdict": "confirmed", "detail": detail,
                            "output": "; ".join(detail[:20]), "execution_id": ex.id}))
                    elif adcs["suspected"]:
                        detail = [f"{s['template']} ({s['esc']})" for s in adcs["suspected"]]
                        emit({"type": "check", "asset": host, "port": o["port"],
                              "check": "ad_esc_suspected", "active": False,
                              "verdict": "confirmed"})
                        results.append((o["key"], {
                            "check_id": "ad_esc_suspected", "active": False,
                            "title": "Certificate template(s) with ESC-prone configuration: "
                                     f"{len(adcs['suspected'])}",
                            "tool": "ldapsearch", "verdict": "confirmed", "detail": detail,
                            "output": "; ".join(detail[:20]), "execution_id": ex.id}))
            break                                      # first working cred wins per host

    if not results:
        emit({"type": "done", "status": "completed", "output_dir": str(ws.root)})
        return view
    store.record_checks_run(run_id, results, executions, confirm=False)
    view = store.current_view()
    write_exports(ws, view)
    emit({"type": "done", "status": "completed", "output_dir": str(ws.root),
          "ad_accounts": sum(len(r["detail"]) for _, r in results)})
    return view


def run_smb_authed_enum(ref: str, runs_dir: str = "runs",
                        credentials: Credentials | None = None,
                        emit: Emit | None = None,
                        cancel: threading.Event | None = None) -> dict:
    """Credentialed second wave: on SMB hosts (445), use the operator's credential(s)
    to list shares and the top-level contents of each readable disk share, flagging
    notable files. Trying each known cred against every SMB host also reveals
    credential reuse (a cred that authenticates to more than one host). Read-only;
    the secret goes via the environment, never argv, so evidence stays secret-free."""
    emit = emit or (lambda ev: None)
    cancel = cancel or threading.Event()
    ws, store, _ = _load(ref, runs_dir)
    view = store.current_view()
    creds = _authed_creds(credentials, view)
    if not creds or not smb_enum.available():
        return view
    smb_obs: dict[str, dict] = {}
    for o in store.select(None, None, open_only=True):
        if o["port"] == 445 or (o.get("service") or "").lower() in ("microsoft-ds", "smb"):
            smb_obs.setdefault(o["asset"], o)
    if not smb_obs:
        return view

    emit({"type": "phase", "phase": f"SMB authed enum ({len(smb_obs)} host(s))"})
    run_id = _make_run_id(store)
    store.snapshot_history()
    executions: list[Execution] = []
    results: list[tuple[str, dict]] = []
    reuse: dict[str, list[str]] = {}        # principal -> hosts it authenticated to
    host_ex: dict[str, str] = {}            # host -> execution id
    for host, o in smb_obs.items():
        if cancel.is_set():
            break
        for cred in creds:
            facts = smb_enum.enumerate_shares(host, cred)
            if not facts:
                continue
            reuse.setdefault(cred.principal, []).append(host)
            raw = json.dumps(facts, indent=2).encode()
            rel, sha = ws.write_evidence(
                "smb_enum", f"smb-authed-{_slug(host)}-{run_id}.json", raw)
            ex = Execution(
                id=f"smb-enum-{_slug(host)}-{run_id}", module="smb_enum",
                tool="smbclient", tool_version=nmap_version() or "unknown",
                argv=["smbclient", "-L", f"//{host}", "-U", cred.principal],
                started_at=_now(), ended_at=_now(), exit_code=0, status="completed",
                stdout_sha256=sha, raw_outputs=[{"path": rel, "sha256": sha}])
            executions.append(ex)
            host_ex[host] = ex.id
            readable, notablef = facts["readable"], facts["notable"]
            emit({"type": "check", "asset": host, "port": o["port"],
                  "check": "smb_authed", "active": False, "verdict": "confirmed"})
            results.append((o["key"], {
                "check_id": "smb_authed", "active": False,
                "title": f"Authenticated SMB: {len(readable)} readable share(s) as "
                         f"{cred.principal}",
                "tool": "smbclient", "detail": (notablef or readable), "verdict": "confirmed",
                "output": ("notable files: " + ", ".join(notablef[:20])) if notablef
                          else ("readable: " + ", ".join(readable)),
                "execution_id": ex.id}))
            break                                      # first working cred per host
    # An operator-supplied account authenticating to domain-joined hosts is
    # expected, not "reuse". Only discovered/local secrets valid on several
    # hosts are a reuse finding.
    supplied = {c.principal for c in creds if not c.source.startswith("discovered:")}
    for principal, hosts in reuse.items():
        if len(hosts) < 2 or principal in supplied:
            continue
        for h in hosts:
            results.append((smb_obs[h]["key"], {
                "check_id": "cred_reuse", "active": False,
                "title": f"Credential reuse: {principal} authenticates to "
                         f"{len(hosts)} SMB hosts",
                "tool": "smbclient", "detail": hosts, "verdict": "confirmed",
                "output": ", ".join(hosts), "execution_id": host_ex[h]}))

    if not results:
        emit({"type": "done", "status": "completed", "output_dir": str(ws.root)})
        return view
    store.record_checks_run(run_id, results, executions, confirm=False)
    view = store.current_view()
    write_exports(ws, view)
    emit({"type": "done", "status": "completed", "output_dir": str(ws.root),
          "smb_hosts": len(host_ex)})
    return view


def run_mssql_authed_enum(ref: str, runs_dir: str = "runs",
                          credentials: Credentials | None = None,
                          emit: Emit | None = None,
                          cancel: threading.Event | None = None) -> dict:
    """Credentialed MSSQL enumeration: on MSSQL hosts (1433), use the operator's or
    a recovered credential to log in (Windows auth) and read-only enumerate the
    databases, linked servers and sysadmin membership. Linked servers and sysadmin
    are lateral-movement footholds. Enumeration only - no command execution. The
    secret goes via stdin, never argv, so evidence stays secret-free."""
    emit = emit or (lambda ev: None)
    cancel = cancel or threading.Event()
    ws, store, _ = _load(ref, runs_dir)
    view = store.current_view()
    creds = _authed_creds(credentials, view)
    if not creds or not kali_tools.mssql_available():
        return view
    sql_obs: dict[str, dict] = {}
    for o in store.select(None, None, open_only=True):
        if o["port"] == 1433 or (o.get("service") or "").lower() in (
                "ms-sql-s", "mssql", "ms-sql"):
            sql_obs.setdefault(o["asset"], o)
    if not sql_obs:
        return view

    emit({"type": "phase", "phase": f"MSSQL authed enum ({len(sql_obs)} host(s))"})
    run_id = _make_run_id(store)
    store.snapshot_history()
    executions: list[Execution] = []
    results: list[tuple[str, dict]] = []
    for host, o in sql_obs.items():
        if cancel.is_set():
            break
        for cred in creds:
            info = kali_tools.mssql_enum(host, cred)
            if not info or not info.get("auth"):
                continue
            dbs, links = info.get("databases", []), info.get("links", [])
            sysadmin = info.get("sysadmin", False)
            raw = json.dumps({"host": host, "login": cred.principal, "sysadmin": sysadmin,
                              "databases": dbs, "linked_servers": links}, indent=2).encode()
            rel, sha = ws.write_evidence(
                "mssql", f"mssql-authed-{_slug(host)}-{run_id}.json", raw)
            ex = Execution(
                id=f"mssql-{_slug(host)}-{run_id}", module="kali_tools",
                tool="mssqlclient", tool_version=nmap_version() or "unknown",
                argv=["mssqlclient", "-windows-auth", f"{cred.principal}@{host}",
                      "(enum databases/linked-servers/sysadmin)"],
                started_at=_now(), ended_at=_now(), exit_code=0, status="completed",
                stdout_sha256=sha, raw_outputs=[{"path": rel, "sha256": sha}])
            executions.append(ex)
            detail = [f"databases ({len(dbs)}): " + ", ".join(dbs[:20])] if dbs else []
            if links:
                detail.append("linked servers: " + ", ".join(links))
                detail.append("high")        # lateral-movement foothold
            if sysadmin:
                detail.append("sysadmin")
                detail.append("high")
            emit({"type": "check", "asset": host, "port": o["port"],
                  "check": "mssql_authed", "active": False, "verdict": "confirmed"})
            results.append((o["key"], {
                "check_id": "mssql_authed", "active": False,
                "title": f"Authenticated MSSQL access: {cred.principal}"
                         + (" (sysadmin)" if sysadmin else ""),
                "tool": "mssqlclient", "verdict": "confirmed",
                "detail": detail or ["authenticated"],
                "output": f"login {cred.principal}; {len(dbs)} db(s); "
                          f"{len(links)} linked server(s); sysadmin={sysadmin}",
                "execution_id": ex.id}))
            break                            # one working cred per host is enough
    if not results:
        emit({"type": "done", "status": "completed", "output_dir": str(ws.root)})
        return view
    store.record_checks_run(run_id, results, executions, confirm=False)
    view = store.current_view()
    write_exports(ws, view)
    emit({"type": "done", "status": "completed", "output_dir": str(ws.root),
          "mssql_hosts": len(sql_obs)})
    return view


def run_cred_tools(ref: str, runs_dir: str = "runs",
                   credentials: Credentials | None = None,
                   emit: Emit | None = None,
                   cancel: threading.Event | None = None) -> dict:
    """Credentialed second wave using optional Exegol/Kali tools when present.

    Kerberoasts via impacket GetUserSPNs (needs valid creds + the realm from the
    identity model) and saves the $krb5tgs$ hashes to loot/hashes for offline
    cracking. Skipped entirely when the tool isn't installed. The password is fed on
    stdin, never argv, so it never reaches the stored evidence."""
    emit = emit or (lambda ev: None)
    cancel = cancel or threading.Event()
    ws, store, _ = _load(ref, runs_dir)
    view = store.current_view()
    creds = _authed_creds(credentials, view)
    realms = _realms_from_view(view)
    if not creds or not realms or not kali_tools.kerberoast_available():
        return view
    dc_obs: dict[str, dict] = {}
    for o in store.select(None, None, open_only=True):
        if o["port"] in (88, 389, 445) or (o.get("service") or "").lower() in _KRB_SERVICES:
            dc_obs.setdefault(o["asset"], o)
    if not dc_obs:
        return view

    emit({"type": "phase", "phase": "kerberoast (GetUserSPNs)"})
    run_id = _make_run_id(store)
    store.snapshot_history()
    executions: list[Execution] = []
    results: list[tuple[str, dict]] = []
    for host, o in dc_obs.items():
        if cancel.is_set():
            break
        done = False
        for realm in realms:
            for cred in creds:
                tgs = kali_tools.kerberoast(host, realm, cred)
                if not tgs:
                    continue
                loot_rel = hashes.record(ws.root, "krb5tgs", tgs)
                spn_users = kali_tools.tgs_users(tgs)
                ex = Execution(
                    id=f"kerberoast-{_slug(host)}-{run_id}", module="kali_tools",
                    tool="GetUserSPNs", tool_version="impacket",
                    argv=["GetUserSPNs", f"{realm.lower()}/{cred.username}",
                          "-dc-ip", host, "-request"],
                    started_at=_now(), ended_at=_now(), exit_code=0, status="completed",
                    stdout_sha256="", raw_outputs=[])
                executions.append(ex)
                emit({"type": "check", "asset": host, "port": o["port"],
                      "check": "kerberoast", "active": False, "verdict": "confirmed"})
                out = ", ".join(spn_users)
                if loot_rel:
                    out += f" - {len(tgs)} hash(es) saved to {loot_rel} (hashcat -m 13100)"
                results.append((o["key"], {
                    "check_id": "kerberoast", "active": False,
                    "title": f"Kerberoastable SPN account(s): {', '.join(spn_users)}",
                    "tool": "GetUserSPNs", "detail": spn_users, "verdict": "confirmed",
                    "output": out, "execution_id": ex.id,
                    "credentials": [{"username": u, "secret": hashes.fingerprint(line),
                                     "type": "krb5tgs"}
                                    for u, line in zip(spn_users, tgs, strict=False)],
                    "identity": {"domain": realm.lower(), "naming_contexts": [],
                                 "accounts": [{"username": u, "domain": realm.lower(),
                                               "rid": None, "flags": ["kerberoastable"]}
                                              for u in spn_users]}}))
                done = True
                break
            if done:
                break

    if not results:
        emit({"type": "done", "status": "completed", "output_dir": str(ws.root)})
        return view
    store.record_checks_run(run_id, results, executions, confirm=False)
    view = store.current_view()
    write_exports(ws, view)
    emit({"type": "done", "status": "completed", "output_dir": str(ws.root)})
    return view


def run_crack(ref: str, runs_dir: str = "runs", wordlist: str | None = None,
              timeout: int = 300, into: Credentials | None = None,
              emit: Emit | None = None, cancel: threading.Event | None = None) -> dict:
    """Second wave: offline-crack captured hash loot into live credentials and add
    them to the run's credential set (*into*), so the authenticated stages that follow
    reuse them with no operator step. Self-skips when hashcat/wordlist/loot are absent.
    Records a secret-free finding per recovered credential (the secret stays in memory
    and in loot/, never in the stored assessment)."""
    emit = emit or (lambda ev: None)
    cancel = cancel or threading.Event()
    ws, store, _ = _load(ref, runs_dir)
    view = store.current_view()
    if cancel.is_set() or not crack.available():
        return view
    recovered = crack.crack_loot(ws.root / "loot", wordlist=wordlist, timeout=timeout)
    if not recovered:
        return view
    emit({"type": "phase", "phase": f"crack ({len(recovered)} credential(s) recovered)"})
    if into is not None:
        have = {(c.username.lower(), c.domain.lower()) for c in into.items}
        into.items += [c for c in recovered
                       if (c.username.lower(), c.domain.lower()) not in have]
    # Anchor the finding to an AD port when present, else any open port - a cracked
    # DB credential (ports 3306/5432, no 88/445) must surface too, not just AD loot.
    opens = store.select(None, None, open_only=True)
    anchor = (next((o for o in opens if o["port"] in (88, 445)), None)
              or (opens[0] if opens else None))
    if anchor:
        princ = sorted({f"{c.domain}\\{c.username}" if c.domain else c.username
                        for c in recovered})
        run_id = _make_run_id(store)
        store.snapshot_history()
        store.record_checks_run(run_id, [(anchor["key"], {
            "check_id": "cracked_credential", "active": False,
            "title": f"Credential(s) recovered by offline cracking: {', '.join(princ)}",
            "tool": "hashcat", "detail": princ, "verdict": "confirmed",
            "output": "recovered from captured hash loot (Kerberos / database)",
            "execution_id": f"crack-{run_id}"})], [], confirm=False)
        write_exports(ws, store.current_view())
    emit({"type": "done", "status": "completed", "output_dir": str(ws.root),
          "cracked": len(recovered)})
    return store.current_view()


def run_deep(ref: str, runs_dir: str = "runs", confirm: bool = False,
             gentle: bool = False, web: bool = True, do_checks: bool = True,
             followup: bool = True, research: bool = True, smb_spider: bool = True,
             db_loot: bool = True, kerberos_enum: bool = True, do_crack: bool = True,
             crack_wordlist: str | None = None, crack_timeout: int = 300,
             credentials: Credentials | None = None, userlist: str | None = None,
             emit: Emit | None = None, cancel: threading.Event | None = None) -> dict:
    """Auto-launch per-service deep enumeration on an existing assessment.

    This is the orchestration seam: the single engine-owned place that decides
    what deep work to launch for what discovery found. Each stage dispatches by
    service (run_web_recon over web services; run_checks over every service via
    its NSE checks + tool adapters), so adding a service enumerator automatically
    widens what gets run here. A stage with nothing to do is skipped, not fatal.
    """
    emit = emit or (lambda ev: None)
    cancel = cancel or threading.Event()
    # One shared credential set for the whole deep run: the crack stage adds any
    # cracked accounts to it in place, so the authenticated stages after it reuse
    # them automatically (point-and-click escalation, no operator step).
    creds = credentials if credentials is not None else Credentials()
    for stage, enabled, fn in (
        ("web recon", web, lambda: run_web_recon(ref, runs_dir, emit=emit, cancel=cancel)),
        ("service checks", do_checks, lambda: run_checks(
            ref, runs_dir, confirm=confirm, gentle=gentle, emit=emit, cancel=cancel)),
        # Second wave: only after checks ran (it feeds on their content-discovery).
        ("follow-up", do_checks and followup,
         lambda: run_followup(ref, runs_dir, gentle=gentle, emit=emit, cancel=cancel)),
        ("research", do_checks and research,
         lambda: run_research(ref, runs_dir, emit=emit, cancel=cancel)),
        ("smb spider", do_checks and smb_spider,
         lambda: run_smb_spider(ref, runs_dir, emit=emit, cancel=cancel)),
        ("db loot", do_checks and db_loot,
         lambda: run_db_loot(ref, runs_dir, emit=emit, cancel=cancel)),
        # After checks: the identity model now has the realm from the LDAP pass.
        ("kerberos user-enum", do_checks and kerberos_enum,
         lambda: run_kerberos_userenum(ref, runs_dir, userlist=userlist, emit=emit,
                                       cancel=cancel,
                                       name_sweep=_KRB_NAME_SWEEP if (confirm and not gentle)
                                       else 0)),
        # Crack captured loot into live creds BEFORE the authed wave, so recovered
        # accounts flow straight into it. Self-skips without hashcat/wordlist/loot.
        ("crack", do_checks and do_crack and crack.available(),
         lambda: run_crack(ref, runs_dir, wordlist=crack_wordlist, timeout=crack_timeout,
                           into=creds, emit=emit, cancel=cancel)),
        # Credentialed wave: runs after checks/crack so it reuses any credential the
        # run supplied OR recovered; each stage self-skips with no credential/host.
        ("AD authed enum", do_checks,
         lambda: run_ad_authed_enum(ref, runs_dir, credentials=creds,
                                    emit=emit, cancel=cancel)),
        ("SMB authed enum", do_checks,
         lambda: run_smb_authed_enum(ref, runs_dir, credentials=creds,
                                     emit=emit, cancel=cancel)),
        ("MSSQL authed enum", do_checks,
         lambda: run_mssql_authed_enum(ref, runs_dir, credentials=creds,
                                       emit=emit, cancel=cancel)),
        ("kerberoast", do_checks,
         lambda: run_cred_tools(ref, runs_dir, credentials=creds,
                                emit=emit, cancel=cancel)),
    ):
        if not enabled or cancel.is_set():
            continue
        # Second-wave stages print their own phase line only when they have work,
        # so don't announce them here or a run with nothing to do shows empty phases.
        if stage not in _SELF_ANNOUNCING:
            emit({"type": "phase", "phase": stage})
        try:
            fn()
        except EngineError as exc:
            emit({"type": "warn", "message": f"{stage} skipped: {exc}"})

    # Convergence: kerberoast just wrote fresh TGS loot that the pre-authed crack
    # stage could not have seen. Crack it and, when that recovers a new account,
    # run the authed wave again so the new credential enumerates too - repeat
    # until a crack pass adds nothing. crack_loot is potfile-backed, so re-cracking
    # the whole loot dir each cycle is cheap. Bounded so a surprising loot set
    # cannot spin forever. shortcut: cap at 3 extra cycles, raise if a real
    # directory ever needs deeper SPN->crack->SPN chaining.
    if do_checks and do_crack and crack.available():
        for _ in range(3):
            if cancel.is_set():
                break
            before = len(creds.items)
            run_crack(ref, runs_dir, wordlist=crack_wordlist, timeout=crack_timeout,
                      into=creds, emit=emit, cancel=cancel)
            if len(creds.items) == before:
                break  # converged: nothing new cracked this cycle
            emit({"type": "phase", "phase": "re-enumerating with newly cracked credentials"})
            for stage, fn in (
                ("AD authed enum", lambda: run_ad_authed_enum(
                    ref, runs_dir, credentials=creds, emit=emit, cancel=cancel)),
                ("SMB authed enum", lambda: run_smb_authed_enum(
                    ref, runs_dir, credentials=creds, emit=emit, cancel=cancel)),
                ("MSSQL authed enum", lambda: run_mssql_authed_enum(
                    ref, runs_dir, credentials=creds, emit=emit, cancel=cancel)),
                ("kerberoast", lambda: run_cred_tools(
                    ref, runs_dir, credentials=creds, emit=emit, cancel=cancel)),
            ):
                if cancel.is_set():
                    break
                try:
                    fn()
                except EngineError as exc:
                    emit({"type": "warn", "message": f"{stage} skipped: {exc}"})
    return load_view(ref, runs_dir)


def run_enumerate(config: AssessmentConfig, confirm: bool = False, gentle: bool = False,
                  web: bool = True, do_checks: bool = True, do_crack: bool = True,
                  crack_wordlist: str | None = None, crack_timeout: int = 300,
                  credentials: Credentials | None = None, userlist: str | None = None,
                  emit: Emit | None = None,
                  cancel: threading.Event | None = None) -> dict:
    """Aim-and-enumerate: discover services, then auto-launch per-service deep
    enumeration in one engine-owned flow (design §4; UI-independent)."""
    emit = emit or (lambda ev: None)
    cancel = cancel or threading.Event()
    assessment = run_assessment(config, emit=emit, cancel=cancel)
    if assessment.status not in ("completed", "partial"):
        return load_view(assessment.output_dir)
    runs_dir = str(Path(assessment.output_dir).parent)
    return run_deep(assessment.output_dir, runs_dir, confirm=confirm, gentle=gentle,
                    web=web, do_checks=do_checks, do_crack=do_crack,
                    crack_wordlist=crack_wordlist, crack_timeout=crack_timeout,
                    credentials=credentials, userlist=userlist, emit=emit, cancel=cancel)


def load_view(ref: str, runs_dir: str = "runs") -> dict:
    """Current state of a saved assessment (for `icepick show`)."""
    ws, store, _ = _load(ref, runs_dir)
    return store.current_view()


def merge_views(refs: list[str], runs_dir: str = "runs",
                name: str = "Engagement - combined") -> dict:
    """Combine several saved assessments into one view for a single engagement report.
    Assets / findings / executions / observations / runs concatenate; the AD identity
    model is rebuilt across every observation, so accounts dedup and normalize across
    runs instead of being counted once per assessment."""
    from icepick import identity
    views = [load_view(r, runs_dir) for r in refs]
    if not views:
        raise EngineError("no assessments to combine")
    base = dict(views[0])
    base["name"] = name
    base["assessment_id"] = "combined"
    for key in ("assets", "findings", "executions", "observations", "runs"):
        base[key] = [x for v in views for x in v.get(key, [])]
    targets = [t for v in views
               for t in ((v.get("config") or {}).get("scope") or {}).get("targets", [])]
    base["config"] = {"profile": "combined", "ports": "varies",
                      "scope": {"targets": targets}}
    base["identity"] = identity.build_identity(base["observations"])
    return base
