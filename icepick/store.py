"""Cross-run assessment state (design §4.3, §4.4 — Ghost Protocol).

`assessment.json` is both the current report and the persistent store: it holds
tracked observations (keyed by asset:proto/port), their verification status and
per-observation history, the list of runs, and all executions. Each recheck or
verify snapshots the prior state into ``history/<run_id>.json`` before mutating,
so previous states are preserved rather than overwritten.
"""
from __future__ import annotations

import datetime as _dt
import json
from dataclasses import dataclass, field

from icepick import __codename__, __version__, identity
from icepick.findings import build_findings
from icepick.model import Execution, ScanResult, _addr_sort_key
from icepick.workspace import Workspace


def obs_key(asset: str, protocol: str, port: int) -> str:
    return f"{asset}:{protocol}/{port}"


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


@dataclass
class Diff:
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)      # was open, now gone
    changed: list[dict] = field(default_factory=list)      # {key, before, after}
    unchanged: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"added": self.added, "removed": self.removed,
                "changed": self.changed, "unchanged": self.unchanged}

    @property
    def is_empty(self) -> bool:
        return not (self.added or self.removed or self.changed)


# Attributes compared to decide "changed".
_TRACKED_ATTRS = ("service", "product", "version", "state")


class AssessmentStore:
    FILE = "assessment.json"

    def __init__(self, ws: Workspace, data: dict):
        self.ws = ws
        self.data = data
        self.observations: dict[str, dict] = {
            o["key"]: o for o in data.get("observations", [])}
        self.runs: list[dict] = data.get("runs", [])
        self.executions: list[dict] = data.get("executions", [])

    # ---- lifecycle ----------------------------------------------------
    @classmethod
    def create(cls, ws: Workspace, name: str, config: dict,
               dependencies: list[dict]) -> AssessmentStore:
        return cls(ws, {
            "icepick_version": __version__, "codename": __codename__,
            "assessment_id": ws.root.name, "name": name, "config": config,
            "dependencies": dependencies, "status": "created",
            "runs": [], "executions": [], "observations": [], "messages": [],
        })

    @classmethod
    def load(cls, ws: Workspace) -> AssessmentStore:
        path = ws.path(cls.FILE)
        if not path.is_file():
            raise FileNotFoundError(f"No assessment at {ws.root} ({cls.FILE} missing)")
        return cls(ws, json.loads(path.read_text(encoding="utf-8")))

    @property
    def latest_run_id(self) -> str | None:
        return self.runs[-1]["run_id"] if self.runs else None

    def snapshot_history(self) -> None:
        """Preserve the current report before a mutation (design §4.4)."""
        rid = self.latest_run_id
        cur = self.ws.path(self.FILE)
        if rid and cur.is_file():
            hist = self.ws.path("history", f"{rid}.json")
            hist.parent.mkdir(parents=True, exist_ok=True)
            hist.write_bytes(cur.read_bytes())

    # ---- scan runs (initial + recheck) -------------------------------
    def record_scan_run(self, run_id: str, kind: str, status: str,
                        result: ScanResult, executions: list[Execution],
                        scanned_targets: list[str], scanned_ports: list[int],
                        messages: list[str]) -> Diff:
        ts = _now()
        diff = Diff()
        new: dict[str, dict] = {}
        for asset in result.assets:
            for svc in asset.services:
                key = obs_key(asset.address, svc.protocol, svc.port)
                new[key] = {
                    "key": key, "asset": asset.address, "hostname": asset.hostname,
                    "port": svc.port, "protocol": svc.protocol, "state": "open",
                    "service": svc.name, "product": svc.product,
                    "version": svc.version, "cpes": list(svc.cpes),
                    "banner": svc.banner or None,
                    "confidence": "suspected" if svc.version else "confirmed",
                }

        for key, attrs in new.items():
            if key not in self.observations:
                obs = dict(attrs)
                obs.update(verification="not_verified", verification_note=None,
                           verification_source=None, first_seen=run_id,
                           last_seen=run_id, source_execution=executions[0].id
                           if executions else "",
                           history=[_event(run_id, ts, "observed", attrs)])
                self.observations[key] = obs
                diff.added.append(key)
            else:
                obs = self.observations[key]
                before = {a: obs.get(a) for a in _TRACKED_ATTRS}
                after = {a: attrs.get(a) for a in _TRACKED_ATTRS}
                obs.update({k: attrs[k] for k in attrs})
                obs["last_seen"] = run_id
                if before != after:
                    # A changed service invalidates any prior verification.
                    obs.update(verification="not_verified", verification_source=None,
                               verification_note=None)
                    obs["history"].append(_event(run_id, ts, "changed", attrs))
                    diff.changed.append({"key": key, "before": before, "after": after})
                else:
                    diff.unchanged.append(key)

        scanned = {obs_key(a, "tcp", p) for a in scanned_targets for p in scanned_ports}
        for key, obs in self.observations.items():
            if key in scanned and key not in new and obs.get("state") == "open":
                obs["state"] = "closed"
                obs["last_seen"] = run_id
                obs["history"].append(_event(run_id, ts, "closed", obs))
                diff.removed.append(key)

        for ex in executions:
            self.executions.append(ex.to_dict())
        self.runs.append({
            "run_id": run_id, "kind": kind, "status": status, "timestamp": ts,
            "scanned_targets": scanned_targets, "scanned_ports_count": len(scanned_ports),
            "execution_ids": [e.id for e in executions], "messages": messages,
            "diff": diff.to_dict(),
        })
        self.data["status"] = status
        return diff

    # ---- verification -------------------------------------------------
    def select(self, targets: list[str] | None, ports: list[int] | None,
               open_only: bool = True) -> list[dict]:
        out = []
        for obs in self.observations.values():
            if open_only and obs.get("state") != "open":
                continue
            if targets and obs["asset"] not in targets:
                continue
            if ports and obs["port"] not in ports:
                continue
            out.append(obs)
        return out

    def apply_verification(self, run_id: str, updates: list[tuple[str, str, str | None]],
                          source: str) -> None:
        """updates: list of (key, status, note). Records a verify run."""
        ts = _now()
        for key, status, note in updates:
            obs = self.observations.get(key)
            if not obs:
                continue
            obs.update(verification=status, verification_note=note,
                       verification_source=source)
            obs["history"].append({
                "run_id": run_id, "timestamp": ts, "event": "verified",
                "verification": status, "note": note, "source": source})
        self.runs.append({
            "run_id": run_id, "kind": "verify", "status": "completed",
            "timestamp": ts, "source": source,
            "verified": [{"key": k, "status": s} for k, s, _ in updates],
        })

    def record_web_run(self, run_id: str, web_updates: list[tuple[str, dict]],
                       execution: Execution) -> None:
        """Attach web-recon data to observations and record the run (v0.4)."""
        ts = _now()
        web_names = {"http", "https", "http-proxy", "http-alt", "https-alt", "ssl/http"}
        for key, web in web_updates:
            obs = self.observations.get(key)
            if not obs:
                continue
            obs["web"] = web
            # The HTTP probe is better evidence of "is this web" than nmap's
            # guess: relabel a mislabelled service (e.g. "ppp" on :3000).
            if web.get("reachable") and obs.get("service") not in web_names:
                obs["service"] = "https" if str(web.get("url", "")).startswith("https") else "http"
            obs["history"].append({"run_id": run_id, "timestamp": ts,
                                   "event": "web_recon",
                                   "reachable": web.get("reachable")})
        self.executions.append(execution.to_dict())
        self.runs.append({"run_id": run_id, "kind": "web_recon",
                         "status": "completed", "timestamp": ts,
                         "execution_ids": [execution.id],
                         "web_services": len(web_updates)})
        self.data["status"] = "completed"

    def record_checks_run(self, run_id: str, results: list[tuple[str, dict]],
                          executions: list[Execution], confirm: bool) -> None:
        """Attach NSE-check results to observations; confirm sets verification."""
        ts = _now()
        for key, res in results:
            obs = self.observations.get(key)
            if not obs:
                continue
            obs.setdefault("checks", []).append(res)
            obs["history"].append({"run_id": run_id, "timestamp": ts,
                                   "event": "check", "check": res["check_id"],
                                   "verdict": res["verdict"]})
            if res["verdict"] == "confirmed":
                obs.update(verification="confirmed", verification_source="check",
                           verification_note=res["title"])
        for ex in executions:
            self.executions.append(ex.to_dict())
        self.runs.append({"run_id": run_id, "kind": "checks", "status": "completed",
                         "timestamp": ts, "confirm": confirm,
                         "execution_ids": [e.id for e in executions],
                         "checks": [{"key": k, "check": r["check_id"],
                                     "verdict": r["verdict"]} for k, r in results]})
        self.data["status"] = "completed"

    # ---- rendering ----------------------------------------------------
    def current_view(self) -> dict:
        obs_list = sorted(self.observations.values(),
                          key=lambda o: (_addr_sort_key(o["asset"]), o["port"]))
        assets: dict[str, dict] = {}
        for o in obs_list:
            if o.get("state") != "open":
                continue
            a = assets.setdefault(o["asset"], {
                "address": o["asset"], "hostname": o.get("hostname"),
                "status": "up", "services": []})
            a["services"].append({
                "port": o["port"], "protocol": o["protocol"], "state": o["state"],
                "name": o["service"], "product": o.get("product"),
                "version": o.get("version"), "cpes": o.get("cpes") or [],
                "banner": o.get("banner"), "verification": o["verification"]})
        view = {
            "icepick_version": self.data.get("icepick_version", __version__),
            "codename": self.data.get("codename", __codename__),
            "assessment_id": self.data["assessment_id"], "name": self.data["name"],
            "status": self.data.get("status", "created"),
            "config": self.data.get("config", {}),
            "dependencies": self.data.get("dependencies", []),
            "runs": self.runs, "executions": self.executions,
            "assets": [assets[k] for k in sorted(assets, key=_addr_sort_key)],
            "observations": obs_list,
            "findings": [f.to_dict() for f in build_findings(obs_list)],
            "identity": identity.build_identity(obs_list),
            "latest_diff": self.runs[-1].get("diff") if self.runs else None,
            "messages": self.data.get("messages", []),
        }
        self.data.update(view)
        return view

    def save(self) -> dict:
        view = self.current_view()
        self.ws.write_text(self.FILE, json.dumps(view, indent=2, default=str))
        return view


def _event(run_id: str, ts: str, event: str, attrs: dict) -> dict:
    return {"run_id": run_id, "timestamp": ts, "event": event,
            "state": attrs.get("state", "open"), "service": attrs.get("service"),
            "product": attrs.get("product"), "version": attrs.get("version")}
