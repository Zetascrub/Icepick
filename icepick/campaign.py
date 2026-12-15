"""Multi-target campaigns (roadmap v0.12 "Lighthouse").

A campaign runs the normal assessment pipeline against several targets in turn,
each producing its own assessment under the campaign directory, and records
per-target progress to ``campaign.json`` so an interrupted campaign resumes
where it left off. A campaign is a batch of ordinary assessments: scope,
safety and credential rules are unchanged.

The orchestration here (parse, merge defaults, iterate, persist, resume) takes
an injected ``runner`` so it is testable without the engine; the CLI wires the
runner to ``run_assessment``/``run_deep``.
"""
from __future__ import annotations

import datetime as _dt
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import yaml

from icepick.config import AssessmentConfig, ConfigError

STATE_FILE = "campaign.json"
_DONE = ("completed", "partial")

_DURATION = re.compile(r"^(\d+)\s*([smhd]?)$")
_DURATION_MULT = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_duration(text: str) -> int:
    """Parse a schedule interval like '30s', '15m', '6h', '1d' (bare = seconds)."""
    m = _DURATION.match(str(text).strip().lower())
    if not m:
        raise ConfigError(f"Invalid interval '{text}' (use e.g. 30m, 6h, 1d)")
    seconds = int(m.group(1)) * _DURATION_MULT[m.group(2)]
    if seconds <= 0:
        raise ConfigError("Interval must be positive")
    return seconds

# A runner executes one target, given the target and its prior state entry (or
# None on the first run), and returns {"assessment_id": str, "status": str} and
# optionally "diff" (a service-level diff dict, as produced by a recheck).
Runner = Callable[["CampaignTarget", "dict | None"], dict]
Emit = Callable[[dict], None]


@dataclass
class CampaignTarget:
    key: str
    config: AssessmentConfig


@dataclass
class Campaign:
    name: str
    output_dir: str
    targets: list[CampaignTarget]
    deep: bool = False
    confirm: bool = False
    web: bool = False
    gentle: bool = False
    crack: bool = True
    crack_wordlist: str | None = None
    crack_timeout: int = 300
    creds_file: str | None = None

    @classmethod
    def from_dict(cls, data: dict) -> Campaign:
        if not isinstance(data, dict):
            raise ConfigError("Campaign root must be a mapping")
        name = str(data.get("name") or "campaign")
        output_dir = str(data.get("output_dir") or f"runs/{_slug(name)}")
        raw_targets = data.get("targets")
        if not isinstance(raw_targets, list) or not raw_targets:
            raise ConfigError("Campaign needs a non-empty 'targets' list")
        defaults = data.get("defaults") or {}
        if not isinstance(defaults, dict):
            raise ConfigError("Campaign 'defaults' must be a mapping")

        targets: list[CampaignTarget] = []
        seen: set[str] = set()
        for i, entry in enumerate(raw_targets):
            cfg = _target_config(entry, defaults, output_dir, i)
            if cfg.name in seen:
                raise ConfigError(
                    f"Duplicate campaign target name '{cfg.name}' "
                    "(give each target a unique 'name')")
            seen.add(cfg.name)
            targets.append(CampaignTarget(key=cfg.name, config=cfg))

        return cls(
            name=name, output_dir=output_dir, targets=targets,
            deep=bool(data.get("deep", False)),
            confirm=bool(data.get("confirm", False)),
            web=bool(data.get("web", False)),
            gentle=bool(data.get("gentle", False)),
            crack=bool(data.get("crack", True)),
            crack_wordlist=str(data["crack_wordlist"]) if data.get("crack_wordlist") else None,
            crack_timeout=int(data.get("crack_timeout", 300)),
            creds_file=str(data["creds_file"]) if data.get("creds_file") else None,
        )

    @classmethod
    def from_yaml(cls, path: str | Path) -> Campaign:
        p = Path(path).expanduser()
        if not p.is_file():
            raise ConfigError(f"Campaign file not found: {p}")
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        return cls.from_dict(data)


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "campaign"


def _target_config(entry, defaults: dict, output_dir: str, idx: int) -> AssessmentConfig:
    """Turn one campaign target entry into an AssessmentConfig, defaults merged."""
    merged = dict(defaults)
    if isinstance(entry, str):
        hosts = [entry]
        name = entry
    elif isinstance(entry, dict):
        if entry.get("targets"):
            hosts = list(entry["targets"])
        elif entry.get("target"):
            hosts = [entry["target"]]
        else:
            raise ConfigError(
                f"Campaign target #{idx + 1} needs 'target' or 'targets'")
        merged.update({k: v for k, v in entry.items()
                       if k not in ("target", "targets")})
        name = str(entry.get("name") or hosts[0])
    else:
        raise ConfigError(
            f"Campaign target #{idx + 1} must be a string or a mapping")

    cfg_dict: dict = {
        "name": name,
        "scope": {"targets": hosts,
                  "exclusions": list(merged.get("exclusions") or [])},
        "output_dir": output_dir,
    }
    for k in ("profile", "ports", "udp", "limits"):
        if k in merged:
            cfg_dict[k] = merged[k]
    return AssessmentConfig.from_dict(cfg_dict)


def _now() -> str:
    return _dt.datetime.now().isoformat(timespec="seconds")


def load_state(output_dir: str | Path) -> dict:
    """Return the saved per-target state ({} if none or unreadable)."""
    p = Path(output_dir) / STATE_FILE
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data.get("targets", {}) if isinstance(data, dict) else {}


def _save_state(output_dir: str | Path, name: str, targets_state: dict) -> None:
    p = Path(output_dir)
    p.mkdir(parents=True, exist_ok=True)
    doc = {"name": name, "updated": _now(), "targets": targets_state}
    tmp = p / (STATE_FILE + ".tmp")
    tmp.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    tmp.replace(p / STATE_FILE)


def summarize(campaign: Campaign, state: dict) -> dict:
    counts: dict[str, int] = {}
    for t in campaign.targets:
        status = (state.get(t.key) or {}).get("status", "pending")
        counts[status] = counts.get(status, 0) + 1
    return {"name": campaign.name, "output_dir": campaign.output_dir,
            "total": len(campaign.targets), "counts": counts, "targets": state}


def _skip_reason(mode: str, prev: dict | None) -> str | None:
    """Why this target is skipped this run, or None to run it.

    resume:  skip targets already finished (so a re-run completes what's left).
    restart: run everything fresh.
    recheck: re-scan only targets that have a prior assessment to diff against.
    """
    if mode == "restart":
        return None
    if mode == "recheck":
        if not (prev and prev.get("assessment_id")):
            return "never run"
        return None
    if prev and prev.get("status") in _DONE:      # resume
        return prev["status"]
    return None


def run_campaign(campaign: Campaign, runner: Runner, *, mode: str = "resume",
                 emit: Emit | None = None, cancel=None) -> dict:
    """Run each target in turn, persisting after each so the campaign is
    resumable. *mode* is resume (skip finished), restart (run all fresh) or
    recheck (re-scan finished targets and diff). A single target failing is
    recorded and does not stop the rest. The prior state entry is passed to the
    runner so it can choose a fresh scan vs. a recheck."""
    emit = emit or (lambda ev: None)
    state = {} if mode == "restart" else load_state(campaign.output_dir)
    total = len(campaign.targets)

    for i, target in enumerate(campaign.targets, 1):
        if cancel is not None and cancel.is_set():
            emit({"type": "campaign_cancelled", "done": i - 1, "total": total})
            break
        prev = state.get(target.key)
        reason = _skip_reason(mode, prev)
        if reason is not None:
            emit({"type": "campaign_skip", "key": target.key,
                  "status": reason, "index": i, "total": total})
            continue

        emit({"type": "campaign_target_start", "key": target.key,
              "index": i, "total": total})
        entry = {"status": "running", "started": _now(),
                 "assessment_id": prev.get("assessment_id") if prev else None,
                 "finished": None, "error": None, "diff": None}
        state[target.key] = entry
        _save_state(campaign.output_dir, campaign.name, state)
        try:
            result = runner(target, prev)
            entry["assessment_id"] = result.get("assessment_id") or entry["assessment_id"]
            entry["status"] = result.get("status") or "completed"
            entry["diff"] = result.get("diff")
        except Exception as exc:  # one target must never kill the campaign
            entry["status"] = "failed"
            entry["error"] = str(exc)
            emit({"type": "campaign_target_error", "key": target.key,
                  "error": str(exc)})
        entry["finished"] = _now()
        state[target.key] = entry
        _save_state(campaign.output_dir, campaign.name, state)
        emit({"type": "campaign_target_done", "key": target.key,
              "status": entry["status"], "index": i, "total": total})

    return summarize(campaign, state)


def campaign_diff(campaign: Campaign, state: dict) -> dict:
    """Aggregate the per-target service-level diffs recorded in state into a
    campaign-wide view: totals plus a per-target breakdown of what changed.
    Targets with no recorded diff (or an empty one) are omitted."""
    totals = {"added": 0, "removed": 0, "changed": 0}
    per_target: dict[str, dict] = {}
    for t in campaign.targets:
        d = (state.get(t.key) or {}).get("diff")
        if not d:
            continue
        added = list(d.get("added") or [])
        removed = list(d.get("removed") or [])
        changed = [c.get("key") for c in (d.get("changed") or [])]
        if not (added or removed or changed):
            continue
        per_target[t.key] = {"added": added, "removed": removed, "changed": changed}
        totals["added"] += len(added)
        totals["removed"] += len(removed)
        totals["changed"] += len(changed)
    return {"name": campaign.name, "totals": totals, "targets": per_target}


def campaign_alerts(diff: dict) -> list[str]:
    """Human-readable alert lines for a campaign diff (empty if nothing changed)."""
    out: list[str] = []
    for key, d in diff["targets"].items():
        parts = []
        if d["added"]:
            parts.append(f"{len(d['added'])} new ({', '.join(d['added'])})")
        if d["removed"]:
            parts.append(f"{len(d['removed'])} gone ({', '.join(d['removed'])})")
        if d["changed"]:
            parts.append(f"{len(d['changed'])} changed ({', '.join(d['changed'])})")
        out.append(f"{key}: " + "; ".join(parts))
    return out
