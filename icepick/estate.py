"""Estate-wide correlation and triage (v0.13 "Beacon").

A campaign runs each target as its own assessment, so findings live in N
separate ``assessment.json`` silos. This module lifts the per-assessment
correlation engine to the whole campaign: it pools every target's open
observations and runs the existing ``build_findings`` over the union, so a
finding that spans hosts across several targets consolidates into one, and
``cred_reuse``/CVE correlation already see the whole estate.

On top of that it ranks findings for triage. The priority is a deterministic
heuristic (0-100), not a CVSS replacement: it combines the finding's severity
with the two things an estate adds over a lone CVSS score - whether the issue
was actually confirmed, and how far it reaches (how many hosts). Every score
carries the reasons it got, so the ranking stays honest.
"""
from __future__ import annotations

import datetime as _dt
import json
from pathlib import Path

from icepick import identity
from icepick.findings import build_findings
from icepick.store import AssessmentStore

# severity -> base weight
_SEV = {"critical": 45, "high": 33, "medium": 18, "low": 7, "info": 2}
# finding-level verification -> weight (is it actually real?)
_VERIF = {"verified": 25, "confirmed": 22, "partial": 12,
          "suspected": 4, "inconclusive": 2, "not_verified": 0}
_VERIF_REASON = {
    "verified": "operator-verified",
    "confirmed": "confirmed by a safe check",
    "partial": "confirmed on some affected hosts",
    "suspected": "corroborated hint (unconfirmed)",
    "inconclusive": "checked but inconclusive",
    "not_verified": "version-based hint (unconfirmed)",
}

# score -> tier (ordered most urgent first)
_TIERS = (("act_now", 70), ("investigate", 40), ("note", 0))


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def tier_for(score: int) -> str:
    for name, floor in _TIERS:
        if score >= floor:
            return name
    return "note"


def load_target_views(output_dir: str | Path, state: dict) -> list[tuple[str, dict]]:
    """Load each campaign target's assessment view that has actually run.

    Reuses the rendered ``assessment.json`` (via AssessmentStore) rather than
    re-running anything; targets with no assessment yet are skipped.
    """
    views: list[tuple[str, dict]] = []
    base = Path(output_dir)
    for key, entry in (state.get("targets") or {}).items():
        aid = entry.get("assessment_id")
        if not aid:
            continue
        path = base / aid / AssessmentStore.FILE
        if not path.is_file():
            continue
        try:
            views.append((key, json.loads(path.read_text(encoding="utf-8"))))
        except (ValueError, OSError):
            continue
    return views


def combine_observations(views: list[tuple[str, dict]]) -> tuple[list[dict], dict[str, str]]:
    """Pool open observations across targets; return (observations, asset->target).

    Keyed by observation key, so two targets scanning the same host do not
    double-count (last target wins)."""
    combined: dict[str, dict] = {}
    asset_target: dict[str, str] = {}
    for key, view in views:
        for o in view.get("observations", []):
            if o.get("state") != "open":
                continue
            combined[o["key"]] = o
            asset_target[o["asset"]] = key
    return list(combined.values()), asset_target


def score_finding(finding: dict,
                  asset_target: dict[str, str] | None = None) -> tuple[int, list[str]]:
    """Priority (0-100) and the reasons for it. See module docstring."""
    asset_target = asset_target or {}
    sev = finding.get("severity", "medium")
    verif = finding.get("verification", "not_verified")
    hosts = {a.get("asset") for a in finding.get("affected", []) if a.get("asset")}
    targets = {asset_target[a] for a in hosts if a in asset_target}

    score = min(_SEV.get(sev, 18) + _VERIF.get(verif, 0) + min(len(hosts), 8) * 3, 100)

    reasons = [f"{sev} severity", _VERIF_REASON.get(verif, "unconfirmed")]
    if len(hosts) > 1:
        span = f" across {len(targets)} targets" if len(targets) > 1 else ""
        reasons.append(f"reaches {len(hosts)} hosts{span}")
    return score, reasons


def triage(findings, asset_target: dict[str, str] | None = None) -> list[dict]:
    """Rank findings most-urgent first, each tagged with priority/tier/reasons."""
    out: list[dict] = []
    for f in findings:
        d = f.to_dict() if hasattr(f, "to_dict") else dict(f)
        score, reasons = score_finding(d, asset_target)
        d["priority"] = score
        d["tier"] = tier_for(score)
        d["priority_reasons"] = reasons
        out.append(d)
    out.sort(key=lambda d: (-d["priority"], d["title"]))
    return out


def build_estate(name: str, views: list[tuple[str, dict]]) -> dict:
    """Estate-wide correlated + triaged report over the campaign's targets."""
    observations, asset_target = combine_observations(views)
    ranked = triage(build_findings(observations), asset_target)
    tiers: dict[str, int] = {n: 0 for n, _ in _TIERS}
    for f in ranked:
        tiers[f["tier"]] += 1
    return {
        "name": name,
        "generated": _now(),
        "target_count": len(views),
        "host_count": len({o["asset"] for o in observations}),
        "finding_count": len(ranked),
        "tiers": tiers,
        # Same identity engine over the pooled estate: domains/accounts/computers
        # consolidated across every target, not siloed per assessment ({} if no AD).
        "identity": identity.build_identity(observations),
        "targets": [
            {"key": k, "assessment_id": v.get("assessment_id"),
             "host_count": len(v.get("assets", [])),
             "finding_count": len(v.get("findings", []))}
            for k, v in views
        ],
        "findings": ranked,
    }


ESTATE_FILE = "estate.json"


def write_estate(output_dir: str | Path, estate: dict) -> Path:
    path = Path(output_dir) / ESTATE_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(estate, indent=2, default=str), encoding="utf-8")
    tmp.replace(path)
    return path
