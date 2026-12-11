"""Structured exports: assessment.json + summary.md (design §4.4, §9.8).

Both carry references from observations/findings back to the executions and raw
evidence files that produced them.
"""
from __future__ import annotations

import copy
import html
import json
import re

from icepick.advisor import render_next_steps
from icepick.workspace import Workspace


def _redact_secret(pw: str) -> str:
    """first+last char, middle masked - reveals length and bookends, not the secret."""
    if not pw:
        return "<blank>"
    if len(pw) <= 3:
        return "*" * len(pw)
    return pw[0] + "*" * (len(pw) - 2) + pw[-1]


# Credential shapes IcePick surfaces in finding detail / tool argv. Password only is
# masked; the username/context stays so the finding is still actionable.
_URI_CRED = re.compile(r"(://[^:@/\s]+:)([^@/\s]+)(@)")
_BRUTE_CRED = re.compile(r"([^\s:]+):(\S*)(\s*(?:=>|-)\s*Valid credentials)", re.I)
# shortcut: proto-prefixed "user:pass" (the default-creds sweep format); assumes a
# `proto word:word` token is a credential. Revisit if it mangles non-cred output.
_DEFCRED = re.compile(
    r"\b((?:mssql|mysql|postgres|postgresql|smb|ssh|ftp|vnc|rdp|telnet)\s+[^\s:]+)"
    r":(\S+?)(?=\s*(?:\(|$))", re.I)


def _redact_creds(text):
    """Mask passwords in a display string (brute hits, connection URIs, default-cred
    sweeps). Non-credential colons (ports, times) are left alone."""
    if not isinstance(text, str) or ":" not in text:
        return text
    text = _URI_CRED.sub(lambda m: m.group(1) + _redact_secret(m.group(2)) + m.group(3), text)
    text = _BRUTE_CRED.sub(
        lambda m: f"{m.group(1)}:{_redact_secret(m.group(2))}{m.group(3)}", text)
    text = _DEFCRED.sub(lambda m: f"{m.group(1)}:{_redact_secret(m.group(2))}", text)
    return text


def _strip_dashes(obj):
    """Recursively replace em/en dashes with a hyphen in every string, so the report
    stays plainly punctuated even if older data or external tool output carries them."""
    if isinstance(obj, str):
        return obj.replace("—", "-").replace("–", "-")
    if isinstance(obj, list):
        return [_strip_dashes(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _strip_dashes(v) for k, v in obj.items()}
    return obj


def _redact_view(data: dict) -> dict:
    """A copy of the assessment with cracked/guessed passwords masked and em dashes
    normalised, for the shareable report + summary. assessment.json keeps the full
    values (the operator's working data - credential reuse reads them)."""
    d = copy.deepcopy(data)
    for f in d.get("findings", []):
        for a in f.get("affected", []):
            a["detail"] = _redact_creds(a.get("detail"))
    for ex in d.get("executions", []):
        if ex.get("argv"):
            ex["argv"] = [_redact_creds(x) for x in ex["argv"]]
    for o in d.get("observations", []):
        for c in o.get("checks", []):
            c["output"] = _redact_creds(c.get("output"))
            if isinstance(c.get("detail"), list):
                c["detail"] = [_redact_creds(x) for x in c["detail"]]
    return _strip_dashes(d)


_SEV_WEIGHT = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

_SHARE_README = """# IcePick - shareable results

Safe to hand to another tool or person: cracked/guessed passwords are masked and
there is no raw evidence, captured hashes, or audit log in this folder.

- `report.json`   structured findings for any reporting platform - per finding: title,
                  severity, category, host/port/service/version, the confirming command,
                  the (redacted) output, remediation and references.
- `report.html`   human-readable report
- `summary.md`    markdown summary
- `NEXT_STEPS.md` suggested follow-ups

The full, unredacted assessment (../assessment.json, ../evidence/, ../loot/,
../icepick.log) stays in the run folder - it is the operator's working data and must
not be shared.
"""


def _finding_command(f: dict, execs: list[dict]) -> tuple[str | None, str | None]:
    """(command, execution_id) of the run that confirmed this finding. The execution id
    encodes the check (e.g. nse_check-postgres_default_creds-5432-...), so match on the
    finding's rule and affected port; fall back to the service scan for version-based
    findings. argv is already redacted (we build from the redacted view)."""
    rid = f.get("rule_id") or ""
    cid = rid.split(".", 1)[1] if "." in rid else rid
    ports = [str(a.get("port")) for a in f.get("affected", []) if a.get("port")]
    cand = [e for e in execs if cid and cid in (e.get("id") or "")]
    if ports:
        cand = [e for e in cand if any(f"-{p}-" in e["id"] for p in ports)] or cand
    if not cand:
        cand = [e for e in execs if e.get("module") == "nmap_service_enum"]
    if not cand:
        return None, None
    return " ".join(cand[0].get("argv") or []), cand[0].get("id")


def _finding_check_output(f: dict, data: dict) -> str | None:
    """The tool output excerpt of the check that confirmed this finding, read from the
    matching observation (already redacted in the shareable view)."""
    rid = f.get("rule_id") or ""
    cid = rid.split(".", 1)[1] if "." in rid else rid
    endpoints = {(a.get("asset"), a.get("port")) for a in f.get("affected", [])}
    for o in data.get("observations", []):
        if (o.get("asset"), o.get("port")) not in endpoints:
            continue
        for c in o.get("checks", []):
            if c.get("check_id") == cid and c.get("output"):
                return c["output"]
    return None


def build_report_json(data: dict) -> dict:
    """Platform-agnostic, redacted findings export for downstream reporting tools.
    Build it from the already-redacted view so it carries no plaintext secrets."""
    execs = data.get("executions", [])
    findings = []
    for f in sorted(data.get("findings", []),
                    key=lambda x: (_SEV_WEIGHT.get((x.get("severity") or "").lower(), 9),
                                   x.get("title") or "")):
        command, exec_id = _finding_command(f, execs)
        findings.append({
            "title": f.get("title"), "severity": f.get("severity"),
            "category": f.get("category"), "rule_id": f.get("rule_id"),
            "verification": f.get("verification"), "remediation": f.get("remediation"),
            "references": f.get("references") or [], "notes": f.get("notes"),
            "affected": [{"host": a.get("asset"), "port": a.get("port"),
                          "proto": a.get("protocol"), "service": a.get("service"),
                          "product": a.get("product"), "version": a.get("version"),
                          "verification": a.get("verification"), "output": a.get("detail")}
                         for a in f.get("affected", [])],
            "command": command, "evidence_ref": exec_id,
            "credentials": [{"account": acct, "secret": secret}
                            for acct, secret in _cred_rows(f)],
        })
    assets = data.get("assets", [])
    counts = {"total": len(data.get("findings", [])), "hosts": len(assets),
              "services": sum(len(a.get("services", [])) for a in assets),
              "accounts": len((data.get("identity") or {}).get("accounts", []))}
    for f in data.get("findings", []):
        sev = (f.get("severity") or "").lower()
        counts[sev] = counts.get(sev, 0) + 1
    cfg = data.get("config", {})
    scope = cfg.get("scope", {})
    return {
        "tool": "IcePick", "version": data.get("icepick_version"),
        "codename": data.get("codename"), "assessment_id": data.get("assessment_id"),
        "name": data.get("name"), "status": data.get("status"),
        "started_at": data.get("started_at"), "ended_at": data.get("ended_at"),
        "scope": {"targets": scope.get("targets", []), "profile": cfg.get("profile"),
                  "ports": cfg.get("ports")},
        "counts": counts, "findings": findings,
        "identity": data.get("identity") or {},
    }


def write_exports(ws: Workspace, data: dict) -> None:
    """Write assessment.json (full) + redacted summary.md / NEXT_STEPS.md / report.html,
    and a self-contained share/ bundle safe to feed another tool. The HTML/MD/JSON in
    share/ mask cracked/guessed passwords; assessment.json keeps the raw values."""
    ws.write_text("assessment.json", json.dumps(data, indent=2, default=str))
    shareable = _redact_view(data)
    md = render_markdown(shareable)
    nxt = render_next_steps(shareable)
    htmlr = render_html(shareable)
    ws.write_text("summary.md", md)
    ws.write_text("NEXT_STEPS.md", nxt)
    ws.write_text("report.html", htmlr)
    # share/: one clean folder to point a reporting tool at - redacted, no evidence/loot/log
    ws.write_text("share/report.json",
                  json.dumps(build_report_json(shareable), indent=2, default=str))
    ws.write_text("share/report.html", htmlr)
    ws.write_text("share/summary.md", md)
    ws.write_text("share/NEXT_STEPS.md", nxt)
    ws.write_text("share/README.md", _SHARE_README)


def render_markdown(data: dict) -> str:
    L: list[str] = []
    L.append(f"# IcePick assessment - {data['name']}")
    L.append("")
    L.append(f"- **Assessment ID:** `{data['assessment_id']}`")
    L.append(f"- **Status:** {data['status']}")
    runs = data.get("runs", [])
    started = data.get("started_at") or (runs[0]["timestamp"] if runs else "-")
    ended = data.get("ended_at") or (runs[-1]["timestamp"] if runs else "-")
    L.append(f"- **Started:** {started}  ·  **Last run:** {ended}")
    L.append(f"- **IcePick:** v{data['icepick_version']} ({data['codename']})")
    cfg = data["config"]
    scope = cfg.get("scope", {})
    L.append(f"- **Profile:** {cfg.get('profile')}  ·  **Ports:** {cfg.get('ports')}")
    L.append(f"- **Scope targets:** {', '.join(scope.get('targets', [])) or '-'}")
    if scope.get("exclusions"):
        L.append(f"- **Exclusions:** {', '.join(scope['exclusions'])}")
    L.append("")

    # Tooling / provenance
    L.append("## Tooling")
    for dep in data.get("dependencies", []):
        state = f"v{dep['version']}" if dep.get("present") else "MISSING"
        L.append(f"- {dep['name']}: {state}")
    L.append("")

    assets = data.get("assets", [])
    total_services = sum(len(a.get("services", [])) for a in assets)
    observations = data.get("observations", [])
    verified = sum(1 for o in observations if o.get("verification") == "confirmed")
    L.append("## Summary")
    L.append(f"- Hosts with results: **{len(assets)}**")
    L.append(f"- Open services: **{total_services}**")
    L.append(f"- Runs: **{len(data.get('runs', []))}**  ·  "
             f"Confirmed: **{verified}** / {len(observations)} observation(s)")
    if data.get("messages"):
        L.append("- Notes:")
        L += [f"  - {m}" for m in data["messages"]]
    L.append("")

    _render_diff(L, data.get("latest_diff"))
    _render_findings(L, data.get("findings", []), data)
    _render_identity(L, data.get("identity"))

    # Per-host services
    L.append("## Services")
    if not assets:
        L.append("_No open services observed._")
    for asset in assets:
        header = asset["address"]
        if asset.get("hostname"):
            header += f" ({asset['hostname']})"
        L.append("")
        L.append(f"### {header}")
        services = asset.get("services", [])
        if not services:
            L.append("_No open ports._")
            continue
        L.append("")
        L.append("| Port | Service | Product | Version | Verification |")
        L.append("|---|---|---|---|---|")
        for s in services:
            L.append(
                f"| {s['port']}/{s['protocol']} | {s['name']} | "
                f"{s.get('product') or ''} | {s.get('version') or ''} | "
                f"{s.get('verification', 'not_verified')} |")
    L.append("")

    # Evidence references
    L.append("## Evidence")
    for ex in data.get("executions", []):
        L.append(f"- **{ex['module']}** (`{ex['tool']}` {ex['tool_version']}, "
                 f"exit {ex['exit_code']}, {ex['status']})")
        L.append(f"  - argv: `{' '.join(ex['argv'])}`")
        for raw in ex.get("raw_outputs", []):
            L.append(f"  - raw: `{raw['path']}` (sha256 `{raw['sha256'][:16]}…`)")
        if ex.get("stderr_path"):
            L.append(f"  - stderr: `{ex['stderr_path']}`")
    L.append("")
    L.append("---")
    L.append("_Version-based service hints are not confirmed vulnerabilities; "
             "verify against the live host and backported fixes (design §8)._")
    return "\n".join(L) + "\n"


_SEV_ORDER = ("critical", "high", "medium", "low", "info")
_SEV_COLOR = {"critical": "#c0392b", "high": "#e67e22", "medium": "#c99700",
              "low": "#2980b9", "info": "#7f8c8d"}
_REPORT_CSS = """
:root{color-scheme:light dark;
  --bg:#f4f5f7;--card:#fff;--text:#1a1a1a;--muted:#5a6572;--border:#e1e4e8;
  --head:#0f1a2b;--headtext:#fff;--headmeta:#c7d0dc;--code:#f0f1f3;--chip:#eef1f4}
@media (prefers-color-scheme:dark){:root{
  --bg:#0d1117;--card:#161b22;--text:#e6edf3;--muted:#9aa4af;--border:#30363d;
  --head:#010409;--headtext:#fff;--headmeta:#9aa4af;--code:#21262d;--chip:#21262d}}
*{box-sizing:border-box}
body{font:15px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
  color:var(--text);background:var(--bg);margin:0;padding:0 0 4rem}
.wrap{max-width:1040px;margin:0 auto;padding:0 1.25rem}
header{background:var(--head);color:var(--headtext);padding:2rem 0 1.6rem;margin-bottom:1.5rem}
header h1{margin:0 0 .75rem;font-size:1.6rem}
header .meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));
  gap:.3rem 1.5rem;font-size:.88rem;color:var(--headmeta)}
header .meta b{color:var(--headtext);font-weight:600;margin-right:.35rem}
h2{font-size:1.15rem;border-bottom:2px solid var(--border);padding-bottom:.3rem;
  margin:2.2rem 0 1rem}
h3{font-size:1rem;margin:1.25rem 0 .4rem}
section{margin-bottom:.5rem}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(118px,1fr));gap:.7rem}
.tile{background:var(--card);border:1px solid var(--border);border-radius:9px;padding:.85rem 1rem}
.tile .n{font-size:1.9rem;font-weight:700;line-height:1}
.tile .l{font-size:.78rem;color:var(--muted);margin-top:.3rem}
.sevbar{display:flex;height:16px;border-radius:5px;overflow:hidden;margin:1rem 0 .4rem;
  border:1px solid var(--border);background:var(--chip)}
.sevbar span{display:block}
.legend{display:flex;flex-wrap:wrap;gap:.3rem;margin-bottom:.5rem}
.fbtn{font:inherit;font-size:.78rem;font-weight:600;cursor:pointer;border:1px solid var(--border);
  background:var(--card);color:var(--text);padding:.25rem .6rem;border-radius:999px}
.fbtn .dot{display:inline-block;width:.6rem;height:.6rem;border-radius:50%;margin-right:.35rem;
  vertical-align:middle}
.fbtn.on{border-color:transparent;background:var(--text);color:var(--bg)}
.finding{background:var(--card);border:1px solid var(--border);border-left-width:5px;
  border-radius:7px;padding:.9rem 1.1rem;margin:.75rem 0}
.finding h3{margin:.3rem 0 .4rem;font-size:1.05rem}
.finding .sub{color:var(--muted);font-size:.82rem;margin:.4rem 0}
.chips{display:flex;align-items:center;gap:.5rem;flex-wrap:wrap}
.chip{display:inline-block;font-size:.7rem;font-weight:700;letter-spacing:.03em;color:#fff;
  padding:.12rem .55rem;border-radius:999px;vertical-align:middle}
.chip.ghost{background:transparent!important;border:1px solid;font-weight:600}
.pscope{font-size:.8rem;color:var(--muted)}
.action{font-size:.9rem;margin:.5rem 0}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:1.2rem;margin-top:1rem}
@media(max-width:720px){.cols{grid-template-columns:1fr}}
.col h3{margin:.2rem 0 .5rem}
.prow{display:flex;align-items:center;gap:.5rem;padding:.4rem .5rem;border:1px solid var(--border);
  border-radius:7px;margin:.35rem 0;text-decoration:none;color:var(--text);background:var(--card)}
.prow:hover{border-color:var(--muted)}
.ptitle{flex:1;font-size:.9rem;font-weight:600}
.more{font-size:.8rem;color:var(--muted);margin:.3rem 0 0 .2rem}
.note{color:var(--muted);font-size:.84rem;margin:.4rem 0}
.jump{font-size:.85rem;margin-top:1.4rem}.jump a{margin:0 .15rem}
.creds{margin-top:1.2rem;border:1px solid var(--border);border-radius:8px;padding:.6rem .9rem;
  background:var(--card)}
.creds h3{margin:.2rem 0 .3rem}
.crow{display:flex;align-items:center;gap:.6rem;padding:.3rem 0;border-top:1px solid var(--border);
  font-size:.88rem}
.ctag{font-size:.68rem;font-weight:700;text-transform:uppercase;letter-spacing:.03em;
  background:var(--chip);padding:.1rem .45rem;border-radius:999px;white-space:nowrap}
.credtab{width:auto;min-width:min(420px,100%);margin:.2rem 0 .7rem 1rem;font-size:.82rem}
.credtab th,.credtab td{padding:.25rem .6rem}
.credtab td code{background:transparent;padding:0}
details.evid summary{font-size:.84rem;color:var(--muted);font-weight:600}
.finding ul{margin:.4rem 0;padding-left:1.2rem}
code{background:var(--code);padding:.05rem .3rem;border-radius:4px;font-size:.85em}
table{width:100%;border-collapse:collapse;background:var(--card);font-size:.88rem;
  border:1px solid var(--border);border-radius:7px;overflow:hidden}
th,td{text-align:left;padding:.45rem .7rem;border-bottom:1px solid var(--border)}
th{background:var(--chip);font-weight:600}
tr:last-child td{border-bottom:none}
.v-confirmed,.v-verified{color:#2ea043;font-weight:600}
.v-suspected{color:#d29922}.v-not_verified{color:var(--muted)}
details{margin:.4rem 0}summary{cursor:pointer;font-weight:600;padding:.3rem 0}
.evidence{font-size:.82rem;color:var(--muted)}.evidence li{margin:.35rem 0}
footer{color:var(--muted);font-size:.8rem;margin-top:2.5rem;border-top:1px solid var(--border);
  padding-top:1rem}
@media print{.fbtn,.legend{display:none}details{display:block}details>*{display:revert!important}
  .finding{break-inside:avoid}header{background:#0f1a2b!important;-webkit-print-color-adjust:exact;
  print-color-adjust:exact}body{background:#fff}}
"""


_VERIFY = {                                   # verification -> (label, colour)
    "confirmed": ("Confirmed", "#2ea043"),
    "verified": ("Confirmed", "#2ea043"),
    "suspected": ("Suspected", "#d29922"),
    "not_verified": ("Unverified", "#6a737d"),
}
_CONFIRMED = ("confirmed", "verified")


def _verify_chip(v: str) -> tuple[str, str]:
    return _VERIFY.get(v, ("Unverified", "#6a737d"))


def _clean_title(title: str) -> str:
    """Lead with the observation, not the tool: the 'Verified:' prefix is redundant
    once a Confirmed chip sits beside the title."""
    t = title or ""
    return t[len("Verified: "):] if t.startswith("Verified: ") else t


def _scope_label(f: dict) -> str:
    """Plain-language scope: '3 hosts', '2 endpoints on 1 host', or a single endpoint -
    so the reader sees where a finding applies without reading every affected row."""
    aff = f.get("affected") or []
    hosts = len({a.get("asset") for a in aff if a.get("asset")})
    n = f.get("affected_count") or len(aff)
    if aff and n <= 1 and hosts <= 1:
        a = aff[0]
        return f"{a.get('asset')}:{a.get('port')}/{a.get('protocol')}"
    if hosts <= 1:
        return f"{n} endpoint(s) on 1 host"
    if n == hosts:
        return f"{hosts} hosts"
    return f"{n} endpoint(s) on {hosts} hosts"


_CRED_COMPROMISE = {                          # confirmed-check rule -> exposure kind
    "default_creds": "weak login",
    "mysql_empty_password": "weak login",
    "postgres_default_creds": "weak login",
    "mysql_hashes": "hashes captured",
    "postgres_hashes": "hashes captured",
    "kerberoast": "hashes captured",
    "cred_reuse": "credential reuse",
    "ldap_secrets": "credential found",
}


def _strip_rule(f: dict) -> str:
    rid = f.get("rule_id") or ""
    return rid[len("check."):] if rid.startswith("check.") else rid


def credential_exposure(view: dict) -> list[tuple[str, str, str]]:
    """Confirmed credential compromise/capture across the engagement, pulled from the
    findings - the 'what did we actually get' view. Returns (kind, title, scope)."""
    out: list[tuple[str, str, str]] = []
    for f in view.get("findings", []):
        if _strip_rule(f) in _CRED_COMPROMISE and f.get("verification") in _CONFIRMED:
            out.append((_CRED_COMPROMISE[_strip_rule(f)], _clean_title(f.get("title")),
                        _scope_label(f)))
    return out


def _exposure_findings(view: dict) -> list[tuple[str, dict]]:
    """(kind, finding) for each confirmed credential exposure - like credential_exposure
    but keeps the finding so the report can tabulate its accounts."""
    return [(_CRED_COMPROMISE[_strip_rule(f)], f) for f in view.get("findings", [])
            if _strip_rule(f) in _CRED_COMPROMISE and f.get("verification") in _CONFIRMED]


_CREDLINE = re.compile(r"([^\s:]+):(\S+?)(?:\s*(?:=>|-)\s*Valid credentials|\s*\(|$)")
_REUSE_PRINCIPAL = re.compile(r"reuse:\s*(.+?)\s+authenticates", re.I)


def _cred_rows(f: dict) -> list[tuple[str, str]]:
    """Per-account (account, secret-or-hosts) rows for a credential-exposure finding:
    captured-hash fingerprints, a reused principal's hosts, or the account:partial-
    password parsed from the (already redacted) finding detail."""
    rows = [(c["username"], c.get("secret") or c.get("type") or "")
            for c in (f.get("credentials") or []) if c.get("username")]
    if rows:
        return rows
    if _strip_rule(f) == "cred_reuse":
        hosts = sorted({a.get("asset") for a in f.get("affected", []) if a.get("asset")})
        m = _REUSE_PRINCIPAL.search(f.get("title") or "")
        return [(m.group(1) if m else "(reused credential)", ", ".join(hosts))]
    for a in f.get("affected", []):
        m = _CREDLINE.search(a.get("detail") or "")
        if m:
            rows.append((m.group(1), m.group(2)))
    return rows


def _risk_posture(counts: dict) -> str:
    if counts.get("critical"):
        return "Critical"
    if counts.get("high"):
        return "High"
    if counts.get("medium"):
        return "Medium"
    if counts.get("low"):
        return "Low"
    return "Clean"


def render_html(data: dict) -> str:
    """Self-contained client-facing HTML report from the same current-view dict as
    render_markdown - offline, no external assets, dark-mode and print aware. The
    severity filter and collapsible sections use a few lines of inline JS/CSS only."""
    def e(x: object) -> str:
        return html.escape(str(x if x is not None else ""))

    cfg = data.get("config", {})
    scope = cfg.get("scope", {})
    runs = data.get("runs", [])
    started = data.get("started_at") or (runs[0]["timestamp"] if runs else "-")
    ended = data.get("ended_at") or (runs[-1]["timestamp"] if runs else "-")
    assets = data.get("assets", [])
    findings = data.get("findings", [])
    total_services = sum(len(a.get("services", [])) for a in assets)
    counts = {s: sum(1 for f in findings if f.get("severity") == s) for s in _SEV_ORDER}

    H: list[str] = []
    H.append("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">")
    H.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    H.append(f"<title>IcePick report - {e(data.get('name'))}</title>")
    H.append(f"<style>{_REPORT_CSS}</style></head><body>")

    # Header
    H.append('<header><div class="wrap">')
    H.append(f"<h1>IcePick assessment - {e(data.get('name'))}</h1>")
    H.append('<div class="meta">')
    H.append(f"<div><b>Assessment</b>{e(data.get('assessment_id'))}</div>")
    H.append(f"<div><b>Status</b>{e(data.get('status'))}</div>")
    H.append(f"<div><b>Profile / ports</b>{e(cfg.get('profile'))} · {e(cfg.get('ports'))}</div>")
    H.append(f"<div><b>Started</b>{e(started)}</div>")
    H.append(f"<div><b>Last run</b>{e(ended)}</div>")
    H.append(f"<div><b>IcePick</b>v{e(data.get('icepick_version'))} "
             f"({e(data.get('codename'))})</div>")
    H.append(f"<div><b>Scope</b>{e(', '.join(scope.get('targets', [])) or '-')}</div>")
    if scope.get("exclusions"):
        H.append(f"<div><b>Exclusions</b>{e(', '.join(scope['exclusions']))}</div>")
    H.append("</div></div></header>")

    H.append('<div class="wrap">')

    order = sorted(findings, key=lambda x: _SEV_ORDER.index(x.get("severity", "info"))
                   if x.get("severity") in _SEV_ORDER else 99)
    idx = {id(f): i for i, f in enumerate(order)}
    confirmed = [f for f in order if f.get("verification") in _CONFIRMED]
    needval = [f for f in order if f.get("verification") not in _CONFIRMED
               and f.get("severity") in ("critical", "high")]

    def _prio_row(f: dict) -> str:
        sev = f.get("severity", "info")
        vlabel, vcolor = _verify_chip(f.get("verification", "not_verified"))
        return (f'<a class="prow" href="#f{idx[id(f)]}">'
                f'<span class="chip" style="background:{_SEV_COLOR.get(sev, "#7f8c8d")}">'
                f'{e(sev.upper())}</span>'
                f'<span class="chip ghost" style="color:{vcolor};border-color:{vcolor}">'
                f'{e(vlabel)}</span>'
                f'<span class="ptitle">{e(_clean_title(f.get("title")))}</span>'
                f'<span class="pscope">{e(_scope_label(f))}</span></a>')

    # OVERVIEW - "What matters and how sure are we?"
    H.append('<section><h2>Overview</h2><div class="tiles">')
    H.append(f'<div class="tile"><div class="n">{len(assets)}</div>'
             '<div class="l">Hosts</div></div>')
    H.append(f'<div class="tile"><div class="n">{total_services}</div>'
             '<div class="l">Open services</div></div>')
    H.append(f'<div class="tile"><div class="n">{len(findings)}</div>'
             '<div class="l">Findings</div></div>')
    H.append(f'<div class="tile"><div class="n">{e(_risk_posture(counts))}</div>'
             '<div class="l">Risk posture</div></div>')
    H.append("</div>")
    if findings:
        H.append('<div class="sevbar">')
        for sev in _SEV_ORDER:
            if counts[sev]:
                pct = counts[sev] / len(findings) * 100
                H.append(f'<span title="{counts[sev]} {sev}" '
                         f'style="width:{pct:.1f}%;background:{_SEV_COLOR[sev]}"></span>')
        H.append("</div>")
    for m in data.get("messages", []):
        H.append(f'<p class="note">Note: {e(m)}</p>')
    H.append('<div class="cols">')
    H.append('<div class="col"><h3>Start here - confirmed</h3>')
    if confirmed:
        H.extend(_prio_row(f) for f in confirmed[:8])
        if len(confirmed) > 8:
            H.append(f'<div class="more">+{len(confirmed) - 8} more confirmed below</div>')
    else:
        H.append('<p class="note">No confirmed findings.</p>')
    H.append('</div><div class="col"><h3>Needs validation</h3>'
             '<p class="note">High-severity leads from version/exposure data - '
             'confirm against the live host.</p>')
    if needval:
        H.extend(_prio_row(f) for f in needval[:8])
        if len(needval) > 8:
            H.append(f'<div class="more">+{len(needval) - 8} more below</div>')
    else:
        H.append('<p class="note">Nothing outstanding.</p>')
    H.append('</div></div>')
    exposure = _exposure_findings(data)
    accts = len((data.get("identity") or {}).get("accounts", []))
    if exposure or accts:
        H.append('<div class="creds"><h3>Credentials</h3>')
        H.append(f'<p class="note">{accts} account(s) enumerated · '
                 f'{len(exposure)} credential exposure(s) confirmed.</p>')
        for kind, f in exposure:
            H.append(f'<div class="crow"><span class="ctag">{e(kind)}</span>'
                     f'<span class="ptitle">{e(_clean_title(f.get("title")))}</span>'
                     f'<span class="pscope">{e(_scope_label(f))}</span></div>')
            rows = _cred_rows(f)
            if rows:
                label = "host(s)" if kind == "credential reuse" else "secret"
                H.append(f'<table class="credtab"><thead><tr><th>Account</th>'
                         f'<th>{label}</th></tr></thead><tbody>')
                for acct, secret in rows:
                    H.append(f'<tr><td>{e(acct)}</td><td><code>{e(secret)}</code></td></tr>')
                H.append("</tbody></table>")
        H.append("</div>")
    H.append('<p class="jump">Jump to: <a href="#findings">Findings</a>'
             ' · <a href="#identity">Identity</a> · <a href="#services">Services</a>'
             ' · <a href="#evidence">Evidence</a></p>')
    H.append("</section>")

    # FINDINGS - scannable: severity + verification side by side, scope, action;
    # evidence one click away.
    H.append('<section id="findings"><h2>Findings</h2>')
    if not findings:
        H.append("<p>No rule-based findings.</p>")
    else:
        H.append('<div class="legend">')
        H.append(f'<button class="fbtn on" data-sev="all" onclick="ipf(\'all\')">'
                 f'All ({len(findings)})</button>')
        for sev in _SEV_ORDER:
            if counts[sev]:
                H.append(f'<button class="fbtn" data-sev="{sev}" onclick="ipf(\'{sev}\')">'
                         f'<span class="dot" style="background:{_SEV_COLOR[sev]}"></span>'
                         f'{sev.title()} ({counts[sev]})</button>')
        H.append("</div>")
    for f in order:
        sev = f.get("severity", "info")
        color = _SEV_COLOR.get(sev, "#7f8c8d")
        vlabel, vcolor = _verify_chip(f.get("verification", "not_verified"))
        aff = f.get("affected") or []
        H.append(f'<div class="finding" id="f{idx[id(f)]}" data-sev="{e(sev)}" '
                 f'style="border-left-color:{color}">')
        H.append(f'<div class="chips"><span class="chip" style="background:{color}">'
                 f'{e(sev.upper())}</span>'
                 f'<span class="chip ghost" style="color:{vcolor};border-color:{vcolor}">'
                 f'{e(vlabel)}</span>'
                 f'<span class="pscope">{e(_scope_label(f))}</span></div>')
        H.append(f'<h3>{e(_clean_title(f.get("title")))}</h3>')
        if f.get("remediation"):
            H.append(f'<div class="action"><b>Action:</b> {e(f.get("remediation"))}</div>')
        for note in f.get("notes") or []:
            H.append(f'<div class="sub"><b>Note:</b> {e(note)}</div>')
        # Evidence one click away: affected endpoints, tool/rule, references.
        H.append(f'<details class="evid"><summary>Evidence - {len(aff)} endpoint(s)'
                 '</summary>')
        H.append(f'<div class="sub">{e(f.get("category"))} · rule '
                 f'<code>{e(f.get("rule_id"))}</code></div>')
        cmd, _ = _finding_command(f, data.get("executions", []))
        if cmd:
            H.append(f'<div class="sub"><b>Command:</b> <code>{e(cmd)}</code></div>')
        out = _finding_check_output(f, data)
        if out:
            shown = out if len(out) <= 600 else out[:600] + " ..."
            H.append(f'<div class="sub"><b>Output:</b> <code>{e(shown)}</code></div>')
        H.append("<ul>")
        for a in aff:
            pv = " ".join(x for x in (a.get("product"), a.get("version")) if x)
            det = f" - {e(a['detail'])}" if a.get("detail") else ""
            ver = a.get("verification", "not_verified")
            H.append(f'<li><code>{e(a.get("asset"))}:{e(a.get("port"))}/'
                     f'{e(a.get("protocol"))}</code> {e(a.get("service"))}'
                     f'{" - " + e(pv) if pv else ""} '
                     f'<span class="v-{e(ver)}">[{e(ver)}]</span>{det}</li>')
        H.append("</ul>")
        refs = f.get("references") or []
        if refs:
            shown = ", ".join(e(r) for r in refs[:12])
            more = f" (+{len(refs) - 12} more)" if len(refs) > 12 else ""
            H.append(f'<div class="sub"><b>References:</b> {shown}{more}</div>')
        H.append("</details></div>")
    H.append("</section>")

    # Identity (Active Directory) - only when AD enumeration produced facts.
    _render_identity_html(H, data.get("identity"), e)

    # Services per host (collapsible)
    H.append('<section id="services"><h2>Services</h2>')
    if not assets:
        H.append("<p>No open services observed.</p>")
    for asset in assets:
        header = e(asset.get("address"))
        if asset.get("hostname"):
            header += f" ({e(asset['hostname'])})"
        services = asset.get("services", [])
        H.append(f"<details open><summary>{header} - {len(services)} service(s)</summary>")
        if not services:
            H.append("<p>No open ports.</p></details>")
            continue
        H.append("<table><thead><tr><th>Port</th><th>Service</th><th>Product</th>"
                 "<th>Version</th><th>Verification</th></tr></thead><tbody>")
        for s in services:
            ver = s.get("verification", "not_verified")
            H.append(f"<tr><td>{e(s.get('port'))}/{e(s.get('protocol'))}</td>"
                     f"<td>{e(s.get('name'))}</td><td>{e(s.get('product'))}</td>"
                     f"<td>{e(s.get('version'))}</td>"
                     f'<td class="v-{e(ver)}">{e(ver)}</td></tr>')
        H.append("</tbody></table></details>")
    H.append("</section>")

    # Evidence (collapsible)
    execs = data.get("executions", [])
    H.append(f'<section id="evidence"><h2>Evidence</h2><details><summary>{len(execs)} tool run(s)'
             '</summary><ul class="evidence">')
    for ex in execs:
        H.append(f"<li><b>{e(ex.get('module'))}</b> "
                 f"(<code>{e(ex.get('tool'))} {e(ex.get('tool_version'))}</code>, "
                 f"exit {e(ex.get('exit_code'))}, {e(ex.get('status'))})<br>"
                 f"<code>{e(' '.join(ex.get('argv', [])))}</code>")
        for raw in ex.get("raw_outputs", []):
            H.append(f"<br>raw: <code>{e(raw.get('path'))}</code> "
                     f"(sha256 {e(str(raw.get('sha256', ''))[:16])}…)")
        H.append("</li>")
    H.append("</ul></details></section>")

    H.append("<footer>Version-based service hints are not confirmed vulnerabilities; "
             "verify against the live host and backported fixes. "
             f"Generated by IcePick v{e(data.get('icepick_version'))}.</footer>")
    H.append("</div>")
    H.append("<script>function ipf(s){"
             "document.querySelectorAll('.finding').forEach(function(f){"
             "f.style.display=(s==='all'||f.dataset.sev===s)?'':'none'});"
             "document.querySelectorAll('.fbtn').forEach(function(b){"
             "b.classList.toggle('on',b.dataset.sev===s)})}</script>")
    H.append("</body></html>")
    return "\n".join(H) + "\n"


def _render_identity_html(H: list[str], ident: dict | None, e) -> None:
    if not ident or not (ident.get("domains") or ident.get("accounts")):
        return
    H.append('<section id="identity"><h2>Identity (Active Directory)</h2>')
    for d in ident.get("domains", []):
        name = e(d.get("domain") or "(unidentified domain)")
        meta = _identity_lines(d)
        H.append(f"<h3>{name}</h3>")
        if meta:
            H.append(f'<div class="sub">{e(meta.replace("`", ""))}</div>')
    comps = ident.get("computers", [])
    if comps:
        H.append(f"<h3>Windows hosts ({len(comps)})</h3>")
        H.append("<table><thead><tr><th>Host</th><th>NetBIOS</th><th>Domain</th>"
                 "<th>OS</th><th>Source</th></tr></thead><tbody>")
        for c in comps:
            H.append(f"<tr><td>{e(c.get('fqdn'))}</td><td>{e(c.get('netbios'))}</td>"
                     f"<td>{e(c.get('domain'))}</td><td>{e(c.get('os'))}</td>"
                     f"<td>{e(', '.join(c.get('sources') or []))}</td></tr>")
        H.append("</tbody></table>")
    accts = ident.get("accounts", [])
    if accts:
        H.append(f"<h3>Discovered accounts ({len(accts)})</h3>")
        H.append("<table><thead><tr><th>Account</th><th>Domain</th><th>RID</th>"
                 "<th>Flags</th><th>Source</th></tr></thead><tbody>")
        for a in accts:
            flags = ", ".join(a.get("flags") or []) or "-"
            H.append(f"<tr><td>{e(a.get('username'))}</td><td>{e(a.get('domain'))}</td>"
                     f"<td>{e(a.get('rid') or '')}</td><td>{e(flags)}</td>"
                     f"<td>{e(', '.join(a.get('sources') or []))}</td></tr>")
        H.append("</tbody></table>")
    H.append("</section>")


def _render_findings(L: list[str], findings: list[dict], data: dict | None = None) -> None:
    L.append("## Findings")
    if not findings:
        L.append("_No rule-based findings._")
        L.append("")
        return
    execs = (data or {}).get("executions", [])
    L.append("")
    for f in findings:
        sev = f["severity"].upper()
        L.append(f"### [{sev}] {f['title']}")
        L.append(f"- Category: {f['category']}  ·  Rule: `{f['rule_id']}`  ·  "
                 f"Verification: {f['verification']}  ·  "
                 f"Affected: {f['affected_count']}")
        for a in f["affected"]:
            pv = " ".join(x for x in (a.get("product"), a.get("version")) if x)
            det = f" - {a['detail']}" if a.get("detail") else ""
            L.append(f"  - {a['asset']}:{a['port']}/{a['protocol']} "
                     f"({a['service']}{' - ' + pv if pv else ''})"
                     f" [{a.get('verification', 'not_verified')}]{det}")
        if data:
            cmd, _ = _finding_command(f, execs)
            if cmd:
                L.append(f"- Command: `{cmd}`")
            out = _finding_check_output(f, data)
            if out:
                L.append(f"- Output: `{out if len(out) <= 600 else out[:600] + ' ...'}`")
        L.append(f"- Remediation: {f['remediation']}")
        for note in f.get("notes") or []:
            L.append(f"- Note: {note}")
        refs = f.get("references") or []
        if refs:
            shown = ", ".join(refs[:12]) + (f" (+{len(refs) - 12} more)" if len(refs) > 12 else "")
            L.append(f"- References: {shown}")
        L.append("")


def _identity_lines(domain: dict) -> str:
    bits = []
    if domain.get("forest_root"):
        bits.append(f"forest root `{domain['forest_root']}`")
    if domain.get("functional_level"):
        bits.append(f"functional level {domain['functional_level']}")
    if domain.get("dcs"):
        bits.append("DC(s): " + ", ".join(domain["dcs"]))
    return "; ".join(bits)


def _render_identity(L: list[str], ident: dict | None) -> None:
    if not ident or not (ident.get("domains") or ident.get("accounts")):
        return
    L.append("## Identity (Active Directory)")
    for d in ident.get("domains", []):
        name = d.get("domain") or "(unidentified domain)"
        meta = _identity_lines(d)
        L.append(f"- **{name}**" + (f" - {meta}" if meta else ""))
    comps = ident.get("computers", [])
    if comps:
        L.append("")
        L.append(f"### Windows hosts ({len(comps)})")
        L.append("")
        L.append("| Host | NetBIOS | Domain | OS | Source |")
        L.append("|---|---|---|---|---|")
        for c in comps:
            L.append(
                f"| {c.get('fqdn') or ''} | {c.get('netbios') or ''} | "
                f"{c.get('domain') or ''} | {c.get('os') or ''} | "
                f"{', '.join(c.get('sources') or [])} |")
    accts = ident.get("accounts", [])
    if accts:
        L.append("")
        L.append(f"### Discovered accounts ({len(accts)})")
        L.append("")
        L.append("| Account | Domain | RID | Flags | Source |")
        L.append("|---|---|---|---|---|")
        for a in accts:
            L.append(
                f"| {a['username']} | {a.get('domain') or ''} | {a.get('rid') or ''} | "
                f"{', '.join(a.get('flags') or []) or '-'} | "
                f"{', '.join(a.get('sources') or [])} |")
    L.append("")


def _render_diff(L: list[str], diff: dict | None) -> None:
    if not diff or not (diff.get("added") or diff.get("removed") or diff.get("changed")):
        return
    L.append("## Changes since previous run")
    for key in diff.get("added", []):
        L.append(f"- 🟢 new: `{key}`")
    for key in diff.get("removed", []):
        L.append(f"- 🔴 gone: `{key}`")
    for ch in diff.get("changed", []):
        b, a = ch["before"], ch["after"]
        L.append(f"- 🟡 changed: `{ch['key']}` "
                 f"({b.get('product')} {b.get('version')} → "
                 f"{a.get('product')} {a.get('version')})")
    L.append("")
