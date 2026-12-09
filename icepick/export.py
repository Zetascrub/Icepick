"""Structured exports: assessment.json + summary.md (design §4.4, §9.8).

Both carry references from observations/findings back to the executions and raw
evidence files that produced them.
"""
from __future__ import annotations

import html
import json

from icepick.advisor import render_next_steps
from icepick.workspace import Workspace


def write_exports(ws: Workspace, data: dict) -> None:
    """Write assessment.json + summary.md + NEXT_STEPS.md + report.html."""
    ws.write_text("assessment.json", json.dumps(data, indent=2, default=str))
    ws.write_text("summary.md", render_markdown(data))
    ws.write_text("NEXT_STEPS.md", render_next_steps(data))
    ws.write_text("report.html", render_html(data))


def render_markdown(data: dict) -> str:
    L: list[str] = []
    L.append(f"# IcePick assessment — {data['name']}")
    L.append("")
    L.append(f"- **Assessment ID:** `{data['assessment_id']}`")
    L.append(f"- **Status:** {data['status']}")
    runs = data.get("runs", [])
    started = data.get("started_at") or (runs[0]["timestamp"] if runs else "—")
    ended = data.get("ended_at") or (runs[-1]["timestamp"] if runs else "—")
    L.append(f"- **Started:** {started}  ·  **Last run:** {ended}")
    L.append(f"- **IcePick:** v{data['icepick_version']} ({data['codename']})")
    cfg = data["config"]
    scope = cfg.get("scope", {})
    L.append(f"- **Profile:** {cfg.get('profile')}  ·  **Ports:** {cfg.get('ports')}")
    L.append(f"- **Scope targets:** {', '.join(scope.get('targets', [])) or '—'}")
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
    _render_findings(L, data.get("findings", []))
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
:root { color-scheme: light }
* { box-sizing: border-box }
body { font: 15px/1.5 -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
       color: #1a1a1a; background: #f4f5f7; margin: 0; padding: 0 0 4rem }
.wrap { max-width: 1000px; margin: 0 auto; padding: 0 1.25rem }
header { background: #0f1a2b; color: #fff; padding: 2rem 0 1.5rem; margin-bottom: 1.5rem }
header h1 { margin: 0 0 .75rem; font-size: 1.6rem }
header .meta { display: grid; grid-template-columns: repeat(auto-fit,minmax(220px,1fr));
               gap: .25rem 1.5rem; font-size: .9rem; color: #c7d0dc }
header .meta b { color: #fff; font-weight: 600 }
h2 { font-size: 1.15rem; border-bottom: 2px solid #e1e4e8; padding-bottom: .3rem;
     margin: 2rem 0 1rem }
h3 { font-size: 1rem; margin: 1.25rem 0 .4rem }
.tiles { display: grid; grid-template-columns: repeat(auto-fit,minmax(130px,1fr)); gap: .75rem }
.tile { background: #fff; border: 1px solid #e1e4e8; border-radius: 8px; padding: .9rem 1rem }
.tile .n { font-size: 1.8rem; font-weight: 700; line-height: 1 }
.tile .l { font-size: .8rem; color: #586069; margin-top: .25rem }
.finding { background: #fff; border: 1px solid #e1e4e8; border-left-width: 5px;
           border-radius: 6px; padding: .9rem 1.1rem; margin: .75rem 0 }
.pill { display: inline-block; font-size: .72rem; font-weight: 700; letter-spacing: .03em;
        color: #fff; padding: .1rem .5rem; border-radius: 999px; vertical-align: middle }
.finding h3 { margin: .1rem 0 .5rem; display: inline; margin-left: .5rem }
.finding .sub { color: #586069; font-size: .82rem; margin: .4rem 0 }
.finding ul { margin: .4rem 0; padding-left: 1.2rem }
.finding code, code { background: #f0f1f3; padding: .05rem .3rem; border-radius: 4px;
                      font-size: .85em }
table { width: 100%; border-collapse: collapse; background: #fff; font-size: .88rem;
        border: 1px solid #e1e4e8; border-radius: 6px; overflow: hidden }
th, td { text-align: left; padding: .45rem .7rem; border-bottom: 1px solid #eceff1 }
th { background: #f6f8fa; font-weight: 600 }
tr:last-child td { border-bottom: none }
.v-confirmed, .v-verified { color: #1e7e34; font-weight: 600 }
.v-suspected { color: #b8860b }
.v-not_verified { color: #6a737d }
.evidence { font-size: .82rem; color: #444 }
.evidence li { margin: .35rem 0 }
footer { color: #6a737d; font-size: .8rem; margin-top: 2.5rem; border-top: 1px solid #e1e4e8;
         padding-top: 1rem }
"""


def render_html(data: dict) -> str:
    """Self-contained client-facing HTML report from the same current-view dict
    as render_markdown — offline, no external assets. Kept total: uses only
    string formatting of fields render_markdown already consumes."""
    def e(x: object) -> str:
        return html.escape(str(x if x is not None else ""))

    cfg = data.get("config", {})
    scope = cfg.get("scope", {})
    runs = data.get("runs", [])
    started = data.get("started_at") or (runs[0]["timestamp"] if runs else "—")
    ended = data.get("ended_at") or (runs[-1]["timestamp"] if runs else "—")
    assets = data.get("assets", [])
    findings = data.get("findings", [])
    total_services = sum(len(a.get("services", [])) for a in assets)
    sev_counts = {s: sum(1 for f in findings if f.get("severity") == s) for s in _SEV_ORDER}

    H: list[str] = []
    H.append("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">")
    H.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    H.append(f"<title>IcePick report — {e(data.get('name'))}</title>")
    H.append(f"<style>{_REPORT_CSS}</style></head><body>")

    # Header
    H.append('<header><div class="wrap">')
    H.append(f"<h1>IcePick assessment — {e(data.get('name'))}</h1>")
    H.append('<div class="meta">')
    H.append(f"<div><b>Assessment</b> {e(data.get('assessment_id'))}</div>")
    H.append(f"<div><b>Status</b> {e(data.get('status'))}</div>")
    H.append(f"<div><b>Profile / ports</b> {e(cfg.get('profile'))} · {e(cfg.get('ports'))}</div>")
    H.append(f"<div><b>Started</b> {e(started)}</div>")
    H.append(f"<div><b>Last run</b> {e(ended)}</div>")
    H.append(f"<div><b>IcePick</b> v{e(data.get('icepick_version'))} "
             f"({e(data.get('codename'))})</div>")
    H.append(f"<div><b>Scope</b> {e(', '.join(scope.get('targets', [])) or '—')}</div>")
    if scope.get("exclusions"):
        H.append(f"<div><b>Exclusions</b> {e(', '.join(scope['exclusions']))}</div>")
    H.append("</div></div></header>")

    H.append('<div class="wrap">')

    # Summary tiles
    H.append('<section><h2>Summary</h2><div class="tiles">')
    H.append(f'<div class="tile"><div class="n">{len(assets)}</div>'
             '<div class="l">Hosts with results</div></div>')
    H.append(f'<div class="tile"><div class="n">{total_services}</div>'
             '<div class="l">Open services</div></div>')
    for sev in _SEV_ORDER:
        if sev_counts[sev]:
            H.append(f'<div class="tile"><div class="n" style="color:{_SEV_COLOR[sev]}">'
                     f'{sev_counts[sev]}</div><div class="l">{sev.title()} findings</div></div>')
    H.append("</div>")
    for m in data.get("messages", []):
        H.append(f'<p class="sub">Note: {e(m)}</p>')
    H.append("</section>")

    # Findings
    H.append("<section><h2>Findings</h2>")
    if not findings:
        H.append("<p>No rule-based findings.</p>")
    for f in sorted(findings, key=lambda x: _SEV_ORDER.index(x.get("severity", "info"))
                    if x.get("severity") in _SEV_ORDER else 99):
        sev = f.get("severity", "info")
        color = _SEV_COLOR.get(sev, "#7f8c8d")
        H.append(f'<div class="finding" style="border-left-color:{color}">')
        H.append(f'<span class="pill" style="background:{color}">{e(sev.upper())}</span>'
                 f'<h3>{e(f.get("title"))}</h3>')
        H.append(f'<div class="sub">{e(f.get("category"))} · rule '
                 f'<code>{e(f.get("rule_id"))}</code> · {e(f.get("verification"))} · '
                 f'{e(f.get("affected_count"))} affected</div>')
        H.append("<ul>")
        for a in f.get("affected", []):
            pv = " ".join(x for x in (a.get("product"), a.get("version")) if x)
            det = f" — {e(a['detail'])}" if a.get("detail") else ""
            ver = a.get("verification", "not_verified")
            H.append(f'<li><code>{e(a.get("asset"))}:{e(a.get("port"))}/'
                     f'{e(a.get("protocol"))}</code> {e(a.get("service"))}'
                     f'{" — " + e(pv) if pv else ""} '
                     f'<span class="v-{e(ver)}">[{e(ver)}]</span>{det}</li>')
        H.append("</ul>")
        H.append(f'<div class="sub"><b>Remediation:</b> {e(f.get("remediation"))}</div>')
        for note in f.get("notes") or []:
            H.append(f'<div class="sub"><b>Note:</b> {e(note)}</div>')
        refs = f.get("references") or []
        if refs:
            shown = ", ".join(e(r) for r in refs[:12])
            more = f" (+{len(refs) - 12} more)" if len(refs) > 12 else ""
            H.append(f'<div class="sub"><b>References:</b> {shown}{more}</div>')
        H.append("</div>")
    H.append("</section>")

    # Identity (Active Directory) — only when AD enumeration produced facts.
    _render_identity_html(H, data.get("identity"), e)

    # Services per host
    H.append("<section><h2>Services</h2>")
    if not assets:
        H.append("<p>No open services observed.</p>")
    for asset in assets:
        header = e(asset.get("address"))
        if asset.get("hostname"):
            header += f" ({e(asset['hostname'])})"
        H.append(f"<h3>{header}</h3>")
        services = asset.get("services", [])
        if not services:
            H.append("<p>No open ports.</p>")
            continue
        H.append("<table><thead><tr><th>Port</th><th>Service</th><th>Product</th>"
                 "<th>Version</th><th>Verification</th></tr></thead><tbody>")
        for s in services:
            ver = s.get("verification", "not_verified")
            H.append(f"<tr><td>{e(s.get('port'))}/{e(s.get('protocol'))}</td>"
                     f"<td>{e(s.get('name'))}</td><td>{e(s.get('product'))}</td>"
                     f"<td>{e(s.get('version'))}</td>"
                     f'<td class="v-{e(ver)}">{e(ver)}</td></tr>')
        H.append("</tbody></table>")
    H.append("</section>")

    # Evidence
    H.append('<section><h2>Evidence</h2><ul class="evidence">')
    for ex in data.get("executions", []):
        H.append(f"<li><b>{e(ex.get('module'))}</b> "
                 f"(<code>{e(ex.get('tool'))} {e(ex.get('tool_version'))}</code>, "
                 f"exit {e(ex.get('exit_code'))}, {e(ex.get('status'))})<br>"
                 f"<code>{e(' '.join(ex.get('argv', [])))}</code>")
        for raw in ex.get("raw_outputs", []):
            H.append(f"<br>raw: <code>{e(raw.get('path'))}</code> "
                     f"(sha256 {e(str(raw.get('sha256', ''))[:16])}…)")
        H.append("</li>")
    H.append("</ul></section>")

    H.append("<footer>Version-based service hints are not confirmed vulnerabilities; "
             "verify against the live host and backported fixes. "
             f"Generated by IcePick v{e(data.get('icepick_version'))}.</footer>")
    H.append("</div></body></html>")
    return "\n".join(H) + "\n"


def _render_identity_html(H: list[str], ident: dict | None, e) -> None:
    if not ident or not (ident.get("domains") or ident.get("accounts")):
        return
    H.append("<section><h2>Identity (Active Directory)</h2>")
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
            flags = ", ".join(a.get("flags") or []) or "—"
            H.append(f"<tr><td>{e(a.get('username'))}</td><td>{e(a.get('domain'))}</td>"
                     f"<td>{e(a.get('rid') or '')}</td><td>{e(flags)}</td>"
                     f"<td>{e(', '.join(a.get('sources') or []))}</td></tr>")
        H.append("</tbody></table>")
    H.append("</section>")


def _render_findings(L: list[str], findings: list[dict]) -> None:
    L.append("## Findings")
    if not findings:
        L.append("_No rule-based findings._")
        L.append("")
        return
    L.append("")
    for f in findings:
        sev = f["severity"].upper()
        L.append(f"### [{sev}] {f['title']}")
        L.append(f"- Category: {f['category']}  ·  Rule: `{f['rule_id']}`  ·  "
                 f"Verification: {f['verification']}  ·  "
                 f"Affected: {f['affected_count']}")
        for a in f["affected"]:
            pv = " ".join(x for x in (a.get("product"), a.get("version")) if x)
            det = f" — {a['detail']}" if a.get("detail") else ""
            L.append(f"  - {a['asset']}:{a['port']}/{a['protocol']} "
                     f"({a['service']}{' — ' + pv if pv else ''})"
                     f" [{a.get('verification', 'not_verified')}]{det}")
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
        L.append(f"- **{name}**" + (f" — {meta}" if meta else ""))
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
                f"{', '.join(a.get('flags') or []) or '—'} | "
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
