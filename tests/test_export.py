"""Exports carry results and evidence references (design §4.4, §9.8)."""
import json

from icepick.engine import Assessment
from icepick.export import render_html, render_markdown, write_exports
from icepick.model import Execution
from icepick.nmap import parse_nmap_xml
from icepick.workspace import Workspace


def _assessment(nmap_xml):
    ex = Execution(
        id="nmap_service_enum-001", module="nmap_service_enum", tool="nmap",
        tool_version="7.94", argv=["nmap", "-sV", "-oX", "-", "192.168.56.101"],
        started_at="t0", ended_at="t1", exit_code=0, status="completed",
        stdout_sha256="abc123", raw_outputs=[{"path": "evidence/x.xml", "sha256": "abc123"}],
        stderr_path="evidence/x.stderr",
    )
    return Assessment(
        id="run-1", name="lab", config={"profile": "safe", "ports": "top-100",
                                         "scope": {"targets": ["192.168.56.101"]}},
        started_at="t0", ended_at="t1", status="completed",
        result=parse_nmap_xml(nmap_xml), executions=[ex], dependencies=[],
        output_dir="runs/run-1",
    )


def test_to_dict_has_observations_and_evidence(nmap_xml):
    data = _assessment(nmap_xml).to_dict()
    assert data["status"] == "completed"
    assert len(data["observations"]) == 6
    assert data["observations"][0]["source_execution"] == "nmap_service_enum-001"
    assert data["executions"][0]["raw_outputs"][0]["sha256"] == "abc123"


def test_markdown_lists_services_and_evidence(nmap_xml):
    md = render_markdown(_assessment(nmap_xml).to_dict())
    assert "192.168.56.101" in md
    assert "vsftpd" in md
    assert "evidence/x.xml" in md
    assert "sha256" in md


def test_write_exports_creates_files(nmap_xml, tmp_path):
    ws = Workspace(tmp_path, "run-1")
    write_exports(ws, _assessment(nmap_xml).to_dict())
    assert (ws.root / "summary.md").is_file()
    assert (ws.root / "report.html").is_file()
    data = json.loads((ws.root / "assessment.json").read_text())
    assert data["name"] == "lab"


def test_html_report_renders_findings_escaped_and_ordered():
    data = {
        "name": "acme <prod>", "assessment_id": "a", "status": "completed",
        "icepick_version": "0.5.1", "codename": "Signal Noise",
        "config": {"profile": "safe", "ports": "all",
                   "scope": {"targets": ["10.0.0.1"]}},
        "dependencies": [], "executions": [], "runs": [], "observations": [],
        "assets": [{"address": "10.0.0.1", "services": [
            {"port": 23, "protocol": "tcp", "name": "telnet",
             "verification": "confirmed"}]}],
        "findings": [
            {"severity": "low", "title": "Low thing", "category": "c",
             "rule_id": "r1", "verification": "suspected", "affected_count": 1,
             "affected": [], "remediation": "fix", "references": []},
            {"severity": "critical", "title": "Boom <script>", "category": "c",
             "rule_id": "r2", "verification": "confirmed", "affected_count": 1,
             "affected": [{"asset": "10.0.0.1", "port": 23, "protocol": "tcp",
                           "service": "telnet", "verification": "confirmed"}],
             "remediation": "patch", "references": ["CVE-2024-0001"]},
        ],
    }
    out = render_html(data)
    assert out.startswith("<!DOCTYPE html>")
    assert "&lt;script&gt;" in out and "<script>" not in out  # escaped, no injection
    assert "acme &lt;prod&gt;" in out
    # critical sorts before low
    assert out.index("Boom") < out.index("Low thing")
    assert "CVE-2024-0001" in out and "10.0.0.1:23/tcp" in out


def test_markdown_renders_findings_section():
    from icepick.findings import build_findings

    obs = [{"key": "10.0.0.1:tcp/23", "asset": "10.0.0.1", "port": 23,
            "protocol": "tcp", "service": "telnet", "state": "open",
            "product": None, "version": None, "verification": "not_verified"}]
    data = {"name": "x", "assessment_id": "a", "status": "completed",
            "icepick_version": "0.3.0", "codename": "Signal Noise",
            "config": {}, "dependencies": [], "executions": [], "runs": [],
            "assets": [], "observations": obs,
            "findings": [f.to_dict() for f in build_findings(obs)]}
    md = render_markdown(data)
    assert "## Findings" in md
    assert "Cleartext remote login (telnet)" in md
    assert "10.0.0.1:23" in md


def _identity_data():
    return {"name": "ad", "assessment_id": "a", "status": "completed",
            "icepick_version": "0.7.0", "codename": "Breadth",
            "config": {"profile": "safe", "ports": "all",
                       "scope": {"targets": ["192.168.56.10"]}},
            "dependencies": [], "executions": [], "runs": [], "observations": [],
            "assets": [], "findings": [],
            "identity": {
                "domains": [{"domain": "sevenkingdoms.local",
                             "forest_root": "sevenkingdoms.local",
                             "functional_level": "2016 or later",
                             "dcs": ["kingslanding.sevenkingdoms.local"],
                             "naming_contexts": []}],
                "accounts": [{"username": "brandon.stark",
                              "domain": "sevenkingdoms.local", "rid": "1114",
                              "flags": ["asrep_roastable"], "sources": ["ldap_anon"]}]}}


def test_identity_section_renders_markdown_and_html():
    data = _identity_data()
    md = render_markdown(data)
    assert "## Identity (Active Directory)" in md
    assert "sevenkingdoms.local" in md
    assert "2016 or later" in md
    assert "brandon.stark" in md and "asrep_roastable" in md
    html = render_html(data)
    assert "Identity (Active Directory)" in html
    assert "kingslanding.sevenkingdoms.local" in html
    assert "brandon.stark" in html


def test_identity_section_absent_when_empty():
    data = _identity_data()
    data["identity"] = {}
    assert "Identity (Active Directory)" not in render_markdown(data)
    assert "Identity (Active Directory)" not in render_html(data)
