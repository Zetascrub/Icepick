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
    assert "&lt;script&gt;" in out               # payload escaped
    assert "Boom <script>" not in out            # not reflected unescaped
    assert out.count("<script>") == 1            # only the static filter script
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


def test_credential_exposure_picks_confirmed_compromise():
    from icepick.export import credential_exposure
    view = {"findings": [
        {"rule_id": "check.mysql_empty_password", "verification": "confirmed",
         "title": "Verified: MySQL empty root password", "affected": [], "affected_count": 1},
        {"rule_id": "check.kerberoast", "verification": "confirmed",
         "title": "Verified: Kerberoastable SPN account(s): sql_svc",
         "affected": [{"asset": "10.0.0.1", "port": 88}], "affected_count": 1},
        {"rule_id": "check.cred_reuse", "verification": "confirmed", "title": "Credential reuse",
         "affected": [{"asset": "10.0.0.1"}, {"asset": "10.0.0.2"}], "affected_count": 2},
        {"rule_id": "cve.version", "verification": "suspected", "title": "noise",
         "affected": [], "affected_count": 1},                       # not a cred finding
        {"rule_id": "check.default_creds", "verification": "suspected", "title": "unconfirmed",
         "affected": [], "affected_count": 1},                        # not confirmed -> excluded
    ]}
    exp = credential_exposure(view)
    kinds = sorted(k for k, _, _ in exp)
    assert kinds == ["credential reuse", "hashes captured", "weak login"]
    # title is cleaned of the "Verified:" prefix
    assert any(t == "MySQL empty root password" for _, t, _ in exp)


def test_build_identity_surfaces_kerberoastable_flag():
    from icepick import identity
    obs = [{"checks": [{"check_id": "kerberoast",
            "identity": {"domain": "north.sevenkingdoms.local", "naming_contexts": [],
                         "accounts": [{"username": "sql_svc",
                                       "domain": "north.sevenkingdoms.local",
                                       "rid": None, "flags": ["kerberoastable"]}]}}]}]
    acc = identity.build_identity(obs)["accounts"]
    assert any(a["username"] == "sql_svc" and "kerberoastable" in a["flags"] for a in acc)


def test_redact_creds_masks_passwords_but_keeps_context():
    from icepick.export import _redact_creds
    assert _redact_creds("[pgsql-brute] postgres:postgres => Valid credentials") == \
        "[pgsql-brute] postgres:p******s => Valid credentials"
    assert _redact_creds("rsh root:toor - Valid credentials") == \
        "rsh root:t**r - Valid credentials"
    assert _redact_creds("psql postgresql://postgres:postgres@10.0.0.1:5432/db") == \
        "psql postgresql://postgres:p******s@10.0.0.1:5432/db"
    assert _redact_creds("mssql sa:password (admin)") == "mssql sa:p******d (admin)"
    # non-credential colons untouched
    assert _redact_creds("192.168.56.11:5432/tcp") == "192.168.56.11:5432/tcp"
    assert _redact_creds("backup at 12:34") == "backup at 12:34"


def test_redact_view_masks_report_not_json():
    from icepick.export import _redact_view
    data = {"findings": [{"affected": [
        {"detail": "[pgsql-brute] postgres:secret99 => Valid credentials"}]}],
        "executions": [{"argv": ["psql", "postgresql://postgres:secret99@h/db"]}],
        "observations": []}
    red = _redact_view(data)
    assert "secret99" not in str(red)                     # masked in the copy
    assert data["findings"][0]["affected"][0]["detail"].count("secret99") == 1  # original intact


def test_build_report_json_structure_and_no_secrets():
    from icepick.export import _redact_view, build_report_json
    data = {
        "icepick_version": "0.9.0", "codename": "Daylight", "assessment_id": "a1",
        "name": "eng", "status": "completed", "started_at": "t0", "ended_at": "t1",
        "config": {"profile": "thorough", "ports": "all", "scope": {"targets": ["10.0.0.1"]}},
        "assets": [{"services": [{}, {}]}],
        "identity": {"accounts": [{"username": "bob", "domain": "d", "flags": []}]},
        "findings": [{
            "rule_id": "check.postgres_default_creds", "severity": "critical",
            "category": "verified", "title": "PostgreSQL default/weak credentials",
            "verification": "confirmed", "remediation": "Set a strong password.",
            "references": ["CVE-1"], "notes": None,
            "affected": [{"asset": "10.0.0.1", "port": 5432, "protocol": "tcp",
                          "service": "postgresql", "product": "PostgreSQL DB",
                          "version": "8.3", "verification": "confirmed",
                          "detail": "[pgsql-brute] postgres:secret99 => Valid credentials"}],
        }],
        "executions": [{"id": "nse_check-postgres_default_creds-5432-003", "module": "nse_check",
                        "argv": ["nmap", "-p", "5432", "--script", "pgsql-brute",
                                 "10.0.0.1"]}],
    }
    rep = build_report_json(_redact_view(data))
    assert "secret99" not in json.dumps(rep)              # redacted throughout
    f = rep["findings"][0]
    assert f["title"] == "PostgreSQL default/weak credentials"
    assert f["affected"][0]["host"] == "10.0.0.1" and f["affected"][0]["port"] == 5432
    assert f["affected"][0]["version"] == "8.3"
    assert "pgsql-brute" in f["command"]                  # confirming command resolved
    assert f["evidence_ref"] == "nse_check-postgres_default_creds-5432-003"
    assert rep["counts"]["critical"] == 1 and rep["counts"]["services"] == 2
    assert rep["counts"]["accounts"] == 1


def test_redact_view_strips_em_dashes_everywhere():
    from icepick.export import _redact_view
    data = {"findings": [{"title": "Apache 2.2 < 2.4 — 74 known vulnerabilities",
                          "affected": [{"detail": "a – b"}]}],
            "executions": [], "observations": []}
    red = _redact_view(data)
    assert "—" not in str(red) and "–" not in str(red)
    assert red["findings"][0]["title"] == "Apache 2.2 < 2.4 - 74 known vulnerabilities"


def test_finding_command_and_output_rendered():
    from icepick.export import render_html, render_markdown
    data = {"findings": [{"rule_id": "check.postgres_default_creds", "severity": "critical",
        "category": "verified", "title": "PG weak creds", "verification": "confirmed",
        "remediation": "fix", "affected_count": 1,
        "affected": [{"asset": "10.0.0.1", "port": 5432, "protocol": "tcp",
                      "service": "postgresql", "verification": "confirmed",
                      "detail": "[pgsql-brute] postgres:p****s => Valid credentials"}]}],
        "executions": [{"id": "nse_check-postgres_default_creds-5432-003",
                        "module": "nse_check", "tool": "nmap", "tool_version": "7.93",
                        "exit_code": 0, "status": "completed", "raw_outputs": [],
                        "argv": ["nmap", "-p", "5432", "--script", "pgsql-brute",
                                 "10.0.0.1"]}],
        "observations": [{"asset": "10.0.0.1", "port": 5432, "checks": [
            {"check_id": "postgres_default_creds",
             "output": "[pgsql-brute] postgres:p****s => Valid credentials"}]}],
        "assets": [], "config": {}, "name": "t", "assessment_id": "a1",
        "status": "completed", "icepick_version": "0.9.0", "codename": "D"}
    h = render_html(data)
    assert "<b>Command:</b>" in h and "pgsql-brute" in h
    assert "<b>Output:</b>" in h
    m = render_markdown(data)
    assert "- Command: `nmap -p 5432 --script pgsql-brute 10.0.0.1`" in m
    assert "- Output: `[pgsql-brute] postgres:p****s => Valid credentials`" in m


def test_cred_rows_hash_fingerprint_reuse_and_password():
    from icepick.export import _cred_rows
    # captured-hash finding carries structured credentials (fingerprints)
    kerb = {"rule_id": "check.kerberoast", "affected": [],
            "credentials": [{"username": "sql_svc", "secret": "a1b2c3d4e5…e5f6",
                             "type": "krb5tgs"}]}
    assert _cred_rows(kerb) == [("sql_svc", "a1b2c3d4e5…e5f6")]
    # credential reuse -> principal + hosts
    reuse = {"rule_id": "check.cred_reuse",
             "title": "Credential reuse: d\\robb authenticates to 3 SMB hosts",
             "affected": [{"asset": "10.0.0.2"}, {"asset": "10.0.0.1"}]}
    assert _cred_rows(reuse) == [("d\\robb", "10.0.0.1, 10.0.0.2")]
    # weak login -> account:partial-password parsed from redacted detail
    weak = {"rule_id": "check.postgres_default_creds", "affected": [
        {"detail": "[pgsql-brute] postgres:p******s => Valid credentials"}]}
    assert _cred_rows(weak) == [("postgres", "p******s")]


def test_credentials_table_rendered_in_report():
    from icepick.export import render_html
    data = {"name": "t", "assessment_id": "a", "status": "x", "icepick_version": "0.9",
            "codename": "D", "config": {}, "assets": [], "executions": [],
            "observations": [], "identity": {"accounts": [{"username": "u"}]},
            "findings": [{"rule_id": "check.kerberoast", "severity": "high",
                          "category": "verified", "title": "Kerberoastable: sql_svc",
                          "verification": "confirmed", "affected_count": 1,
                          "affected": [{"asset": "10.0.0.1", "port": 88, "protocol": "tcp"}],
                          "credentials": [{"username": "sql_svc",
                                           "secret": "a1b2c3d4e5…e5f6", "type": "krb5tgs"}]}]}
    h = render_html(data)
    assert 'class="credtab"' in h and "sql_svc" in h and "a1b2c3d4e5…e5f6" in h
