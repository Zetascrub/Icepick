"""Offline version->CVE matching (v0.5 deepen). No network; no 24MB db needed."""
import sqlite3

import pytest

from icepick import cve
from icepick.findings import build_findings

# ---- pure version logic ----------------------------------------------------

@pytest.mark.parametrize("version,affected,ok", [
    ("2.4.49", "==2.4.49", True),
    ("2.4.50", "==2.4.49", False),
    ("2.4.48", ">=2.4.0,<2.4.56", True),
    ("2.3.0", ">=2.4.0,<2.4.56", False),      # below lower bound
    ("9.9", ">=8.5p1,<9.8p1", False),         # above upper bound
])
def test_satisfies(version, affected, ok):
    assert cve._satisfies(version, affected) is ok


def test_open_ended_range_is_not_actionable():
    # A >=X-only advisory (no fixed-in version) must be dropped.
    assert cve._has_upper_bound(">=2.0") is False
    assert cve._has_upper_bound(">=2.0,<2.5") is True


def test_distro_backport_filter():
    cves = ["CVE-2024-6387"]
    bp = lambda banner: cve._backport_status(cves, "9.6p1", banner)  # noqa: E731
    assert bp("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.3") == "patched"
    assert bp("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.1") == "vulnerable"
    assert bp("SSH-2.0-OpenSSH_9.6p1") == "vulnerable"   # plain upstream banner


def test_cpe_match_to_affected():
    assert cve.cpe_match_to_affected(
        {"vulnerable": True, "versionStartIncluding": "2.4.0",
         "versionEndExcluding": "2.4.56"}) == ">=2.4.0,<2.4.56"
    # No upper bound -> unusable.
    assert cve.cpe_match_to_affected({"vulnerable": True, "versionStartIncluding": "1.0"}) is None


# ---- catalog reader against a tiny temp db ---------------------------------

@pytest.fixture
def mini_db(tmp_path, monkeypatch):
    path = tmp_path / "nvd.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE signatures(product TEXT, affected TEXT, cves TEXT, "
                "severity TEXT, cvss REAL, title TEXT)")
    con.executemany("INSERT INTO signatures VALUES (?,?,?,?,?,?)", [
        ("apache", "==2.4.49", '["CVE-2021-41773"]', "critical", 9.8, "path traversal"),
        ("apache", ">=2.4.0,<2.4.56", '["CVE-2023-25690"]', "high", 9.8, "smuggling"),
    ])
    con.commit()
    con.close()
    monkeypatch.setenv("ICEPICK_NVD_DB", str(path))
    return path


def test_report_consolidates_cves(mini_db):
    rep = cve.cve_report("apache", "2.4.49", banner="")
    assert set(rep["references"]) == {"CVE-2021-41773", "CVE-2023-25690"}
    assert rep["severity"] == "critical"          # worst wins
    assert rep["signature"] == "apache 2.4.49"
    assert "2 known vulnerabilities" in rep["title"]


def test_no_match_returns_none(mini_db):
    assert cve.cve_report("apache", "2.4.99") is None   # above all ranges


# ---- end-to-end through build_findings (built-in fallback, no db) ----------

def test_build_findings_emits_cve_finding(monkeypatch, tmp_path):
    # Point at an empty db so the built-in high-signal fallback is used.
    monkeypatch.setenv("ICEPICK_NVD_DB", str(tmp_path / "absent.db"))
    obs = [{"asset": "10.0.0.1", "port": 22, "protocol": "tcp", "state": "open",
            "service": "ssh", "product": "OpenSSH", "version": "7.6",
            "cpes": ["cpe:/a:openbsd:openssh:7.6"], "banner": "SSH-2.0-OpenSSH_7.6",
            "verification": "not_verified", "key": "10.0.0.1:22:tcp"}]
    findings = build_findings(obs)
    cve_f = [f for f in findings if f.rule_id == "cve.version"]
    assert cve_f, "expected a version->CVE finding"
    assert "CVE-2018-15473" in cve_f[0].references
    assert cve_f[0].affected[0]["asset"] == "10.0.0.1"


@pytest.mark.parametrize("raw,norm", [
    ("4.7p1 Debian 8ubuntu1", "4.7p1"), ("8.3.0 - 8.3.7", "8.3.0"),
    ("3.X - 4.X", None), ("2.3.4", "2.3.4"), ("5.0.51a-3ubuntu5", "5.0.51a"),
])
def test_normalize_version(raw, norm):
    assert cve._normalize_version(raw) == norm


def test_coyote_connector_is_not_matched():
    # Apache Tomcat Coyote connector: version 1.1 is the connector, not a Tomcat
    # release, and the product is not Apache httpd. No product/version to match.
    obs = {"product": "Apache Tomcat/Coyote JSP engine", "version": "1.1",
           "cpes": ["cpe:/a:apache:http_server"], "banner": ""}
    assert cve.products_from_obs(obs) == []


def test_free_text_tomcat_maps_to_tomcat():
    obs = {"product": "Apache Tomcat", "version": "8.5.0", "cpes": [], "banner": ""}
    assert cve.products_from_obs(obs) == [("tomcat", "8.5.0")]


def test_unversioned_service_yields_no_cve():
    # "Ruby DRb RMI" with no version must not synthesise one.
    obs = {"product": "Ruby DRb RMI", "version": None, "cpes": [], "banner": ""}
    assert cve.products_from_obs(obs) == []


def test_products_from_obs_one_version_per_product():
    # CPE, banner and nmap free-text all describe the same OpenSSH service with
    # slightly different version strings — must collapse to a single entry.
    obs = {"product": "OpenSSH 4.7p1 Debian 8ubuntu1", "version": "4.7p1 Debian 8ubuntu1",
           "cpes": ["cpe:/a:openbsd:openssh:4.7p1"],
           "banner": "SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1"}
    pairs = cve.products_from_obs(obs)
    assert pairs == [("openssh", "4.7p1")]


def test_import_nvd_cli_builds(monkeypatch):
    # No network: stub the fetch + build, check dispatch and replace/append order.
    from icepick import cli, cve
    calls = []
    monkeypatch.setattr(cve, "fetch_nvd",
                        lambda kw, api_key=None, max_results=None: [{"kw": kw}])
    monkeypatch.setattr(cve, "build",
                        lambda entries, db_path=None, replace=True:
                        calls.append((list(entries)[0]["kw"], replace)) or 7)
    assert cli.main(["import", "nvd", "openssh", "nginx"]) == 0
    assert calls == [("openssh", True), ("nginx", False)]  # first rebuilds, rest append


def test_exploit_lead_is_a_suspected_finding():
    from icepick import findings
    obs = {"state": "open", "asset": "h", "protocol": "tcp", "port": 21,
           "service": "ftp", "product": "vsftpd", "version": "2.3.4",
           "verification": "suspected", "checks": [
               {"check_id": "exploit_research", "verdict": "inconclusive",
                "detail": ["vsftpd 2.3.4 Backdoor Command Execution"],
                "refs": ["EDB-17491"]}]}
    exp = [f for f in findings.build_findings([obs]) if f.category == "exploit"]
    assert exp and "Public exploit available for vsftpd 2.3.4" in exp[0].title
    assert exp[0].verification != "confirmed"      # a lead, never verified
    assert "EDB-17491" in exp[0].references


@pytest.mark.parametrize("etypes,sev", [
    (["dos"], "low"), (["local"], "medium"), (["webapps", "local"], "medium"),
    (["remote", "dos"], "high"), ([], "high"),
])
def test_exploit_lead_severity_by_type(etypes, sev):
    from icepick import findings
    obs = {"state": "open", "asset": "h", "protocol": "tcp", "port": 3306,
           "service": "mysql", "product": "MySQL", "version": "5.0.51a",
           "verification": "suspected", "checks": [
               {"check_id": "exploit_research", "verdict": "inconclusive",
                "detail": ["MySQL 5.0 exploit"], "refs": ["EDB-1"], "etypes": etypes}]}
    exp = [f for f in findings.build_findings([obs]) if f.category == "exploit"]
    assert exp and exp[0].severity == sev
