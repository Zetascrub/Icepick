"""Rule-based correlation & consolidation (design §4.3, §8)."""
from icepick import findings
from icepick.findings import _corroborating_signals, build_findings


def _obs(asset, port, service, product=None, version=None,
         verification="not_verified", state="open"):
    return {"key": f"{asset}:tcp/{port}", "asset": asset, "port": port,
            "protocol": "tcp", "service": service, "product": product,
            "version": version, "verification": verification, "state": state,
            "hostname": None, "source_execution": "e1"}


def _by_rule(findings):
    return {f.rule_id: f for f in findings}


def test_confirmed_check_becomes_finding():
    obs = _obs("10.0.0.1", 21, "ftp", verification="confirmed")
    obs["checks"] = [
        {"check_id": "ftp_vsftpd_backdoor", "title": "vsftpd 2.3.4 backdoor",
         "verdict": "confirmed", "output": "VULNERABLE: backdoor"},
        {"check_id": "smtp_user_enum", "title": "SMTP user enumeration",
         "verdict": "inconclusive", "output": ""},   # not confirmed -> no finding
    ]
    fs = _by_rule(build_findings([obs]))
    assert "check.ftp_vsftpd_backdoor" in fs
    f = fs["check.ftp_vsftpd_backdoor"]
    assert f.severity == "critical" and f.verification == "confirmed"
    assert f.affected[0]["detail"] == "VULNERABLE: backdoor"
    assert "check.smtp_user_enum" not in fs      # inconclusive is not surfaced


def test_nuclei_finding_rolls_up_to_max_hit_severity():
    # nuclei's default is medium, but its `detail` carries per-hit severities;
    # a `high` must lift the finding, not hide inside a medium.
    obs = _obs("10.0.0.1", 445, "http", verification="confirmed")
    obs["checks"] = [
        {"check_id": "nuclei", "title": "nuclei scan", "verdict": "confirmed",
         "output": "high: smb-anonymous-access", "detail": ["low", "high", "low"]},
    ]
    assert _by_rule(build_findings([obs]))["check.nuclei"].severity == "high"


def test_nuclei_severity_survives_consolidation_across_hosts():
    # GOAD case: a low-only host and a high host merge into one nuclei finding;
    # the finding must take the high, not whichever host came first.
    low = _obs("10.0.0.1", 5986, "https", verification="confirmed")
    low["checks"] = [{"check_id": "nuclei", "title": "nuclei scan",
                      "verdict": "confirmed", "output": "low", "detail": ["low"]}]
    high = _obs("10.0.0.2", 80, "http", verification="confirmed")
    high["checks"] = [{"check_id": "nuclei", "title": "nuclei scan",
                       "verdict": "confirmed", "output": "high", "detail": ["high"]}]
    f = _by_rule(build_findings([low, high]))["check.nuclei"]
    assert f.severity == "high" and len(f.affected) == 2


def test_rollup_ignores_non_severity_detail():
    # a check whose detail holds share names / paths keeps its base severity.
    obs = _obs("10.0.0.1", 445, "netbios-ssn", verification="confirmed")
    obs["checks"] = [
        {"check_id": "smb_enum", "title": "SMB OS / shares", "verdict": "confirmed",
         "output": "", "detail": ["ADMIN$", "C$", "high-value-share"]},
    ]
    assert _by_rule(build_findings([obs]))["check.smb_enum"].severity == "low"  # base


def test_rerun_check_does_not_double_count_host():
    # record_checks_run appends to obs["checks"], so a 2nd run adds a 2nd
    # confirmed entry for the same check — the host must still count once.
    obs = _obs("10.0.0.1", 21, "ftp", verification="confirmed")
    obs["checks"] = [
        {"check_id": "ftp_vsftpd_backdoor", "title": "vsftpd 2.3.4 backdoor",
         "verdict": "confirmed", "output": "run1"},
        {"check_id": "ftp_vsftpd_backdoor", "title": "vsftpd 2.3.4 backdoor",
         "verdict": "confirmed", "output": "run2"},
    ]
    f = _by_rule(build_findings([obs]))["check.ftp_vsftpd_backdoor"]
    assert len(f.affected) == 1
    assert f.affected[0]["detail"] == "run2"   # latest entry wins


def test_check_findings_consolidate_across_hosts():
    obs1 = _obs("10.0.0.1", 445, "netbios-ssn", verification="confirmed")
    obs2 = _obs("10.0.0.2", 445, "netbios-ssn", verification="confirmed")
    for o in (obs1, obs2):
        o["checks"] = [{"check_id": "smb_enum", "title": "SMB OS / shares",
                        "verdict": "confirmed", "output": "Samba 3.0.20"}]
    f = _by_rule(build_findings([obs1, obs2]))["check.smb_enum"]
    assert len(f.affected) == 2


def test_cleartext_consolidates_across_hosts():
    fs = build_findings([_obs("10.0.0.1", 23, "telnet"),
                         _obs("10.0.0.2", 23, "telnet")])
    telnet = _by_rule(fs)["cleartext.telnet"]
    assert telnet.severity == "high"
    assert len(telnet.affected) == 2
    assert {a["asset"] for a in telnet.affected} == {"10.0.0.1", "10.0.0.2"}


def test_distinct_services_stay_distinct():
    fs = build_findings([_obs("10.0.0.1", 23, "telnet"),
                         _obs("10.0.0.1", 21, "ftp")])
    rules = _by_rule(fs)
    assert "cleartext.telnet" in rules and "cleartext.ftp" in rules


def test_rservices_group_under_one_rule():
    fs = build_findings([_obs("10.0.0.1", 512, "exec"),
                         _obs("10.0.0.1", 513, "login"),
                         _obs("10.0.0.1", 514, "shell")])
    assert len(fs) == 1
    assert fs[0].rule_id == "dangerous.rservices"
    assert len(fs[0].affected) == 3


def test_legacy_version_floor_flags_old_software():
    fs = _by_rule(build_findings([_obs("10.0.0.1", 21, "ftp", "vsftpd", "2.3.4")]))
    assert "cleartext.ftp" in fs           # service rule
    assert "legacy.eol" in fs              # and legacy rule — distinct findings
    assert "vsftpd" in fs["legacy.eol"].signature


def test_modern_version_not_flagged_legacy():
    fs = _by_rule(build_findings([_obs("10.0.0.1", 22, "ssh", "OpenSSH", "9.6p1")]))
    assert "legacy.eol" not in fs


def test_severity_sorted_critical_first():
    fs = build_findings([_obs("10.0.0.1", 80, "http"),           # low
                         _obs("10.0.0.1", 1524, "bindshell")])   # critical
    assert fs[0].severity == "critical"


def test_partial_verification_not_overstated():
    # One of two confirmed -> the finding is "partial", not "confirmed".
    fs = build_findings([_obs("10.0.0.1", 23, "telnet", verification="not_verified"),
                         _obs("10.0.0.2", 23, "telnet", verification="confirmed")])
    assert fs[0].verification == "partial"
    assert fs[0].verified_count == 1


def test_all_confirmed_is_confirmed():
    fs = build_findings([_obs("10.0.0.1", 23, "telnet", verification="confirmed"),
                         _obs("10.0.0.2", 23, "telnet", verification="confirmed")])
    assert fs[0].verification == "confirmed"


def test_tomcat_coyote_version_not_flagged_legacy():
    # nmap reports the Coyote engine version (1.1), not the Tomcat release;
    # it must NOT be mistaken for "Tomcat < 9.0".
    fs = _by_rule(build_findings([
        _obs("10.0.0.1", 8180, "http", "Apache Tomcat/Coyote JSP engine", "1.1")]))
    assert "legacy.eol" not in fs


def test_closed_observations_ignored():
    assert build_findings([_obs("10.0.0.1", 23, "telnet", state="closed")]) == []


def test_corroborating_signals_lists_only_confirmed_deduped():
    obs = {"checks": [
        {"check_id": "redis_unauth", "verdict": "confirmed"},
        {"check_id": "redis_unauth", "verdict": "confirmed"},   # dup -> once
        {"check_id": "nuclei", "verdict": "inconclusive"},      # not confirmed
    ]}
    assert _corroborating_signals(obs) == ["redis_unauth"]


def test_cve_hint_notes_corroboration_vs_manual_verification(monkeypatch):
    # v0.6 epic 2: a CVE hint's confidence must be honest and auditable.
    def fake_cves(obs):
        if obs["service"] == "redis":
            v = obs.get("version")
            return [{"severity": "high", "title": f"Redis issue {v}",
                     "recommendation": "patch", "signature": f"redis {v}",
                     "detail": "CVE-TEST", "references": ["CVE-TEST"]}]
        return []
    monkeypatch.setattr(findings.cve, "observation_cves", fake_cves)

    corro = _obs("10.0.0.1", 6379, "redis", "redis", "5.0", verification="confirmed")
    corro["checks"] = [{"check_id": "redis_unauth", "verdict": "confirmed"}]
    uncorro = _obs("10.0.0.2", 6379, "redis", "redis", "4.0")   # different version, no checks

    by_sig = {f.signature: f for f in build_findings([corro, uncorro])
              if f.rule_id == "cve.version"}
    assert "redis_unauth" in by_sig["redis 5.0"].notes[0]        # corroborator named
    assert "Corroborated" in by_sig["redis 5.0"].notes[0]
    assert "manual verification" in by_sig["redis 4.0"].notes[0].lower()
