"""Estate correlation + triage (v0.13 Beacon)."""
import json

from icepick.estate import (
    build_estate,
    combine_observations,
    load_target_views,
    score_finding,
    tier_for,
    triage,
)


def _obs(asset, port, service, version=None, verification="not_verified"):
    return {"key": f"{asset}:tcp/{port}", "asset": asset, "hostname": None,
            "port": port, "protocol": "tcp", "state": "open", "service": service,
            "product": None, "version": version, "cpes": [], "banner": None,
            "verification": verification}


def _view(aid, observations):
    return {"assessment_id": aid, "assets": [], "findings": [],
            "observations": observations}


def test_score_rises_with_confirmation_and_reach():
    base = {"severity": "high", "verification": "not_verified",
            "affected": [{"asset": "10.0.0.1"}]}
    lone = score_finding(base)[0]
    confirmed = score_finding({**base, "verification": "confirmed"})[0]
    spread = score_finding({**base, "affected": [{"asset": f"10.0.0.{i}"} for i in range(5)]})[0]
    assert confirmed > lone
    assert spread > lone


def test_score_caps_at_100_and_states_reasons():
    f = {"severity": "critical", "verification": "verified",
         "affected": [{"asset": f"10.0.0.{i}"} for i in range(20)]}
    score, reasons = score_finding(f, {"10.0.0.1": "web", "10.0.0.2": "ad"})
    assert score == 94  # ceiling: critical(45) + verified(25) + reach-cap(24)
    assert any("critical" in r for r in reasons)
    assert any("host" in r for r in reasons)


def test_tiers():
    assert tier_for(90) == "act_now"
    assert tier_for(55) == "investigate"
    assert tier_for(10) == "note"


def test_triage_sorts_most_urgent_first():
    class F:
        def __init__(self, d):
            self._d = d

        def to_dict(self):
            return dict(self._d)

    findings = [
        F({"title": "low thing", "severity": "low", "verification": "not_verified",
           "affected": [{"asset": "a"}]}),
        F({"title": "bad thing", "severity": "critical", "verification": "confirmed",
           "affected": [{"asset": "a"}, {"asset": "b"}]}),
    ]
    ranked = triage(findings)
    assert ranked[0]["title"] == "bad thing"
    assert ranked[0]["tier"] == "act_now"
    assert ranked[0]["priority"] > ranked[1]["priority"]


def test_combine_dedups_overlapping_hosts():
    views = [("t1", _view("a1", [_obs("10.0.0.1", 445, "microsoft-ds")])),
             ("t2", _view("a2", [_obs("10.0.0.1", 445, "microsoft-ds"),
                                 _obs("10.0.0.2", 22, "ssh")]))]
    obs, asset_target = combine_observations(views)
    assert len({o["key"] for o in obs}) == 2
    assert asset_target["10.0.0.2"] == "t2"


def test_build_estate_consolidates_finding_across_targets():
    # Same issue (SMB signing-less exposure proxy: use an unauth service rule)
    # on two different targets must fold into one estate finding spanning both.
    views = [("t1", _view("a1", [_obs("10.0.0.1", 6379, "redis")])),
             ("t2", _view("a2", [_obs("10.0.0.2", 6379, "redis")]))]
    estate = build_estate("demo", views)
    assert estate["target_count"] == 2
    assert estate["host_count"] == 2
    redis = [f for f in estate["findings"] if "redis" in f["rule_id"].lower()]
    assert redis, "redis exposure should surface"
    assert redis[0]["affected_count"] == 2  # one finding, both hosts


def _ident_obs(asset, domain):
    o = _obs(asset, 389, "ldap")
    o["checks"] = [{"check_id": "ldap_anon",
                    "identity": {"domain": domain}}]
    return o


def test_estate_identity_consolidates_across_targets():
    views = [("t1", _view("a1", [_ident_obs("10.0.0.1", "north.example.local")])),
             ("t2", _view("a2", [_ident_obs("10.0.0.2", "south.example.local")]))]
    estate = build_estate("demo", views)
    names = {d["domain"] for d in estate["identity"].get("domains", [])}
    assert names == {"north.example.local", "south.example.local"}


def test_estate_identity_empty_without_ad():
    views = [("t1", _view("a1", [_obs("10.0.0.1", 80, "http")]))]
    assert build_estate("demo", views)["identity"] == {}


def test_load_target_views_skips_unrun(tmp_path):
    (tmp_path / "aid1").mkdir()
    (tmp_path / "aid1" / "assessment.json").write_text(
        json.dumps(_view("aid1", [_obs("10.0.0.1", 22, "ssh")])))
    state = {"targets": {
        "t1": {"assessment_id": "aid1", "status": "completed"},
        "t2": {"assessment_id": None, "status": "pending"},
        "t3": {"assessment_id": "missing", "status": "failed"},
    }}
    views = load_target_views(tmp_path, state)
    assert [k for k, _ in views] == ["t1"]
