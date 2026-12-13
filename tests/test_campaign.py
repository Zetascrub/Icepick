"""Campaign parsing, defaults merge, and resumable iteration (v0.12 Lighthouse)."""
import json

import pytest

from icepick.campaign import (
    STATE_FILE,
    Campaign,
    campaign_alerts,
    campaign_diff,
    load_state,
    parse_duration,
    run_campaign,
    summarize,
)
from icepick.config import ConfigError


def _ok(assessment_id="a", status="completed", diff=None):
    return {"assessment_id": assessment_id, "status": status, "diff": diff}


def _campaign(output_dir, targets, **extra):
    return Campaign.from_dict({"name": "lab", "output_dir": str(output_dir),
                               "targets": targets, **extra})


def test_from_dict_parses_strings_and_mappings_with_defaults(tmp_path):
    c = _campaign(tmp_path, [
        "10.0.0.1",
        {"name": "dc", "targets": ["10.0.0.2", "10.0.0.3"], "ports": "all"},
    ], defaults={"profile": "thorough", "ports": "top-1000"})
    assert [t.key for t in c.targets] == ["10.0.0.1", "dc"]
    one, dc = c.targets
    assert one.config.scope.targets == ["10.0.0.1"]
    assert one.config.ports == "top-1000"          # default applied
    assert one.config.profile == "thorough"
    assert dc.config.scope.targets == ["10.0.0.2", "10.0.0.3"]
    assert dc.config.ports == "all"                 # per-target override wins
    assert dc.config.profile == "thorough"


def test_from_dict_rejects_empty_and_duplicate(tmp_path):
    with pytest.raises(ConfigError):
        _campaign(tmp_path, [])
    with pytest.raises(ConfigError):
        _campaign(tmp_path, [{"name": "x", "target": "10.0.0.1"},
                             {"name": "x", "target": "10.0.0.2"}])
    with pytest.raises(ConfigError):
        _campaign(tmp_path, [{"name": "noaddr"}])   # no target/targets


def test_run_campaign_runs_all_and_persists(tmp_path):
    c = _campaign(tmp_path, ["10.0.0.1", "10.0.0.2"])
    called = []

    def runner(target, prev):
        called.append(target.key)
        return _ok(f"id-{target.key}")

    summary = run_campaign(c, runner)
    assert called == ["10.0.0.1", "10.0.0.2"]
    assert summary["counts"] == {"completed": 2}
    saved = json.loads((tmp_path / STATE_FILE).read_text())
    assert saved["targets"]["10.0.0.1"]["assessment_id"] == "id-10.0.0.1"


def test_resume_skips_finished_targets(tmp_path):
    c = _campaign(tmp_path, ["10.0.0.1", "10.0.0.2"])
    run_campaign(c, lambda t, prev: _ok())

    called = []
    run_campaign(c, lambda t, prev: called.append(t.key) or _ok())
    assert called == []                              # both already done -> skipped


def test_failed_target_does_not_stop_campaign(tmp_path):
    c = _campaign(tmp_path, ["10.0.0.1", "10.0.0.2", "10.0.0.3"])

    def runner(target, prev):
        if target.key == "10.0.0.2":
            raise RuntimeError("boom")
        return _ok("ok")

    summary = run_campaign(c, runner)
    assert summary["counts"] == {"completed": 2, "failed": 1}
    state = load_state(tmp_path)
    assert state["10.0.0.2"]["status"] == "failed"
    assert state["10.0.0.2"]["error"] == "boom"
    # a later re-run retries only the failed one
    retried = []
    run_campaign(c, lambda t, prev: retried.append(t.key) or _ok("ok"))
    assert retried == ["10.0.0.2"]


def test_restart_reruns_everything(tmp_path):
    c = _campaign(tmp_path, ["10.0.0.1"])
    run_campaign(c, lambda t, prev: _ok())
    called = []
    run_campaign(c, lambda t, prev: called.append(t.key) or _ok("b"),
                 mode="restart")
    assert called == ["10.0.0.1"]


def test_summarize_counts_pending(tmp_path):
    c = _campaign(tmp_path, ["10.0.0.1", "10.0.0.2"])
    assert summarize(c, {})["counts"] == {"pending": 2}


def test_recheck_only_runs_previously_run_targets_and_passes_prev(tmp_path):
    c = _campaign(tmp_path, ["10.0.0.1", "10.0.0.2"])
    # Only the first target has a prior assessment.
    run_campaign(c, lambda t, prev: _ok("id1") if t.key == "10.0.0.1"
                 else (_ for _ in ()).throw(RuntimeError("skip")))

    seen = {}
    run_campaign(c, lambda t, prev: seen.__setitem__(
        t.key, (prev or {}).get("assessment_id")) or _ok("id1"), mode="recheck")
    assert seen == {"10.0.0.1": "id1"}               # .2 never ran -> skipped


def test_campaign_diff_aggregates_and_alerts(tmp_path):
    c = _campaign(tmp_path, ["10.0.0.1", "10.0.0.2"])
    diffs = {
        "10.0.0.1": {"added": ["10.0.0.1:tcp/8080"], "removed": [],
                     "changed": [{"key": "10.0.0.1:tcp/22"}]},
        "10.0.0.2": {"added": [], "removed": [], "changed": []},
    }
    run_campaign(c, lambda t, prev: _ok(diff=diffs[t.key]), mode="restart")
    state = load_state(tmp_path)
    agg = campaign_diff(c, state)
    assert agg["totals"] == {"added": 1, "removed": 0, "changed": 1}
    assert "10.0.0.2" not in agg["targets"]          # empty diff omitted
    alerts = campaign_alerts(agg)
    assert len(alerts) == 1 and alerts[0].startswith("10.0.0.1:")
    assert "1 new" in alerts[0] and "1 changed" in alerts[0]


def test_campaign_diff_empty_when_nothing_changed(tmp_path):
    c = _campaign(tmp_path, ["10.0.0.1"])
    run_campaign(c, lambda t, prev: _ok(diff=None), mode="restart")
    agg = campaign_diff(c, load_state(tmp_path))
    assert agg["totals"] == {"added": 0, "removed": 0, "changed": 0}
    assert campaign_alerts(agg) == []


def test_parse_duration():
    assert parse_duration("90") == 90
    assert parse_duration("30s") == 30
    assert parse_duration("15m") == 900
    assert parse_duration("6h") == 6 * 3600
    assert parse_duration("1d") == 86400
    for bad in ("", "0", "-5", "5x", "abc", "1.5h"):
        with pytest.raises(ConfigError):
            parse_duration(bad)
