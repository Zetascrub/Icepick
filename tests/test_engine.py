"""Orchestration: deps gate, scope rejection, aggregation, exports (design §4, §9)."""
import json
from pathlib import Path

import pytest

from icepick import engine
from icepick.config import AssessmentConfig, ConfigError, Scope
from icepick.contract import Dependency, ModuleContext, ModuleResult
from icepick.engine import EngineError, run_assessment
from icepick.model import Execution
from icepick.nmap import parse_nmap_xml

FIXTURE = Path(__file__).parent / "fixtures" / "nmap_metasploitable.xml"


class StubModule:
    """Stand-in for NmapServiceEnum: no subprocess, returns the fixture."""

    id = "nmap_service_enum"
    version = "0.1.0"
    capabilities = ("enumerate_services",)
    required_tools = ("nmap",)
    PRESENT = True

    def dependencies(self):
        return [Dependency("nmap", present=self.PRESENT,
                           version="7.94" if self.PRESENT else None,
                           hint=None if self.PRESENT else "install nmap")]

    def run(self, ctx: ModuleContext) -> ModuleResult:
        result = parse_nmap_xml(FIXTURE.read_text())
        for a in result.assets:
            for s in a.services:
                ctx.emit({"type": "service", "asset": a.address, "port": s.port,
                          "name": s.name})
        ex = Execution(id="nmap_service_enum-001", module=self.id, tool="nmap",
                       tool_version="7.94", argv=["nmap", "stub"],
                       started_at="t0", ended_at="t1", exit_code=0,
                       status="completed")
        return ModuleResult(result=result, executions=[ex], status="completed")


@pytest.fixture
def stub_registry(monkeypatch):
    monkeypatch.setitem(engine.REGISTRY, "enumerate_services", StubModule)
    StubModule.PRESENT = True


def _cfg(tmp_path, **kw):
    base = dict(name="lab", scope=Scope(targets=["192.168.56.101"]),
                output_dir=str(tmp_path))
    base.update(kw)
    return AssessmentConfig(**base)


def test_happy_path_writes_outputs(tmp_path, stub_registry):
    events = []
    a = run_assessment(_cfg(tmp_path), emit=events.append)
    assert a.status == "completed"
    assert a.result.service_count == 6
    out = Path(a.output_dir)
    assert (out / "assessment.json").is_file()
    assert (out / "summary.md").is_file()
    assert (out / "config.yaml").is_file()
    data = json.loads((out / "assessment.json").read_text())
    assert len(data["observations"]) == 6
    assert any(e["type"] == "done" for e in events)
    assert any(e["type"] == "deps" for e in events)


def test_missing_dependency_fails_closed(tmp_path, stub_registry):
    StubModule.PRESENT = False
    with pytest.raises(EngineError, match="nmap"):
        run_assessment(_cfg(tmp_path))


def test_invalid_scope_rejected_before_run(tmp_path, stub_registry):
    cfg = _cfg(tmp_path, scope=Scope(targets=["999.999.999.999"]))
    with pytest.raises(ConfigError):
        run_assessment(cfg)
    # Nothing should have been written for an un-run assessment.
    assert not any(Path(tmp_path).iterdir())


def test_run_enumerate_chains_discovery_then_per_service_checks(
        tmp_path, stub_registry, monkeypatch):
    """enumerate = discover, then the engine auto-launches the checks stage."""
    from icepick import checks, tools
    monkeypatch.setattr(checks, "nmap_present", lambda: True)
    monkeypatch.setattr(tools, "select_adapters", lambda *a, **k: [])
    monkeypatch.setattr(tools, "missing_adapters", lambda *a, **k: [])

    def fake_run_check(asset, port, spec, timeout=120):
        return {"argv": ["nmap", "stub"], "xml": "", "stderr": "", "exit_code": 0,
                "started_at": "t0", "ended_at": "t1",
                "verdict": "confirmed" if port == 21 else "inconclusive",
                "output": "VULNERABLE"}

    monkeypatch.setattr(checks, "run_check", fake_run_check)
    events = []
    # web=False: no live HTTP probing in the test; the checks stage is the point.
    view = engine.run_enumerate(_cfg(tmp_path), web=False, confirm=True,
                                emit=events.append)
    assert view["assets"]                                   # discovery ran
    assert any(e.get("type") == "phase" and e.get("phase") == "service checks"
               for e in events)                             # engine launched the stage
    assert any(r["kind"] == "checks" for r in view["runs"])  # and recorded it


def test_followup_dirs_extracts_only_directories():
    obs = {"checks": [{"check_id": "content_discovery", "detail": [
        "http://h:80/",                 # site root — skip
        "http://h:80/dvwa",             # dir (no extension)
        "http://h:80/admin/",           # dir (trailing slash)
        "http://h:80/info.php",         # file — skip
        "http://h:80/dvwa",             # dup
    ]}]}
    assert engine._followup_dirs(obs) == ["http://h:80/dvwa/", "http://h:80/admin/"]


def test_followup_dirs_ignores_non_discovery_checks():
    obs = {"checks": [{"check_id": "nuclei", "detail": ["http://h:80/x"]}]}
    assert engine._followup_dirs(obs) == []


def test_run_followup_records_a_wave_under_discovered_dirs(
        tmp_path, stub_registry, monkeypatch):
    from icepick import tools
    a = run_assessment(_cfg(tmp_path))
    ws, store, _ = engine._load(a.output_dir, str(tmp_path))
    key = store.select(None, None, open_only=True)[0]["key"]
    # Seed a first-pass content-discovery result, then persist it (as write_exports does).
    store.record_checks_run("002-seed", [(key, {
        "check_id": "content_discovery", "title": "content discovery",
        "active": False, "tool": "feroxbuster", "verdict": "inconclusive",
        "output": "", "detail": ["http://h/dvwa", "http://h/phpMyAdmin/"],
        "execution_id": "seed"})], [], confirm=False)
    store.save()

    calls = []

    class _StubCD:
        id = "content_discovery"

        def available(self):
            return True

        def run(self, asset, port, service, timeout, gentle=False, base_url=None):
            calls.append(base_url)
            return {"module": "tool_check", "tool": "feroxbuster",
                    "argv": ["ferox", base_url], "raw": "", "started_at": "t0",
                    "ended_at": "t1", "exit_code": 0, "verdict": "inconclusive",
                    "output": "", "detail": []}

    monkeypatch.setattr(tools, "ADAPTERS", (_StubCD(),))
    view = engine.run_followup(a.output_dir, str(tmp_path))
    assert sorted(calls) == ["http://h/dvwa/", "http://h/phpMyAdmin/"]  # fuzzed under both
    assert any(r["kind"] == "checks" for r in view["runs"][1:])          # wave recorded


def test_run_followup_noop_without_discovered_dirs(tmp_path, stub_registry):
    a = run_assessment(_cfg(tmp_path))
    before = len(engine.load_view(a.output_dir, str(tmp_path))["runs"])
    engine.run_followup(a.output_dir, str(tmp_path))
    assert len(engine.load_view(a.output_dir, str(tmp_path))["runs"]) == before  # none added


def test_run_deep_warns_and_continues_when_a_stage_has_no_work(
        tmp_path, stub_registry, monkeypatch):
    """A stage that raises (nothing to do) warns and is skipped, never aborting."""
    a = run_assessment(_cfg(tmp_path))

    def _raise(*args, **kwargs):
        raise engine.EngineError("no web services")

    monkeypatch.setattr(engine, "run_web_recon", _raise)
    events = []
    view = engine.run_deep(a.output_dir, web=True, do_checks=False,
                           emit=events.append)
    assert any(e.get("type") == "warn" for e in events)
    assert view["assets"]  # the assessment is intact afterwards


def test_smb_null_confirmed_trigger():
    assert engine._smb_null_confirmed(
        {"service": "microsoft-ds",
         "checks": [{"check_id": "enum4linux", "verdict": "confirmed"}]})
    assert not engine._smb_null_confirmed(
        {"service": "http", "checks": [{"check_id": "enum4linux", "verdict": "confirmed"}]})
    assert not engine._smb_null_confirmed(
        {"service": "smb", "checks": [{"check_id": "smb_enum", "verdict": "inconclusive"}]})


def test_run_smb_spider_records_readable_shares(tmp_path, stub_registry, monkeypatch):
    from icepick import tools
    a = run_assessment(_cfg(tmp_path))
    ws, store, _ = engine._load(a.output_dir, str(tmp_path))
    smb = next(o for o in store.select(None, None, open_only=True)
               if (o["service"] or "").lower() in engine._SMB_SERVICES)
    store.record_checks_run("002-seed", [(smb["key"], {
        "check_id": "enum4linux", "title": "SMB", "active": False,
        "tool": "enum4linux-ng", "verdict": "confirmed", "output": "",
        "detail": [], "execution_id": "seed"})], [], confirm=False)
    store.save()
    monkeypatch.setattr(tools, "smb_spider_available", lambda: True)
    monkeypatch.setattr(tools, "smb_spider", lambda host, timeout=60: {
        "shares": ["tmp"], "readable": {"tmp": ["loot.txt"]}, "raw": "x",
        "argv": ["smbclient"], "started_at": "t0", "ended_at": "t1", "exit_code": 0})
    view = engine.run_smb_spider(a.output_dir, str(tmp_path))
    f = [x for x in view["findings"] if "SMB share" in x["title"]]
    assert f and f[0]["verification"] == "confirmed"      # directly read, not a lead


def test_run_db_loot_enumerates_on_confirmed_weak_creds(tmp_path, stub_registry, monkeypatch):
    from icepick import tools
    a = run_assessment(_cfg(tmp_path))
    ws, store, _ = engine._load(a.output_dir, str(tmp_path))
    mysql = next(o for o in store.select(None, None, open_only=True)
                 if (o["service"] or "").lower() == "mysql")
    store.record_checks_run("002-seed", [(mysql["key"], {
        "check_id": "mysql_empty_password", "title": "MySQL empty root password",
        "active": True, "tool": "nmap", "verdict": "confirmed", "output": "",
        "detail": [], "execution_id": "seed"})], [], confirm=False)
    store.save()
    monkeypatch.setattr("shutil.which", lambda x: f"/usr/bin/{x}")
    monkeypatch.setattr(tools, "mysql_databases", lambda host, port=3306, timeout=20: {
        "dbs": ["dvwa", "mysql"], "argv": ["mysql"], "raw": "x",
        "started_at": "t0", "ended_at": "t1", "exit_code": 0})
    view = engine.run_db_loot(a.output_dir, str(tmp_path))
    f = [x for x in view["findings"] if x["rule_id"] == "check.mysql_databases"]
    assert f and f[0]["verification"] == "confirmed" and "dvwa" in f[0]["title"]


def test_http_candidate_skips_known_protocols():
    # ssh has its own NSE check -> never sniffed as a web candidate.
    assert not engine._http_candidate({"service": "ssh", "port": 22, "protocol": "tcp"})
    # dns is owned by the dns_recon adapter -> skipped.
    assert not engine._http_candidate({"service": "domain", "port": 53, "protocol": "tcp"})
    # an unidentified high port nmap only guessed at -> worth an HTTP sniff.
    assert engine._http_candidate({"service": "xmltec-xmlmail", "port": 9091,
                                   "protocol": "tcp"})
    # UDP ports are never HTTP-sniffed.
    assert not engine._http_candidate({"service": "unknown", "port": 9091,
                                       "protocol": "udp"})


def test_merge_views_concatenates_and_rebuilds_identity(monkeypatch):
    from icepick import engine
    v1 = {"name": "a", "assets": [{"address": "10.0.0.1", "services": []}],
          "findings": [{"severity": "high", "title": "x"}], "executions": [],
          "observations": [{"checks": [{"check_id": "enum4linux",
              "identity": {"domain": "NORTH",
                           "accounts": [{"username": "krbtgt", "flags": ["disabled"]}]}}]}],
          "runs": [], "config": {"scope": {"targets": ["10.0.0.1"]}}}
    v2 = {"name": "b", "assets": [{"address": "10.0.0.2", "services": []}],
          "findings": [{"severity": "low", "title": "y"}], "executions": [],
          "observations": [{"checks": [{"check_id": "ldap",
              "identity": {"domain": "north.sevenkingdoms.local",
                           "accounts": [{"username": "krbtgt"}]}}]}],
          "runs": [], "config": {"scope": {"targets": ["10.0.0.2"]}}}
    monkeypatch.setattr(engine, "load_view", lambda ref, runs_dir="runs":
                        {"a": v1, "b": v2}[ref])
    m = engine.merge_views(["a", "b"], name="Combined")
    assert m["name"] == "Combined"
    assert len(m["assets"]) == 2 and len(m["findings"]) == 2
    assert m["config"]["scope"]["targets"] == ["10.0.0.1", "10.0.0.2"]
    # identity rebuilt across both runs: NORTH + FQDN krbtgt collapse to one account
    krbtgt = [a for a in m["identity"]["accounts"] if a["username"] == "krbtgt"]
    assert len(krbtgt) == 1 and krbtgt[0]["domain"] == "north.sevenkingdoms.local"


def test_env_int_falls_back_on_non_numeric(monkeypatch):
    monkeypatch.setenv("ICEPICK_MAX_WORKERS", "auto")   # typo/garbage must not crash
    assert engine._env_int("ICEPICK_MAX_WORKERS", 10) == 10
    monkeypatch.setenv("ICEPICK_MAX_WORKERS", "3")
    assert engine._env_int("ICEPICK_MAX_WORKERS", 10) == 3
    monkeypatch.delenv("ICEPICK_MAX_WORKERS", raising=False)
    assert engine._env_int("ICEPICK_MAX_WORKERS", 10) == 10


def test_execute_check_job_preserves_structured_extras(tmp_path, stub_registry):
    import threading
    a = run_assessment(_cfg(tmp_path))
    ws, store, _ = engine._load(a.output_dir, str(tmp_path))
    o = store.select(None, None, open_only=True)[0]

    class _Spec:
        id, title, active = "nuclei", "nuclei scan", True

        def run(self, asset, port, service, timeout, gentle=False):
            return {"tool": "nuclei", "argv": ["nuclei"], "raw": "",
                    "started_at": "t0", "ended_at": "t1", "exit_code": 0,
                    "verdict": "confirmed", "output": "",
                    "hits": [{"severity": "high", "template": "x", "matched_at": "u"}],
                    "paths": [{"url": "http://h/certsrv", "status": 401}]}

    _, (_key, result) = engine._execute_check_job(
        ws, "003-x", "7.94", o, _Spec(), 5.0, False, threading.Event())
    # #118 / #121: structured extras must survive to the stored check, else the
    # nuclei split and content-discovery path surfacing silently never fire.
    assert result["hits"][0]["template"] == "x"
    assert result["paths"][0]["url"].endswith("/certsrv")
