"""Recheck + verify orchestration end-to-end (design §8), no nmap needed."""
from pathlib import Path

import pytest

from icepick import engine, verify
from icepick.config import AssessmentConfig, Scope
from icepick.contract import Dependency, ModuleContext, ModuleResult
from icepick.engine import EngineError, load_view, run_assessment, run_recheck, run_verify
from icepick.model import Execution
from icepick.nmap import parse_nmap_xml

FIXTURE = Path(__file__).parent / "fixtures" / "nmap_metasploitable.xml"
FIXTURE_PORTS = [21, 22, 80, 139, 445, 3306]


class StubModule:
    id = "nmap_service_enum"
    version = "0.1.0"
    capabilities = ("enumerate_services",)
    required_tools = ("nmap",)

    def dependencies(self):
        return [Dependency("nmap", present=True, version="7.94")]

    def run(self, ctx: ModuleContext) -> ModuleResult:
        result = parse_nmap_xml(FIXTURE.read_text())
        ex = Execution(id=f"{self.id}-{ctx.run_id}", module=self.id, tool="nmap",
                       tool_version="7.94", argv=["nmap", "stub"],
                       started_at="t0", ended_at="t1", exit_code=0, status="completed")
        return ModuleResult(result=result, executions=[ex], status="completed")


@pytest.fixture
def assessment(tmp_path, monkeypatch):
    monkeypatch.setitem(engine.REGISTRY, "enumerate_services", StubModule)
    cfg = AssessmentConfig(name="lab", scope=Scope(targets=["192.168.56.101"]),
                           ports="21,22,80,139,445,3306", output_dir=str(tmp_path))
    return run_assessment(cfg)


def test_recheck_preserves_history_and_adds_run(assessment, tmp_path):
    ref = assessment.output_dir
    prev_run_id = load_view(ref)["runs"][-1]["run_id"]
    view = run_recheck(ref)
    assert len(view["runs"]) == 2
    assert view["runs"][-1]["kind"] == "recheck"
    # Prior report preserved as history (design §4.4).
    assert (Path(ref) / "history" / f"{prev_run_id}.json").is_file()
    # Same services -> diff shows no adds/removes/changes.
    d = view["latest_diff"]
    assert not d["added"] and not d["removed"] and not d["changed"]


def test_operator_override_sets_verification(assessment):
    ref = assessment.output_dir
    view = run_verify(ref, set_status="confirmed", note="manually checked")
    assert view["observations"]
    assert all(o["verification"] == "confirmed" for o in view["observations"])
    assert all(o["verification_source"] == "operator" for o in view["observations"])


def test_invalid_override_status_rejected(assessment):
    with pytest.raises(EngineError, match="Invalid status"):
        run_verify(assessment.output_dir, set_status="pwned")


def test_recheck_rejects_out_of_scope_target(assessment):
    with pytest.raises(EngineError, match="out of the assessment's authorised scope"):
        run_recheck(assessment.output_dir, targets=["8.8.8.8"])


def test_verify_rejects_out_of_scope_target(assessment):
    with pytest.raises(EngineError, match="out of the assessment's authorised scope"):
        run_verify(assessment.output_dir, targets=["8.8.8.8"])


def test_auto_verify_runs_without_network(assessment, monkeypatch):
    # Stub the socket probe: unreachable -> auto-verify must still complete and
    # record a status (not_verified) rather than error or hang.
    monkeypatch.setattr(verify, "probe_banner", lambda *a, **k: (False, ""))
    view = run_verify(assessment.output_dir)
    assert view["observations"]
    assert all(o["verification"] == "not_verified" for o in view["observations"])
    assert any(r["kind"] == "verify" for r in view["runs"])
