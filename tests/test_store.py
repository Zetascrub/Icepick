"""Cross-run tracking: diff, history, verification (design §4.3, §8)."""
from icepick.model import Asset, ScanResult, Service
from icepick.store import AssessmentStore, obs_key
from icepick.workspace import Workspace


def _result(*services):
    return ScanResult(assets=[Asset(address="10.0.0.5", services=list(services))])


class _Ex:
    id = "nmap_service_enum-001-x"

    def to_dict(self):
        return {"id": self.id, "module": "nmap_service_enum"}


def _store(tmp_path):
    ws = Workspace(tmp_path, "run-x")
    return ws, AssessmentStore.create(ws, "t", {"profile": "safe"}, [])


PORTS = [22, 80, 443]


def test_initial_run_all_added(tmp_path):
    _, store = _store(tmp_path)
    r = _result(Service(port=22, name="ssh", product="OpenSSH", version="9.0"),
                Service(port=80, name="http", product="nginx", version="1.24"))
    diff = store.record_scan_run("r1", "initial", "completed", r, [_Ex()],
                                 ["10.0.0.5"], PORTS, [])
    assert sorted(diff.added) == [obs_key("10.0.0.5", "tcp", 22),
                                  obs_key("10.0.0.5", "tcp", 80)]
    assert diff.removed == [] and diff.changed == []
    assert store.observations[obs_key("10.0.0.5", "tcp", 22)]["verification"] == "not_verified"


def test_recheck_detects_added_removed_changed(tmp_path):
    _, store = _store(tmp_path)
    r1 = _result(Service(port=22, name="ssh", product="OpenSSH", version="9.0"),
                 Service(port=80, name="http", product="nginx", version="1.24"))
    store.record_scan_run("r1", "initial", "completed", r1, [_Ex()],
                          ["10.0.0.5"], PORTS, [])
    # 22 version changed, 80 gone, 443 new.
    r2 = _result(Service(port=22, name="ssh", product="OpenSSH", version="9.6"),
                 Service(port=443, name="https", product="nginx", version="1.24"))
    diff = store.record_scan_run("r2", "recheck", "completed", r2, [_Ex()],
                                 ["10.0.0.5"], PORTS, [])
    assert diff.added == [obs_key("10.0.0.5", "tcp", 443)]
    assert diff.removed == [obs_key("10.0.0.5", "tcp", 80)]
    assert [c["key"] for c in diff.changed] == [obs_key("10.0.0.5", "tcp", 22)]
    # The closed service is preserved (history), not deleted.
    assert store.observations[obs_key("10.0.0.5", "tcp", 80)]["state"] == "closed"


def test_change_resets_verification(tmp_path):
    _, store = _store(tmp_path)
    key = obs_key("10.0.0.5", "tcp", 22)
    store.record_scan_run("r1", "initial", "completed",
                          _result(Service(port=22, name="ssh", product="OpenSSH", version="9.0")),
                          [_Ex()], ["10.0.0.5"], PORTS, [])
    store.apply_verification("r2", [(key, "confirmed", "ok")], "auto")
    assert store.observations[key]["verification"] == "confirmed"
    store.record_scan_run("r3", "recheck", "completed",
                          _result(Service(port=22, name="ssh", product="OpenSSH", version="9.9")),
                          [_Ex()], ["10.0.0.5"], PORTS, [])
    assert store.observations[key]["verification"] == "not_verified"


def test_targeted_recheck_does_not_touch_other_ports(tmp_path):
    _, store = _store(tmp_path)
    store.record_scan_run("r1", "initial", "completed",
                          _result(Service(port=22, name="ssh"),
                                  Service(port=80, name="http")),
                          [_Ex()], ["10.0.0.5"], PORTS, [])
    # Recheck only port 22 (it's gone); port 80 must NOT be marked removed.
    diff = store.record_scan_run("r2", "recheck", "completed", _result(),
                                 [_Ex()], ["10.0.0.5"], [22], [])
    assert diff.removed == [obs_key("10.0.0.5", "tcp", 22)]
    assert store.observations[obs_key("10.0.0.5", "tcp", 80)]["state"] == "open"


def test_save_and_history_snapshot(tmp_path):
    ws, store = _store(tmp_path)
    store.record_scan_run("r1", "initial", "completed",
                          _result(Service(port=22, name="ssh")), [_Ex()],
                          ["10.0.0.5"], PORTS, [])
    store.save()
    assert ws.path("assessment.json").is_file()
    store.snapshot_history()  # preserves r1 before a would-be r2
    assert ws.path("history", "r1.json").is_file()
