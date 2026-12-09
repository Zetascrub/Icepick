"""Config loading and validation (design §4.1)."""
import pytest

from icepick.config import AssessmentConfig, ConfigError, Scope


def _cfg(**kw):
    base = dict(name="t", scope=Scope(targets=["10.0.0.1"]))
    base.update(kw)
    return AssessmentConfig(**base)


def test_defaults_valid():
    cfg = _cfg()
    cfg.validate()
    assert cfg.profile == "safe"
    assert cfg.capabilities == ["enumerate_services"]


def test_top_100_ports():
    assert len(_cfg().port_list()) == len(set(_cfg().port_list()))
    assert 80 in _cfg().port_list()


@pytest.mark.parametrize("spec", ["top-1000", "top1000"])
def test_top_1000_ports(spec):
    ports = _cfg(ports=spec).port_list()
    assert len(ports) == 1000 == len(set(ports))
    assert {80, 443, 3389, 8080, 49152} <= set(ports)   # spans low + high ports


def test_port_spec_parsing():
    assert _cfg(ports="22,80,8000-8002").port_list() == [22, 80, 8000, 8001, 8002]


@pytest.mark.parametrize("ports", ["0", "70000", "100-50", "abc"])
def test_bad_ports_rejected(ports):
    with pytest.raises(ConfigError):
        _cfg(ports=ports).validate()


def test_blank_ports_default_to_top_100():
    # An empty spec falls back to the top-100 default rather than erroring.
    assert _cfg(ports="").port_list() == _cfg(ports="top-100").port_list()


def test_profiles_are_non_intrusive():
    from icepick.config import PROFILES
    assert {"safe", "thorough", "gentle"} <= set(PROFILES)
    for p in PROFILES.values():
        assert p["nmap_args"][0] == "-sT"          # connect scan, no raw sockets/root
        assert not any(a in ("-A", "-O") or a.startswith("--script")
                       for a in p["nmap_args"])     # no OS detection, no NSE scripts
    _cfg(profile="thorough").validate()
    _cfg(profile="gentle").validate()
    assert PROFILES["gentle"]["discover_args"]      # gentle slows phase-1 discovery too


def test_unknown_profile_rejected():
    with pytest.raises(ConfigError):
        _cfg(profile="aggressive").validate()


def test_unknown_capability_rejected():
    with pytest.raises(ConfigError):
        _cfg(capabilities=["exploit_everything"]).validate()


def test_empty_scope_rejected():
    with pytest.raises(ConfigError):
        AssessmentConfig(name="t", scope=Scope(targets=[])).validate()


def test_from_dict_roundtrip():
    cfg = AssessmentConfig.from_dict({
        "name": "lab",
        "scope": {"targets": ["192.168.56.101"], "exclusions": []},
        "ports": "22,80",
        "limits": {"host_timeout": 120},
    })
    cfg.validate()
    assert cfg.name == "lab"
    assert cfg.limits.host_timeout == 120
    assert cfg.port_spec_for_nmap() == "22,80"


def test_from_yaml(tmp_path):
    p = tmp_path / "a.yaml"
    p.write_text("name: y\nscope:\n  targets: [10.0.0.1]\nports: '443'\n")
    cfg = AssessmentConfig.from_yaml(p)
    cfg.validate()
    assert cfg.port_list() == [443]


@pytest.mark.parametrize("spec", ["all", "-", "1-65535"])
def test_full_port_sweep(spec):
    cfg = _cfg(ports=spec)
    cfg.validate()
    assert cfg.port_spec_for_nmap() == "1-65535"   # compact argv, not 65535 tokens
    assert len(cfg.port_list()) == 65535
