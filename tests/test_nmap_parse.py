"""XML parsing and determinism (design §5, §7, §9.7)."""
import pytest

from icepick.nmap import parse_nmap_xml


def test_parses_open_services_only(nmap_xml):
    result = parse_nmap_xml(nmap_xml)
    assert len(result.assets) == 1
    asset = result.assets[0]
    assert asset.address == "192.168.56.101"
    assert asset.hostname == "metasploitable.localdomain"
    # 443 is closed in the fixture and must be dropped.
    ports = sorted(s.port for s in asset.services)
    assert ports == [21, 22, 80, 139, 445, 3306]


def test_service_detail_extracted(nmap_xml):
    svc = {s.port: s for s in parse_nmap_xml(nmap_xml).assets[0].services}
    assert svc[21].name == "ftp"
    assert svc[21].product == "vsftpd"
    assert svc[21].version == "2.3.4"
    assert svc[21].cpes == ["cpe:/a:vsftpd:vsftpd:2.3.4"]
    assert svc[3306].name == "mysql"


def test_parse_is_deterministic(nmap_xml):
    assert parse_nmap_xml(nmap_xml).to_dict() == parse_nmap_xml(nmap_xml).to_dict()


def test_observations_reference_execution(nmap_xml):
    obs = parse_nmap_xml(nmap_xml).observations(source_execution="exec-1")
    assert len(obs) == 6
    assert all(o["source_execution"] == "exec-1" for o in obs)
    ftp = next(o for o in obs if o["port"] == 21)
    assert ftp["confidence"] == "suspected"  # version present -> a hint, not confirmed
    # Observations are sorted by (address, port) for stable output.
    assert [o["port"] for o in obs] == sorted(o["port"] for o in obs)


def test_host_timeout_flagged():
    # nmap marks a host it aborted with timedout="true" (and still exits 0).
    xml = (
        '<nmaprun><host timedout="true">'
        '<status state="up"/><address addr="10.0.0.9" addrtype="ipv4"/>'
        '<ports></ports></host></nmaprun>'
    )
    result = parse_nmap_xml(xml)
    assert result.assets[0].timed_out is True
    assert result.timed_out_assets == ["10.0.0.9"]


def test_completed_host_not_flagged(nmap_xml):
    assert parse_nmap_xml(nmap_xml).timed_out_assets == []


def test_malformed_xml_raises():
    import xml.etree.ElementTree as ET

    with pytest.raises(ET.ParseError):
        parse_nmap_xml("<nmaprun><host>")


def _ctx(**kw):
    from icepick.contract import ModuleContext
    base = dict(assessment_id="a", targets=["10.0.0.1", "10.0.0.2"], profile="safe",
                profile_args=["-sT", "-sV", "-T4"], ports="1-65535", host_timeout=900,
                workspace=None, emit=lambda e: None)
    base.update(kw)
    return ModuleContext(**base)


def test_discovery_argv_omits_sv_and_floors_rate():
    from icepick.nmap import NmapServiceEnum
    argv = NmapServiceEnum()._build_argv(_ctx(), "t.txt", discover_only=True)
    assert "-sV" not in argv and "--min-rate" in argv and "-p" in argv
    assert argv[argv.index("-p") + 1] == "1-65535"


def test_version_phase_argv_restricts_to_open_ports():
    from icepick.nmap import NmapServiceEnum
    argv = NmapServiceEnum()._build_argv(_ctx(), "t.txt", ports="22,80,443")
    assert "-sV" in argv                              # version detection on
    assert argv[argv.index("-p") + 1] == "22,80,443"  # only the open ports


def test_udp_pass_keeps_single_pass_mixed_ports():
    from icepick.nmap import NmapServiceEnum
    argv = NmapServiceEnum()._build_argv(_ctx(udp_ports="53,161"), "t.txt")
    assert "-sU" in argv and argv[argv.index("-p") + 1] == "T:1-65535,U:53,161"


_SN_XML = ('<nmaprun>'
           '<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/></host>'
           '<host><status state="down"/><address addr="10.0.0.6" addrtype="ipv4"/></host>'
           '<host><status state="up"/><address addr="10.0.0.9" addrtype="ipv4"/></host>'
           '</nmaprun>')


def test_discover_live_returns_only_up_hosts(monkeypatch):
    from icepick.nmap import NmapServiceEnum
    m = NmapServiceEnum()
    monkeypatch.setattr(m, "_invoke", lambda *a, **k: (_SN_XML, "", 0, False))
    ctx = _ctx(targets=[f"10.0.0.{i}" for i in range(1, 12)])
    assert m._discover_live(ctx, "t.txt") == ["10.0.0.5", "10.0.0.9"]


def test_discover_live_none_on_timeout_or_empty(monkeypatch):
    from icepick.nmap import NmapServiceEnum
    m = NmapServiceEnum()
    monkeypatch.setattr(m, "_invoke", lambda *a, **k: ("", "", None, True))
    assert m._discover_live(_ctx(), "t.txt") is None
    monkeypatch.setattr(m, "_invoke", lambda *a, **k: ("", "", 0, False))
    assert m._discover_live(_ctx(), "t.txt") is None   # no output -> fall back
