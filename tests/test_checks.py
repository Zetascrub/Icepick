"""v0.5 Live Wire: NSE-backed verification checks and engine wiring."""
from pathlib import Path

import pytest

from icepick import checks, engine
from icepick.config import AssessmentConfig, Scope
from icepick.contract import Dependency, ModuleContext, ModuleResult
from icepick.engine import run_assessment, run_checks
from icepick.model import Asset, Execution, ScanResult, Service

SAMPLE_XML = """<?xml version="1.0"?><nmaprun>
<host><ports>
<port protocol="tcp" portid="21">
<script id="ftp-vsftpd-backdoor" output="VULNERABLE: vsftpd 2.3.4 backdoor"/>
</port></ports></host></nmaprun>"""


# ---- pure logic ------------------------------------------------------------

def test_select_checks_gates_active_behind_confirm():
    safe = checks.select_checks("ftp", 21, confirm=False)
    assert [c.id for c in safe] == ["ftp_anonymous"]    # backdoor is active-only
    active = checks.select_checks("ftp", 21, confirm=True)
    assert {c.id for c in active} == {"ftp_vsftpd_backdoor", "ftp_anonymous"}
    # smb enum is safe -> available without confirm
    assert any(c.id == "smb_enum" for c in checks.select_checks("netbios-ssn", 445, False))


@pytest.mark.parametrize("service,check_id", [
    ("exec", "rservices_creds"), ("login", "rservices_creds"),
    ("shell", "rservices_creds"), ("postgresql", "postgres_default_creds"),
    ("vnc", "vnc_weak_auth"),
])
def test_new_active_checks_are_confirm_gated(service, check_id):
    assert checks.select_checks(service, 0, confirm=False) == []
    assert check_id in {c.id for c in checks.select_checks(service, 0, confirm=True)}


def test_new_checks_decide_on_representative_output():
    by_id = {c.id: c for c in checks.CHECKS}
    rsvc = by_id["rservices_creds"]
    assert checks.decide(rsvc, {"rsh-brute": "Valid credentials\n  root:toor"}) == "confirmed"
    # Brute scripts print "No valid accounts found" on failure — must NOT confirm.
    assert checks.decide(rsvc, {"rsh-brute": "No valid accounts found"}) == "inconclusive"
    vnc = by_id["vnc_weak_auth"]
    assert checks.decide(vnc, {"x": "VULNERABLE: RealVNC auth bypass"}) == "confirmed"
    assert checks.decide(vnc, {"x": "Valid credentials\n  :password"}) == "confirmed"


def test_udp_check_uses_udp_scan():
    snmp = next(c for c in checks.CHECKS if c.id == "snmp_community")
    assert snmp.udp and "snmp" in snmp.services
    argv = checks.build_argv("h", 161, snmp)
    assert "-sU" in argv and "-sT" not in argv
    # a TCP check still uses -sT
    tcp = next(c for c in checks.CHECKS if c.id == "smb_enum")
    assert "-sT" in checks.build_argv("h", 445, tcp)


def test_snmp_check_is_safe_tier_and_confirms_on_community():
    # SNMP community enumeration is low-impact recon -> runs without --confirm.
    assert "snmp_community" in {c.id for c in checks.select_checks("snmp", 161, False)}
    snmp = next(c for c in checks.CHECKS if c.id == "snmp_community")
    assert checks.decide(snmp, {"snmp-brute": "public - Valid credentials"}) == "confirmed"
    assert checks.decide(snmp, {"snmp-brute": "No valid community strings"}) == "inconclusive"


def test_brute_check_seeds_credentials():
    chk = next(c for c in checks.CHECKS if c.id == "postgres_default_creds")
    argv = checks.build_argv("h", 5432, chk)
    assert "--script-args" in argv
    args = argv[argv.index("--script-args") + 1]
    assert "userdb=" in args and "passdb=" in args and "brute.firstonly=true" in args


def test_parse_script_output_reads_port_scripts():
    out = checks.parse_script_output(SAMPLE_XML, 21)
    assert "ftp-vsftpd-backdoor" in out
    assert "VULNERABLE" in out["ftp-vsftpd-backdoor"]
    assert checks.parse_script_output(SAMPLE_XML, 22) == {}   # wrong port


def test_decide_marker_confirms_else_inconclusive():
    chk = checks.CHECKS[0]  # ftp, markers=("vulnerable",)
    assert checks.decide(chk, {"x": "VULNERABLE: backdoor"}) == "confirmed"
    assert checks.decide(chk, {"x": "not vulnerable"}) == "inconclusive"
    assert checks.decide(chk, {}) == "inconclusive"
    evidence_only = checks.CHECKS[-1]  # tls_config, no markers
    assert checks.decide(evidence_only, {"x": "TLSv1.2 ciphers"}) == "inconclusive"


def test_decide_script_error_is_distinct():
    chk = checks.CHECKS[0]  # ftp, markers=("vulnerable",)
    # a thrown NSE script is "error", not a clean negative
    assert checks.decide(chk, {"x": "ERROR: Script execution failed (use -d to debug)"}) \
        == "error"
    # but if another script in the same check confirmed, the confirm wins
    assert checks.decide(chk, {"a": "VULNERABLE: backdoor",
                               "b": "ERROR: Script execution failed"}) == "confirmed"


# ---- engine wiring ---------------------------------------------------------

class _Stub:
    """Discovers one ftp service (the active ftp check will target it)."""

    def dependencies(self):
        return [Dependency("nmap", present=True, version="7.94")]

    def run(self, ctx: ModuleContext) -> ModuleResult:
        result = ScanResult(assets=[Asset(address="127.0.0.1", services=[
            Service(port=21, protocol="tcp", name="ftp",
                    product="vsftpd", version="2.3.4")])])
        ex = Execution(id=f"nmap_service_enum-{ctx.run_id}", module="nmap_service_enum",
                       tool="nmap", tool_version="7.94", argv=["nmap", "stub"],
                       started_at="t0", ended_at="t1", exit_code=0, status="completed")
        return ModuleResult(result=result, executions=[ex], status="completed")


@pytest.fixture
def ftp_assessment(tmp_path, monkeypatch):
    monkeypatch.setitem(engine.REGISTRY, "enumerate_services", _Stub)
    cfg = AssessmentConfig(name="lab", scope=Scope(targets=["127.0.0.1"]),
                           ports="21", output_dir=str(tmp_path))
    return run_assessment(cfg)


def test_run_checks_requires_confirm_for_active_only(tmp_path, monkeypatch):
    monkeypatch.setattr(checks, "nmap_present", lambda: True)

    class _Distcc:  # distccd has only an active check and no tool adapters
        def dependencies(self):
            return [Dependency("nmap", present=True, version="7.94")]

        def run(self, ctx):
            result = ScanResult(assets=[Asset(address="127.0.0.1", services=[
                Service(port=3632, protocol="tcp", name="distccd")])])
            ex = Execution(id=f"nmap_service_enum-{ctx.run_id}", module="nmap_service_enum",
                           tool="nmap", tool_version="7.94", argv=["nmap", "stub"],
                           started_at="t0", ended_at="t1", exit_code=0, status="completed")
            return ModuleResult(result=result, executions=[ex], status="completed")

    monkeypatch.setitem(engine.REGISTRY, "enumerate_services", _Distcc)
    cfg = AssessmentConfig(name="lab", scope=Scope(targets=["127.0.0.1"]),
                           ports="3632", output_dir=str(tmp_path))
    assessment = run_assessment(cfg)
    # Without --confirm the only applicable check (distcc) is active -> none to run.
    with pytest.raises(engine.EngineError, match="pass --confirm"):
        run_checks(assessment.output_dir, confirm=False)


def test_run_checks_confirmed_upgrades_verification(ftp_assessment, monkeypatch):
    monkeypatch.setattr(checks, "nmap_present", lambda: True)

    def fake_run_check(host, port, check, timeout=120):
        return {"check_id": check.id, "title": check.title, "active": check.active,
                "scripts": list(check.scripts), "argv": ["nmap", "stub"],
                "xml": SAMPLE_XML, "stderr": "", "exit_code": 0,
                "started_at": "t0", "ended_at": "t1",
                "outputs": {"ftp-vsftpd-backdoor": "VULNERABLE"},
                "verdict": "confirmed", "output": "VULNERABLE"}

    monkeypatch.setattr(checks, "run_check", fake_run_check)
    view = run_checks(ftp_assessment.output_dir, confirm=True)
    obs = next(o for o in view["observations"] if o["port"] == 21)
    assert obs["verification"] == "confirmed"
    assert obs["verification_source"] == "check"
    assert obs["checks"][0]["check_id"] == "ftp_vsftpd_backdoor"
    assert any(r["kind"] == "checks" for r in view["runs"])
    # The finding inherits the confirmed verification.
    ftp_find = [f for f in view["findings"] if "ftp" in f["rule_id"]]
    assert ftp_find and ftp_find[0]["verification"] == "confirmed"


def test_check_evidence_filenames_include_host(tmp_path, monkeypatch):
    # Same check + port on two hosts must not overwrite each other's evidence.
    monkeypatch.setattr(checks, "nmap_present", lambda: True)

    class _TwoFtp:
        def dependencies(self):
            return [Dependency("nmap", present=True, version="7.94")]

        def run(self, ctx):
            svc = [Service(port=21, protocol="tcp", name="ftp",
                           product="vsftpd", version="2.3.4")]
            result = ScanResult(assets=[Asset(address="10.0.0.1", services=svc),
                                        Asset(address="10.0.0.2", services=svc)])
            ex = Execution(id=f"nmap_service_enum-{ctx.run_id}", module="nmap_service_enum",
                           tool="nmap", tool_version="7.94", argv=["nmap", "stub"],
                           started_at="t0", ended_at="t1", exit_code=0, status="completed")
            return ModuleResult(result=result, executions=[ex], status="completed")

    def fake_run_check(host, port, check, timeout=120):
        return {"check_id": check.id, "title": check.title, "active": check.active,
                "scripts": list(check.scripts), "argv": ["nmap", "stub"], "xml": "<x/>",
                "stderr": "", "exit_code": 0, "started_at": "t0", "ended_at": "t1",
                "outputs": {}, "verdict": "inconclusive", "output": ""}

    monkeypatch.setitem(engine.REGISTRY, "enumerate_services", _TwoFtp)
    monkeypatch.setattr(checks, "run_check", fake_run_check)
    cfg = AssessmentConfig(name="lab", scope=Scope(targets=["10.0.0.1", "10.0.0.2"]),
                           ports="21", output_dir=str(tmp_path))
    assessment = run_assessment(cfg)
    run_checks(assessment.output_dir, confirm=True)

    files = sorted(p.name for p in
                   (Path(assessment.output_dir) / "evidence" / "nse_check").iterdir())
    backdoor = [f for f in files if f.startswith("ftp_vsftpd_backdoor-")]
    assert len(backdoor) == 2, backdoor               # one per host, not overwritten
    assert any("10-0-0-1" in f for f in backdoor)
    assert any("10-0-0-2" in f for f in backdoor)


def test_cred_reuse_skips_operator_supplied(tmp_path, monkeypatch):
    from icepick import smb_enum
    from icepick.credentials import Credential, Credentials
    monkeypatch.setattr(smb_enum, "available", lambda: True)
    monkeypatch.setattr(smb_enum, "enumerate_shares",
                        lambda host, cred: {"readable": ["C$"], "notable": []})

    class _TwoSmb:
        def dependencies(self):
            return [Dependency("nmap", present=True, version="7.94")]

        def run(self, ctx):
            svc = [Service(port=445, protocol="tcp", name="microsoft-ds")]
            result = ScanResult(assets=[Asset(address="10.0.0.1", services=svc),
                                        Asset(address="10.0.0.2", services=svc)])
            ex = Execution(id=f"nmap_service_enum-{ctx.run_id}", module="nmap_service_enum",
                           tool="nmap", tool_version="7.94", argv=["nmap", "stub"],
                           started_at="t0", ended_at="t1", exit_code=0, status="completed")
            return ModuleResult(result=result, executions=[ex], status="completed")

    monkeypatch.setitem(engine.REGISTRY, "enumerate_services", _TwoSmb)
    cfg = AssessmentConfig(name="lab", scope=Scope(targets=["10.0.0.1", "10.0.0.2"]),
                           ports="445", output_dir=str(tmp_path))
    a = run_assessment(cfg)
    supplied = Credentials([Credential("smb", "robb.stark", "pw",
                                       domain="NORTH", source="file")])
    view = engine.run_smb_authed_enum(a.output_dir, credentials=supplied)
    seen = [c["check_id"] for o in view["observations"] for c in o.get("checks", [])]
    assert "smb_authed" in seen        # the authed enum still ran on both hosts
    assert "cred_reuse" not in seen    # a supplied account is not "credential reuse"


def test_ssh_enum_is_safe_and_confirms_on_weak_algorithms():
    # SSH enumeration is non-intrusive recon -> available without --confirm.
    chk = next(c for c in checks.CHECKS if c.id == "ssh_enum")
    assert not chk.active and "ssh" in chk.services
    assert chk.id in {c.id for c in checks.select_checks("ssh", 22, confirm=False)}
    # A deprecated algorithm the server offers is directly observed -> confirmed.
    weak = {"ssh2-enum-algos": "kex: diffie-hellman-group1-sha1\nenc: aes128-cbc, 3des-cbc"}
    assert checks.decide(chk, weak) == "confirmed"
    # A hardened server (only modern algorithms) matches no marker -> inconclusive.
    strong = {"ssh2-enum-algos": "kex: curve25519-sha256\nenc: aes256-gcm@openssh.com\n"
              "mac: hmac-sha2-256", "ssh-auth-methods": "publickey"}
    assert checks.decide(chk, strong) == "inconclusive"


def test_redis_unauth_confirms_on_info_dump():
    chk = next(c for c in checks.CHECKS if c.id == "redis_unauth")
    assert not chk.active and "redis" in chk.services
    assert chk.id in {c.id for c in checks.select_checks("redis", 6379, confirm=False)}
    # Unauthenticated Redis returns its INFO (version etc.) -> confirmed.
    assert checks.decide(chk, {"redis-info": "Version 7.2.0\nOS Linux"}) == "confirmed"
    # Auth-required Redis returns an error, not server info.
    assert checks.decide(chk, {"redis-info": "NOAUTH Authentication required."}) \
        == "inconclusive"


def test_smb_signing_is_safe_and_confirms_only_when_not_required():
    chk = next(c for c in checks.CHECKS if c.id == "smb_signing")
    assert not chk.active and "microsoft-ds" in chk.services
    assert chk.id in {c.id for c in checks.select_checks("microsoft-ds", 445, confirm=False)}
    # Server reports signing is not enforced -> relay enabler -> confirmed.
    assert checks.decide(chk, {"smb2-security-mode":
                               "Message signing enabled but not required"}) == "confirmed"
    assert checks.decide(chk, {"smb-security-mode":
                               "Message signing disabled (dangerous, but default)"}) == "confirmed"
    # Hardened host / DC default enforces signing -> no marker -> inconclusive.
    assert checks.decide(chk, {"smb2-security-mode":
                               "Message signing enabled and required"}) == "inconclusive"


def test_ldap_anon_is_safe_bounded_and_confirms_only_on_directory_objects():
    chk = next(c for c in checks.CHECKS if c.id == "ldap_anon")
    assert not chk.active and "ldap" in chk.services
    assert chk.id in {c.id for c in checks.select_checks("ldap", 389, confirm=False)}
    # The search is bounded so an open DC can't be dumped wholesale.
    assert "ldap.maxobjects=50" in checks.build_argv("h", 389, chk)
    # Anonymous bind returning account objects is the real misconfig -> confirmed.
    confirmed = {"ldap-search": "dn: CN=Administrator,CN=Users,DC=sevenkingdoms,DC=local\n"
                 "  sAMAccountName: Administrator"}
    assert checks.decide(chk, confirmed) == "confirmed"
    # rootDSE alone reads anonymously by design (hardened DC denies the search) ->
    # captured as evidence but no account objects -> inconclusive, not a finding.
    rootdse_only = {"ldap-rootdse": "rootDomainNamingContext: DC=sevenkingdoms,DC=local\n"
                    "  ldapServiceName: sevenkingdoms.local:kingslanding$@SEVENKINGDOMS.LOCAL"}
    assert checks.decide(chk, rootdse_only) == "inconclusive"


def test_memcached_unauth_confirms_on_stats():
    chk = next(c for c in checks.CHECKS if c.id == "memcached_unauth")
    assert not chk.active and "memcached" in chk.services
    assert chk.id in {c.id for c in checks.select_checks("memcached", 11211, confirm=False)}
    assert checks.decide(chk, {"memcached-info": "Uptime: 6950 seconds\nArchitecture: 64 bit"}) \
        == "confirmed"
    assert checks.decide(chk, {"memcached-info": "ERROR: authentication required"}) \
        == "inconclusive"


def test_rpc_enum_selected_for_rpcbind_and_decides():
    from icepick import checks
    ids = {c.id for c in checks.select_checks("rpcbind", 111, confirm=False)}
    assert "rpc_enum" in ids and "nfs_exports" in ids
    rpc = next(c for c in checks.CHECKS if c.id == "rpc_enum")
    # Real rpcinfo output (Metasploitable) -> confirmed (nfs/mountd registered).
    real = {"rpcinfo": "program version port/proto service\n"
            "100000 2 111/tcp rpcbind\n100003 2,3,4 2049/tcp nfs\n"
            "100005 1,2,3 43475/tcp mountd\n100024 1 38021/tcp status"}
    assert checks.decide(rpc, real) == "confirmed"
    # Bare portmapper with nothing else registered -> inconclusive.
    bare = {"rpcinfo": "program version port/proto service\n100000 2 111/tcp rpcbind"}
    assert checks.decide(rpc, bare) == "inconclusive"
