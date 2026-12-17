from icepick import kali_tools
from icepick.credentials import Credential

_TGS = [
    "$krb5tgs$23$*sansa.stark$NORTH.SEVENKINGDOMS.LOCAL$north/sansa*$aaaa",
    "$krb5tgs$23$*sql_svc$NORTH.SEVENKINGDOMS.LOCAL$north/sql*$bbbb",
]


def test_tgs_users_parses_and_dedups():
    assert kali_tools.tgs_users(_TGS + _TGS) == ["sansa.stark", "sql_svc"]


def test_toolset_status_shape():
    status = dict(kali_tools.toolset_status())
    assert "kerberoast (GetUserSPNs)" in status
    assert all(isinstance(v, bool) for v in status.values())


def test_kerberoast_skips_when_tool_absent(monkeypatch):
    monkeypatch.setattr(kali_tools, "_which", lambda names: None)
    assert kali_tools.kerberoast("10.0.0.1", "NORTH.LOCAL",
                                 Credential("smb", "robb", "p", "north")) == []


def test_kerberoast_feeds_password_on_stdin_not_argv(monkeypatch, tmp_path):
    seen = {}

    def fake_run(argv, secret, timeout=120, input_text=None):
        seen["argv"], seen["secret"], seen["input"] = argv, secret, input_text
        # emulate GetUserSPNs writing its -outputfile
        out = argv[argv.index("-outputfile") + 1]
        with open(out, "w") as fh:
            fh.write(_TGS[0] + "\n")
        return None

    monkeypatch.setattr(kali_tools, "_which", lambda names: "/x/GetUserSPNs.py")
    monkeypatch.setattr(kali_tools, "run_tool", fake_run)
    out = kali_tools.kerberoast("10.0.0.1", "NORTH.LOCAL",
                                Credential("smb", "robb.stark", "sekret", "north"))
    assert out == [_TGS[0]]
    assert "sekret" not in " ".join(seen["argv"])    # secret not on argv
    assert seen["input"] == "sekret\n"               # secret fed on stdin


def test_mssql_col_parses_single_column_until_blank():
    text = "banner line\nipk_db\n--------\nmaster\nnorth_db\n\nignored after blank\n"
    assert kali_tools._mssql_col(text, "ipk_db") == ["master", "north_db"]
    assert kali_tools._mssql_col(text, "absent") == []


class _P:
    def __init__(self, stdout="", stderr=""):
        self.stdout, self.stderr = stdout, stderr


def test_mssql_enum_parses_dbs_links_sysadmin_secret_on_stdin(monkeypatch):
    out = ("[*] INFO(SRV02): Changed database context to 'master'.\n"
           "ipk_db\n----\nmaster\nnorth_db\n\n"
           "ipk_link\n----\nSRV03\n\n"
           "ipk_sa\n----\n1\n\n")
    seen = {}

    def fake_run(argv, _blank, timeout=120, input_text=None):
        seen["argv"], seen["input"] = argv, input_text
        return _P(stdout=out)

    monkeypatch.setattr(kali_tools, "_which", lambda names: "/x/mssqlclient.py")
    monkeypatch.setattr(kali_tools, "run_tool", fake_run)
    info = kali_tools.mssql_enum("10.0.0.22", Credential("mssql", "sql_svc", "P@ss", "north"))
    assert info["auth"] is True
    assert info["databases"] == ["master", "north_db"]
    assert info["links"] == ["SRV03"]
    assert info["sysadmin"] is True
    assert "P@ss" in seen["input"]                        # secret fed on stdin
    assert not any("P@ss" in str(a) for a in seen["argv"])  # never on argv


def test_mssql_enum_reports_login_failure(monkeypatch):
    monkeypatch.setattr(kali_tools, "_which", lambda names: "/x/mssqlclient.py")
    monkeypatch.setattr(kali_tools, "run_tool",
                        lambda *a, **k: _P(stderr="[-] ERROR: Login failed for user 'x'"))
    info = kali_tools.mssql_enum("h", Credential("mssql", "u", "p", "d"))
    assert info["auth"] is False
