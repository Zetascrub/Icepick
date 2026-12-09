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
