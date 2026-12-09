import types

from icepick import ad_enum, credentials
from icepick.credentials import Credential


def _cred():
    return Credential("smb", "robb.stark", "x-test-secret", "north", "cli")


def test_enumerate_domain_flags_privileged_members(monkeypatch):
    def fake_rpc(host, cred, command, timeout=25):
        if command == "enumdomusers":
            return ("user:[Administrator] rid:[0x1f4]\n"
                    "user:[eddard.stark] rid:[0x457]\n"
                    "user:[robb.stark] rid:[0x459]\n", "ok")
        if command == "enumdomgroups":
            return ("group:[Domain Admins] rid:[0x200]\n"
                    "group:[Domain Users] rid:[0x201]\n", "ok")
        if command == "querygroupmem 0x200":
            return ("\trid:[0x1f4] attr:[0x7]\n\trid:[0x457] attr:[0x7]\n", "ok")
        return ("", "ok")

    monkeypatch.setattr(ad_enum, "_rpc", fake_rpc)
    facts = ad_enum.enumerate_domain("10.0.0.1", _cred())
    assert facts["domain"] == "north"
    by = {a["username"]: a for a in facts["accounts"]}
    assert by["Administrator"]["flags"] == ["admin"]
    assert by["eddard.stark"]["flags"] == ["admin"]
    assert by["robb.stark"]["flags"] == []          # not a privileged-group member
    assert "Domain Admins" in facts["groups"]


def test_enumerate_domain_returns_none_on_auth_failure(monkeypatch):
    monkeypatch.setattr(ad_enum, "_rpc",
                        lambda *a, **k: ("NT_STATUS_LOGON_FAILURE", "auth_failed"))
    assert ad_enum.enumerate_domain("10.0.0.1", _cred()) is None


def test_run_tool_passes_secret_via_env_never_argv(monkeypatch):
    seen = {}

    def fake_run(argv, **kw):
        seen["argv"], seen["env"] = argv, kw["env"]
        return types.SimpleNamespace(stdout="", stderr="", returncode=0)

    monkeypatch.setattr(credentials.subprocess, "run", fake_run)
    credentials.run_tool(["rpcclient", "-U", "north\\robb.stark", "//h"], "sekret")
    assert "sekret" not in " ".join(seen["argv"])    # secret not on the command line
    assert seen["env"]["PASSWD"] == "sekret"         # secret handed over via env
