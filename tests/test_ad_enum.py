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


def test_enumerate_domain_labels_with_target_domain_not_cred(monkeypatch):
    # cred is north\robb.stark, but the target DC reports SEVENKINGDOMS: accounts
    # must be labelled with the target's domain, not the operator credential's.
    def fake_rpc(host, cred, command, timeout=25):
        if command == "lsaquery":
            return ("Domain Name: SEVENKINGDOMS\nDomain Sid: S-1-5-21-1-2-3\n", "ok")
        if command == "enumdomusers":
            return ("user:[cersei.lannister] rid:[0x45a]\n", "ok")
        return ("", "ok")

    monkeypatch.setattr(ad_enum, "_rpc", fake_rpc)
    facts = ad_enum.enumerate_domain("10.0.0.10", _cred())
    assert facts["domain"] == "SEVENKINGDOMS"
    assert facts["accounts"][0]["domain"] == "SEVENKINGDOMS"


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


def test_secret_heuristic_ignores_default_descriptions():
    from icepick.ad_enum import _SECRET_RE
    # default AD descriptions must NOT trip the heuristic
    for d in ("Default container for upgraded user accounts",
              "Key Distribution Center Service Account", "All domain users",
              "User cannot change password", "Password never expires"):
        assert not _SECRET_RE.search(d), d
    # planted credentials must be caught (keyword + a value with digit/symbol)
    for d in ("password: Welcome1", "default pwd Summer2024", "svc creds P@ssw0rd!"):
        assert _SECRET_RE.search(d), d


def test_parse_ldif_decodes_base64_and_groups_entries():
    from icepick.ad_enum import _parse_ldif
    ldif = ("dn: CN=a\nsAMAccountName: svc_sql\ndescription: pw is Hunter2\n\n"
            "dn: CN=b\nsAMAccountName: bob\ndescription:: " +
            __import__("base64").b64encode(b"secret: Pa$$1").decode() + "\n")
    e = _parse_ldif(ldif)
    assert e[0]["samaccountname"] == ["svc_sql"] and e[0]["description"] == ["pw is Hunter2"]
    assert e[1]["description"] == ["secret: Pa$$1"]        # base64 decoded


def test_ldap_secrets_extracts_plaintext_and_flagged_attrs(monkeypatch):
    def fake(host, bind_dn, secret, base, filt, attrs, scope=None, timeout=30):
        if scope == "base":
            return ("defaultNamingContext: DC=north,DC=sevenkingdoms,DC=local\n", 0)
        return ("sAMAccountName: svc_sql\ndescription: db pwd Summer2024\n\n"
                "sAMAccountName: legacy\nuserPassword: PlainText1\n\n"
                "sAMAccountName: ws01\nms-Mcs-AdmPwd: LapsP@ss9\n\n"
                "sAMAccountName: bob\ndescription: ordinary account\n", 0)
    monkeypatch.setattr(ad_enum, "_ldapsearch", fake)
    got = ad_enum.ldap_secrets("10.0.0.1", _cred())
    pairs = {(s["username"], s["attribute"]) for s in got}
    assert ("svc_sql", "description") in pairs
    assert ("legacy", "userpassword") in pairs
    assert ("ws01", "ms-mcs-admpwd") in pairs
    assert not any(u == "bob" for u, _ in pairs)          # plain description ignored
