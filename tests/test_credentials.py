import json

from icepick.credentials import Credential, load_credentials


def test_secret_never_leaks_in_repr_str_or_dict():
    c = Credential("smb", "jon.snow", "iknownothing", "north", "cli")
    assert "iknownothing" not in repr(c)
    assert "iknownothing" not in str(c)
    assert "iknownothing" not in json.dumps(c.to_dict())
    assert c.to_dict()["secret"] == "***"
    assert c.to_dict()["has_secret"] is True
    assert c.secret == "iknownothing"          # the one place it is reachable
    assert c.principal == "north\\jon.snow"


def test_to_dict_marks_missing_secret():
    assert Credential("ssh", "root").to_dict() == {
        "service": "ssh", "username": "root", "domain": None,
        "secret": None, "has_secret": False, "source": "file"}


def test_file_with_secret_env(tmp_path):
    f = tmp_path / "x.creds.yml"
    f.write_text(
        "credentials:\n"
        "  - service: smb\n"
        "    domain: north\n"
        "    username: jon.snow\n"
        "    secret_env: ICEPICK_TEST_PW\n"
        "  - service: ssh\n"
        "    username: msfadmin\n"
        "    secret: msfadmin\n")
    creds, warns = load_credentials(str(f), env={"ICEPICK_TEST_PW": "fromenv"})
    assert warns == []
    smb = creds.for_service("smb")[0]
    assert smb.secret == "fromenv" and smb.domain == "north"
    assert creds.for_service("ssh")[0].secret == "msfadmin"


def test_cli_cred_parsed_warned_and_overrides_file(tmp_path):
    f = tmp_path / "x.creds.yml"
    f.write_text("credentials:\n  - service: smb\n    username: jon.snow\n"
                 "    domain: north\n    secret: old\n")
    creds, warns = load_credentials(
        str(f), cli_specs=[r"smb:north\jon.snow:new:pass"], env={})
    assert warns and "shell history" in warns[0]
    smb = creds.for_service("smb")
    assert len(smb) == 1                        # deduped on service+domain+user
    assert smb[0].secret == "new:pass"          # CLI wins; ':' kept in secret
    assert smb[0].source == "cli"


def test_cli_cred_userform_and_service_wildcard():
    creds, _ = load_credentials(cli_specs=["ldap:jon@north:pw"], env={})
    c = creds.for_service("ldap", domain="north")[0]
    assert c.username == "jon" and c.domain == "north"
    assert creds.for_service("ldap", domain="other") == []  # domain-scoped
    star, _ = load_credentials(cli_specs=["*:admin:pw"], env={})
    assert star.for_service("mssql")                        # wildcard matches any


def test_bad_cli_cred_raises():
    import pytest
    with pytest.raises(ValueError):
        load_credentials(cli_specs=["smb:onlyuser"], env={})


def test_empty_when_nothing_configured():
    creds, warns = load_credentials(env={})
    assert not creds and warns == [] and creds.to_dict() == []
