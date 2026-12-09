from icepick.credentials import harvest_from_view


def _view(checks):
    return {"observations": [
        {"state": "open", "asset": "10.0.0.1", "checks": checks}]}


def test_harvest_default_creds_parses_user_pass():
    view = _view([{"check_id": "default_creds", "verdict": "confirmed",
                   "detail": ["mssql sa:password (admin)"]}])
    creds = harvest_from_view(view)
    assert len(creds) == 1
    c = creds[0]
    assert (c.username, c.secret, c.service) == ("sa", "password", "*")
    assert c.source == "discovered:default_creds"


def test_harvest_handles_blank_password_and_mysql():
    view = _view([
        {"check_id": "default_creds", "verdict": "confirmed",
         "detail": ["mssql sa:<blank>"]},
        {"check_id": "mysql_empty_password", "verdict": "confirmed", "detail": []},
    ])
    got = {(c.username, c.secret) for c in harvest_from_view(view)}
    assert ("sa", "") in got
    assert ("root", "") in got


def test_harvest_ignores_unconfirmed_and_dedups():
    view = _view([
        {"check_id": "default_creds", "verdict": "inconclusive",
         "detail": ["mssql sa:nope"]},                       # not confirmed → skipped
        {"check_id": "default_creds", "verdict": "confirmed",
         "detail": ["mssql sa:dup", "mssql sa:dup"]},         # deduped
    ])
    creds = harvest_from_view(view)
    assert [c.secret for c in creds] == ["dup"]


def test_harvest_empty_when_nothing_discovered():
    assert harvest_from_view(_view([{"check_id": "smb_signing",
                                     "verdict": "confirmed", "detail": []}])) == []
