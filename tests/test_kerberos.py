"""Native Kerberos AS-REQ codec + classification (v0.7).

The live KDC path is validated against GOAD; these lock the encoding shape, the
error-code -> state mapping, and the enumeration/wordlist helpers offline.
"""
from __future__ import annotations

from icepick import kerberos


def _krb_error(code: int) -> bytes:
    # [APPLICATION 30] SEQUENCE { ... error-code [6] INTEGER code ... }
    return kerberos._tlv(0x7E, kerberos._seq(kerberos._ctx(6, kerberos._int(code))))


def test_build_as_req_is_application_10_and_parses():
    req = kerberos.build_as_req("administrator", "example.local")
    assert req[0] == 0x6A                       # [APPLICATION 10] AS-REQ
    tag, body, _ = kerberos._read_tlv(req, 0)
    assert tag == 0x6A
    inner_tag, _, _ = kerberos._read_tlv(body, 0)
    assert inner_tag == 0x30                     # KDC-REQ SEQUENCE


def test_classify_error_codes_to_states():
    assert kerberos.classify(_krb_error(25)) == ("valid", 25)      # PREAUTH_REQUIRED
    assert kerberos.classify(_krb_error(18)) == ("disabled", 18)   # CLIENT_REVOKED
    assert kerberos.classify(_krb_error(6)) == ("unknown", 6)      # PRINCIPAL_UNKNOWN
    assert kerberos.classify(_krb_error(68))[0] == "error"         # WRONG_REALM
    assert kerberos.classify(b"\x6b\x05hello")[0] == "roastable"   # AS-REP
    assert kerberos.classify(b"")[0] == "error"


def test_enumerate_users_keeps_existing_and_flags(monkeypatch):
    table = {"administrator": ("valid", 25), "guest": ("disabled", 18),
             "svc": ("roastable", None), "nope": ("unknown", 6)}
    monkeypatch.setattr(kerberos, "probe_principal",
                        lambda host, u, realm, timeout=5: table[u])
    found = kerberos.enumerate_users("dc", "EXAMPLE.LOCAL", list(table), timeout=1)
    by = {a["username"]: a for a in found}
    assert set(by) == {"administrator", "guest", "svc"}   # unknown dropped
    assert by["guest"]["flags"] == ["disabled"]
    assert by["svc"]["flags"] == ["asrep_roastable"]
    assert all(a["domain"] == "example.local" for a in found)


def test_bundled_userlist_has_universal_accounts():
    users = kerberos.load_userlist()
    assert {"administrator", "guest", "krbtgt"} <= set(users)
    # comments and blanks are stripped; no duplicates.
    assert "#" not in "".join(users)
    assert len(users) == len(set(u.lower() for u in users))


def test_load_userlist_merges_seclists_and_caps(monkeypatch, tmp_path):
    sl = tmp_path / "seclists-users.txt"
    # a SecLists-style list, one name overlapping the bundled floor (administrator)
    sl.write_text("administrator\n# comment\nsvc_backup\nj.doe\n")
    monkeypatch.setattr(kerberos, "seclists_userlist", lambda: str(sl))
    users = kerberos.load_userlist()
    assert users[:3] == ["administrator", "admin", "guest"]   # bundled floor first
    assert "svc_backup" in users and "j.doe" in users          # SecLists extras merged
    assert users.count("administrator") == 1                   # de-duplicated
    monkeypatch.setattr(kerberos, "_MAX_DEFAULT_USERS", 5)
    assert len(kerberos.load_userlist()) == 5                  # auto list is capped


def test_load_userlist_explicit_path_is_used_verbatim(monkeypatch, tmp_path):
    f = tmp_path / "mine.txt"
    f.write_text("alice\nbob\n")
    # even if SecLists is present, an explicit path wins and isn't capped/merged
    monkeypatch.setattr(kerberos, "seclists_userlist", lambda: "/should/not/read")
    monkeypatch.setattr(kerberos, "_MAX_DEFAULT_USERS", 1)
    assert kerberos.load_userlist(str(f)) == ["alice", "bob"]


def test_seclists_userlist_detection(monkeypatch, tmp_path):
    present = tmp_path / "top.txt"
    present.write_text("root\n")
    monkeypatch.setattr(kerberos, "_SECLISTS_USERLISTS",
                        ("/nope/a.txt", str(present)))
    assert kerberos.seclists_userlist() == str(present)
    monkeypatch.setattr(kerberos, "_SECLISTS_USERLISTS", ("/nope/a.txt",))
    assert kerberos.seclists_userlist() is None


def test_permute_usernames_formats_dedup_and_order():
    # most-common given name first; both first.last and flast, lower-cased
    out = kerberos.permute_usernames(["Jon", "Brandon"], ["Snow", "Stark"], 100)
    assert out[:2] == ["jon.snow", "jsnow"]       # first given, first family, both formats
    assert "brandon.stark" in out and "bstark" in out
    assert len(out) == len(set(out))              # de-duplicated
    assert all(u == u.lower() for u in out)


def test_permute_usernames_respects_limit():
    out = kerberos.permute_usernames(["Jon", "Brandon"], ["Snow", "Stark"], 3)
    assert out == ["jon.snow", "jsnow", "jon.stark"]


def test_name_corpora_absent_returns_empty(monkeypatch):
    monkeypatch.setattr(kerberos, "_SECLISTS_NAME_DIRS", ("/nope/Names",))
    assert kerberos.name_corpora() == ([], [])


def test_load_userlist_name_sweep_appends_permutations(monkeypatch):
    # no SecLists shortlist, a known small corpus; sweep adds permuted names
    # beyond the bundled floor, de-duplicated against it
    monkeypatch.setattr(kerberos, "seclists_userlist", lambda: None)
    monkeypatch.setattr(kerberos, "name_corpora",
                        lambda: (["Jon", "Brandon"], ["Snow", "Stark"]))
    base = kerberos.load_userlist()                       # floor only
    swept = kerberos.load_userlist(name_sweep=3)
    assert swept[:len(base)] == base                      # floor preserved, first
    assert swept[len(base):] == ["jon.snow", "jsnow", "jon.stark"]
    # an explicit path ignores the sweep entirely
    assert kerberos.load_userlist("/dev/null", name_sweep=50) == []
