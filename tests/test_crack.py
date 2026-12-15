"""Offline crack -> credential recovery (crack.py)."""
from icepick import crack


def _seed(tmp_path, kind="krb5asrep", mode=18200, line="$krb5asrep$23$x@Y:a$b"):
    h = tmp_path / "loot" / "hashes"
    h.mkdir(parents=True)
    (h / f"{kind}_{mode}.txt").write_text(line + "\n", encoding="utf-8")
    return tmp_path / "loot"


def test_crack_loot_builds_credential_from_asrep(tmp_path, monkeypatch):
    loot = _seed(tmp_path)
    monkeypatch.setattr(crack, "available", lambda: True)
    monkeypatch.setattr(crack, "_run_hashcat", lambda *a, **k: [
        ("$krb5asrep$23$brandon.stark@NORTH.SEVENKINGDOMS.LOCAL:dead$beef", "GoodPw1")])
    creds = crack.crack_loot(loot, wordlist="/tmp/wl", timeout=5)
    assert len(creds) == 1
    c = creds[0]
    assert c.username == "brandon.stark"
    assert c.domain == "north.sevenkingdoms.local"   # realm, lowercased
    assert c.secret == "GoodPw1"
    assert c.service == "*"                           # reuse-tested everywhere


def test_crack_loot_builds_credentials_from_db_hashes(tmp_path, monkeypatch):
    """A cracked PostgreSQL / MySQL hash becomes a reusable credential: postgres embeds
    the user in the hash format, mysql loot is 'user:hash' and needs hashcat --username."""
    h = tmp_path / "loot" / "hashes"
    h.mkdir(parents=True)
    (h / "postgres_12.txt").write_text("a" * 32 + ":postgres\n", encoding="utf-8")
    (h / "mysql_300.txt").write_text("root:" + "b" * 40 + "\n", encoding="utf-8")
    monkeypatch.setattr(crack, "available", lambda: True)

    def fake(hashfile, mode, wl, pot, timeout, username=False):
        if mode == 12:                                   # postgres: <hash>:user:pw
            return [("a" * 32 + ":postgres", "pgpw")]
        if mode == 300:
            assert username                              # mysql must pass --username
            return [("root:" + "b" * 40, "rootpw")]
        return []

    monkeypatch.setattr(crack, "_run_hashcat", fake)
    got = crack.crack_loot(tmp_path / "loot", wordlist="/tmp/wl")
    by = {(c.username, c.domain): c for c in got}
    assert by[("postgres", "")].secret == "pgpw"
    assert by[("root", "")].secret == "rootpw"
    assert by[("root", "")].service == "*"               # reuse-tested everywhere


def test_crack_loot_skips_without_hashcat(tmp_path, monkeypatch):
    loot = _seed(tmp_path)
    monkeypatch.setattr(crack, "available", lambda: False)
    assert crack.crack_loot(loot, wordlist="/tmp/wl") == []


def test_crack_loot_noop_without_loot(tmp_path, monkeypatch):
    monkeypatch.setattr(crack, "available", lambda: True)
    assert crack.crack_loot(tmp_path / "loot", wordlist="/tmp/wl") == []
