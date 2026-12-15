from icepick import hashes, kerberos
from icepick.kerberos import _ctx, _int, _seq, _tlv


def _fake_asrep(etype: int, cipher: bytes) -> bytes:
    """Minimal AS-REP ([APPLICATION 11]) carrying just the enc-part we parse."""
    encdata = _seq(_ctx(0, _int(etype)), _ctx(2, _tlv(0x04, cipher)))
    kdc_rep = _seq(_ctx(6, encdata))                 # [6] enc-part
    return _tlv(0x6B, kdc_rep)                        # [APPLICATION 11] AS-REP


def test_extract_asrep_hash_rc4():
    cipher = bytes(range(32))                         # 16-byte checksum + 16 edata
    resp = _fake_asrep(23, cipher)
    h = kerberos.extract_asrep_hash(resp, "brandon.stark", "NORTH.SEVENKINGDOMS.LOCAL")
    assert h == ("$krb5asrep$23$brandon.stark@NORTH.SEVENKINGDOMS.LOCAL:"
                 + cipher[:16].hex() + "$" + cipher[16:].hex())


def test_extract_asrep_hash_ignores_non_asrep():
    assert kerberos.extract_asrep_hash(b"\x7e\x00", "u", "R") is None
    assert kerberos.extract_asrep_hash(b"", "u", "R") is None


def test_record_dedups_and_writes_readme(tmp_path):
    line = "$krb5asrep$23$brandon@NORTH:aa$bb"
    rel = hashes.record(tmp_path, "krb5asrep", [line])
    assert rel == "loot/hashes/krb5asrep_18200.txt"
    f = tmp_path / rel
    assert f.read_text().strip() == line
    hashes.record(tmp_path, "krb5asrep", [line])      # same line again
    assert f.read_text().count(line) == 1             # de-duplicated
    readme = (tmp_path / "loot" / "hashes" / "README.md").read_text()
    assert "hashcat -m 18200 krb5asrep_18200.txt" in readme


def test_record_mysql_readme_uses_username_flag(tmp_path):
    hashes.record(tmp_path, "mysql", ["root:" + "a" * 40])
    readme = (tmp_path / "loot" / "hashes" / "README.md").read_text()
    assert "hashcat -m 300 --username mysql_300.txt" in readme   # user:hash loot


def test_record_noop_without_lines_or_unknown_kind(tmp_path):
    assert hashes.record(tmp_path, "krb5asrep", []) is None
    assert hashes.record(tmp_path, "bogus", ["x"]) is None


def test_record_loot_writes_header_once_and_dedupes(tmp_path):
    hdr = "# captured creds\n# cols: host\tuser\tattr\tvalue"
    p = hashes.record_loot(tmp_path, "credentials.txt",
                           ["h\tsvc\tdescription\tPw1"], header=hdr)
    assert p == "loot/credentials.txt"
    text = (tmp_path / "loot" / "credentials.txt").read_text()
    assert text.startswith("# captured creds")
    # re-record: same line de-duped, header not repeated, new line appended once
    hashes.record_loot(tmp_path, "credentials.txt",
                       ["h\tsvc\tdescription\tPw1", "h\tbob\tuserpassword\tPw2"], header=hdr)
    text = (tmp_path / "loot" / "credentials.txt").read_text()
    assert text.count("# captured creds") == 1
    assert text.count("h\tsvc\tdescription\tPw1") == 1
    assert "h\tbob\tuserpassword\tPw2" in text
