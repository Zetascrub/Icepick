"""Parser tests for icepick.secdesc built from hand-assembled SD bytes."""
from icepick import secdesc

DCSYNC = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"   # DS-Replication-Get-Changes
OTHER = "00000000-0000-0000-0000-000000000001"


def _sid_bytes(s: str) -> bytes:
    p = s.split("-")[1:]
    rev, auth, subs = int(p[0]), int(p[1]), [int(x) for x in p[2:]]
    b = bytes([rev, len(subs)]) + auth.to_bytes(6, "big")
    for sub in subs:
        b += sub.to_bytes(4, "little")
    return b


def _guid_bytes(g: str) -> bytes:
    d1, d2, d3, d4, d5 = g.split("-")
    return (int(d1, 16).to_bytes(4, "little") + int(d2, 16).to_bytes(2, "little")
            + int(d3, 16).to_bytes(2, "little") + bytes.fromhex(d4) + bytes.fromhex(d5))


def _ace(atype: int, mask: int, sid: str, guid: str | None = None) -> bytes:
    if guid is not None:
        body = mask.to_bytes(4, "little") + (0x1).to_bytes(4, "little") + _guid_bytes(guid) \
            + _sid_bytes(sid)
    else:
        body = mask.to_bytes(4, "little") + _sid_bytes(sid)
    return bytes([atype, 0]) + (4 + len(body)).to_bytes(2, "little") + body


def _sd(owner: str, group: str, aces: list[bytes]) -> bytes:
    acl_body = b"".join(aces)
    dacl = (bytes([2, 0]) + (8 + len(acl_body)).to_bytes(2, "little")
            + len(aces).to_bytes(2, "little") + b"\x00\x00" + acl_body)
    ob, gb = _sid_bytes(owner), _sid_bytes(group)
    off_owner, off_group, off_dacl = 20, 20 + len(ob), 20 + len(ob) + len(gb)
    header = (bytes([1, 0]) + (0x8004).to_bytes(2, "little")
              + off_owner.to_bytes(4, "little") + off_group.to_bytes(4, "little")
              + (0).to_bytes(4, "little") + off_dacl.to_bytes(4, "little"))
    return header + ob + gb + dacl


def test_parse_sid_and_guid_roundtrip():
    sid = "S-1-5-21-111-222-333-1105"
    assert secdesc.parse_sid(_sid_bytes(sid))[0] == sid
    assert secdesc.parse_guid(_guid_bytes(DCSYNC)) == DCSYNC


def test_parse_descriptor_and_extended_right():
    owner = "S-1-5-21-1-2-3-512"
    evil = "S-1-5-21-1-2-3-1105"
    sd = _sd(owner, owner, [
        _ace(secdesc.ACE_ALLOWED_OBJECT, secdesc.CONTROL_ACCESS, evil, guid=DCSYNC),
        _ace(0x00, secdesc.GENERIC_ALL, "S-1-5-21-1-2-3-519"),   # Enterprise Admins, full
    ])
    parsed = secdesc.parse_descriptor(sd)
    assert parsed["owner"] == owner
    assert [a["trustee"] for a in parsed["aces"]] == [evil, "S-1-5-21-1-2-3-519"]
    obj_ace, full_ace = parsed["aces"]
    assert obj_ace["object_type"] == DCSYNC
    assert secdesc.grants_extended_right(obj_ace, DCSYNC)          # matches the GUID
    assert not secdesc.grants_extended_right(obj_ace, OTHER)       # wrong extended right
    assert secdesc.grants_extended_right(full_ace, OTHER)          # GenericAll grants all
    assert secdesc.allow_trustees(parsed) == [evil, "S-1-5-21-1-2-3-519"]


def test_denied_object_ace_does_not_grant():
    sd = _sd("S-1-5-21-1-2-3-512", "S-1-5-21-1-2-3-512", [
        _ace(secdesc.ACE_DENIED_OBJECT, secdesc.GENERIC_ALL, "S-1-5-21-1-2-3-1105", guid=DCSYNC),
    ])
    parsed = secdesc.parse_descriptor(sd)
    assert not secdesc.grants_extended_right(parsed["aces"][0], DCSYNC)
    assert secdesc.allow_trustees(parsed) == []                   # deny is not an allow


def test_short_blob_is_none():
    assert secdesc.parse_descriptor(b"\x01\x00") is None
