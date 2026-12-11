"""Windows security-descriptor (DACL) parsing - MS-DTYP self-relative format.

Read-only decoding of the binary SD blobs AD returns in nTSecurityDescriptor and
msDS-GroupMSAMembership, so we can report who is granted a right (DCSync replication,
certificate Enroll, gMSA password read) without ldap3/impacket. We never write an SD.

Only the DACL is read; the SACL (which needs SeSecurityPrivilege) is ignored, and AD
omits it from the blob for a non-privileged reader anyway.
"""

# ACE types we care about (MS-DTYP 2.4.4). Object ACEs carry a GUID; the plain ones do not.
_ALLOW = {0x00, 0x05}          # ACCESS_ALLOWED, ACCESS_ALLOWED_OBJECT
ACE_ALLOWED_OBJECT = 0x05
ACE_DENIED_OBJECT = 0x06

# Access-mask bits (MS-DTYP 2.4.3 / ADTS).
GENERIC_ALL = 0x10000000       # full control - implies every extended right
CONTROL_ACCESS = 0x00000100    # ADS_RIGHT_DS_CONTROL_ACCESS - an extended right

# Object-ACE flags (MS-DTYP 2.4.4.3).
_OBJECT_TYPE_PRESENT = 0x1
_INHERITED_OBJECT_TYPE_PRESENT = 0x2


def parse_sid(buf: bytes, off: int = 0) -> tuple[str, int]:
    """Return (SID string, offset past the SID)."""
    rev = buf[off]
    sub_count = buf[off + 1]
    authority = int.from_bytes(buf[off + 2:off + 8], "big")
    p = off + 8
    subs = []
    for _ in range(sub_count):
        subs.append(int.from_bytes(buf[p:p + 4], "little"))
        p += 4
    subs_str = "".join(f"-{s}" for s in subs)
    return f"S-{rev}-{authority}{subs_str}", p


def parse_guid(buf: bytes, off: int = 0) -> str:
    """Return the lowercase string form of the mixed-endian 16-byte GUID at off."""
    d1 = int.from_bytes(buf[off:off + 4], "little")
    d2 = int.from_bytes(buf[off + 4:off + 6], "little")
    d3 = int.from_bytes(buf[off + 6:off + 8], "little")
    d4 = buf[off + 8:off + 10].hex()
    d5 = buf[off + 10:off + 16].hex()
    return f"{d1:08x}-{d2:04x}-{d3:04x}-{d4}-{d5}"


def _parse_ace(buf: bytes, p: int) -> dict | None:
    atype = buf[p]
    aflags = buf[p + 1]
    body = p + 4
    if atype in (0x00, 0x01):                       # ALLOWED / DENIED (no object GUID)
        mask = int.from_bytes(buf[body:body + 4], "little")
        trustee, _ = parse_sid(buf, body + 4)
        return {"type": atype, "flags": aflags, "mask": mask, "object_type": None,
                "trustee": trustee}
    if atype in (ACE_ALLOWED_OBJECT, ACE_DENIED_OBJECT):
        mask = int.from_bytes(buf[body:body + 4], "little")
        oflags = int.from_bytes(buf[body + 4:body + 8], "little")
        q = body + 8
        obj = None
        if oflags & _OBJECT_TYPE_PRESENT:
            obj = parse_guid(buf, q)
            q += 16
        if oflags & _INHERITED_OBJECT_TYPE_PRESENT:
            q += 16
        trustee, _ = parse_sid(buf, q)
        return {"type": atype, "flags": aflags, "mask": mask, "object_type": obj,
                "trustee": trustee}
    return None                                     # audit/other ACE types: ignored


def parse_descriptor(blob: bytes) -> dict | None:
    """Parse a self-relative security descriptor. Returns {owner, group, aces:[...]}
    where each ace is {type, flags, mask, object_type (guid str or None), trustee (SID)}.
    Returns None if the blob is too short or the DACL offset is out of range."""
    if len(blob) < 20:
        return None
    off_owner = int.from_bytes(blob[4:8], "little")
    off_group = int.from_bytes(blob[8:12], "little")
    off_dacl = int.from_bytes(blob[16:20], "little")
    owner = parse_sid(blob, off_owner)[0] if off_owner else None
    group = parse_sid(blob, off_group)[0] if off_group else None
    aces: list[dict] = []
    if off_dacl:
        if off_dacl + 8 > len(blob):
            return None
        count = int.from_bytes(blob[off_dacl + 4:off_dacl + 6], "little")
        p = off_dacl + 8
        for _ in range(count):
            if p + 4 > len(blob):
                break
            size = int.from_bytes(blob[p + 2:p + 4], "little")
            ace = _parse_ace(blob, p)
            if ace:
                aces.append(ace)
            p += size or 4
    return {"owner": owner, "group": group, "aces": aces}


def grants_extended_right(ace: dict, right_guid: str) -> bool:
    """True if this allow ACE grants right_guid: GenericAll, or a control-access ACE
    whose object type is right_guid or absent (absent = all extended rights)."""
    if ace["type"] not in _ALLOW:
        return False
    if ace["mask"] & GENERIC_ALL:
        return True
    return bool(ace["mask"] & CONTROL_ACCESS) and ace["object_type"] in (None, right_guid)


def allow_trustees(sd: dict) -> list[str]:
    """Trustee SIDs of every allow ACE (used for SD-valued attributes like gMSA
    membership, whose mere presence in the DACL grants the read)."""
    return [a["trustee"] for a in sd["aces"] if a["type"] in _ALLOW]
