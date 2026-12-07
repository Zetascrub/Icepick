"""Verification decision logic (design §8)."""
from icepick.verify import decide


def _obs(**kw):
    base = {"product": "OpenSSH", "version": "9.0", "service": "ssh"}
    base.update(kw)
    return base


def test_unreachable_is_not_verified():
    status, _ = decide(_obs(), reachable=False, banner="")
    assert status == "not_verified"


def test_banner_match_confirms():
    status, note = decide(_obs(), reachable=True,
                          banner="SSH-2.0-OpenSSH_9.0 Debian")
    assert status == "confirmed"
    assert "OpenSSH" in note or "openssh" in note


def test_version_atom_match_confirms():
    status, _ = decide(_obs(product=None, version="2.3.4", service="ftp"),
                       reachable=True, banner="220 (vsFTPd 2.3.4)")
    assert status == "confirmed"


def test_reachable_no_banner_inconclusive():
    status, _ = decide(_obs(), reachable=True, banner="")
    assert status == "inconclusive"


def test_reachable_mismatch_inconclusive():
    status, _ = decide(_obs(), reachable=True, banner="hello from something else")
    assert status == "inconclusive"


def test_service_name_alone_does_not_confirm():
    # No product/version: the bare service name must not over-claim "confirmed".
    status, _ = decide({"product": None, "version": None, "service": "http"},
                       reachable=True, banner="HTTP/1.0 200 OK")
    assert status == "inconclusive"
