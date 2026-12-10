from icepick import tlscheck, tools


def test_issues_cert_states():
    assert ("high", "certificate expired") in tlscheck.issues(
        {"cert": {"trusted": False, "verify_error": "certificate has expired"}})
    assert ("low", "self-signed certificate") in tlscheck.issues(
        {"cert": {"trusted": False, "verify_error": "self signed certificate"}})
    assert tlscheck.issues(
        {"cert": {"trusted": True, "days_left": 400}}) == []           # healthy
    assert tlscheck.issues(
        {"cert": {"trusted": True, "days_left": 5}})[0][0] == "low"    # expiring
    assert tlscheck.issues(
        {"cert": {"trusted": True, "days_left": -1}})[0][0] == "high"  # expired


def test_issues_deprecated_protocols():
    data = {"cert": {"trusted": True, "days_left": 400},
            "protocols": {"SSLv3": True, "TLSv1.0": True, "TLSv1.2": True, "TLSv1.1": None}}
    sevs = dict((t, s) for s, t in tlscheck.issues(data))
    assert sevs["deprecated protocol enabled: SSLv3"] == "high"
    assert sevs["deprecated protocol enabled: TLSv1.0"] == "medium"
    assert not any("TLSv1.2" in t for _, t in tlscheck.issues(data))  # modern not flagged
    assert not any("TLSv1.1" in t for _, t in tlscheck.issues(data))  # unknown (None) not flagged


def test_native_tls_adapter_always_available():
    a = tools.NativeTlsAdapter()
    assert a.available() is True
    assert a.applies("https", 443) and a.applies("ldap", 636)
    assert not a.applies("http", 80)
