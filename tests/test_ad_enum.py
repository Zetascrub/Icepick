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


def test_attack_surface_flags_delegation_and_risky(monkeypatch):
    monkeypatch.setattr(ad_enum, "_basedn", lambda host, timeout=15: "DC=north,DC=local")
    ldif = (
        "dn: CN=u1\nsAMAccountName: sql_svc\nuserAccountControl: 524288\n\n"        # unconstrained
        "dn: CN=u2\nsAMAccountName: web_svc\nmsDS-AllowedToDelegateTo: HTTP/web\n\n"  # constrained
        "dn: CN=c1\nsAMAccountName: FS01$\n"
        "msDS-AllowedToActOnBehalfOfOtherIdentity:: AQI=\n\n"                       # rbcd (binary)
        "dn: CN=u3\nsAMAccountName: temp\nuserAccountControl: 32\n\n"               # passwd_notreqd
        "dn: CN=u5\nsAMAccountName: svc_app\nservicePrincipalName: MSSQL/app.n\n\n"  # roastable
        "dn: CN=k\nsAMAccountName: krbtgt\nservicePrincipalName: kadmin/ch\n\n"      # not roastable
        "dn: CN=d\nsAMAccountName: old\nservicePrincipalName: HTTP/o\nuserAccountControl: 514\n\n"
        "dn: CN=c2\nsAMAccountName: DC01$\nservicePrincipalName: HOST/dc01\n\n"     # computer SPN
        "dn: CN=u4\nsAMAccountName: normal\nuserAccountControl: 512\n")             # nothing
    monkeypatch.setattr(ad_enum, "_ldapsearch", lambda *a, **k: (ldif, 0))
    facts = ad_enum.attack_surface("10.0.0.1", _cred())
    by = {a["username"]: a["flags"] for a in facts["accounts"]}
    assert "unconstrained_delegation" in by["sql_svc"]
    assert "constrained_delegation" in by["web_svc"]
    assert "rbcd" in by["FS01$"]
    assert by["temp"] == ["passwd_notreqd"]
    assert by["svc_app"] == ["kerberoastable"]           # user with an SPN
    assert "krbtgt" not in by                            # krbtgt SPN is not roastable
    assert "old" not in by                               # disabled account yields no ticket
    assert "DC01$" not in by                             # computer SPN is not kerberoastable
    assert "normal" not in by                            # no attack-path flag -> dropped
    assert facts["domain"] == "north.local"


def test_domain_checks_maq_krbtgt_and_duplicate_spn(monkeypatch):
    import datetime
    monkeypatch.setattr(ad_enum, "_basedn", lambda host, timeout=15: "DC=north,DC=local")
    # a pwdLastSet FILETIME for 2020-01-01 (well over the 180-day threshold)
    secs = datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc).timestamp()
    old_ft = int((secs + ad_enum._FILETIME_EPOCH) * 1e7)

    def fake(host, bind, secret, base, filt, attrs, scope=None, timeout=30):
        if filt == "(objectClass=domain)":
            return ("dn: DC=north,DC=local\nms-DS-MachineAccountQuota: 10\n"
                    "minPwdLength: 7\nlockoutThreshold: 0\npwdProperties: 0\n", 0)
        if filt == "(sAMAccountName=krbtgt)":
            return (f"dn: CN=krbtgt\nsAMAccountName: krbtgt\npwdLastSet: {old_ft}\n", 0)
        if filt == "(servicePrincipalName=*)":
            return ("dn: CN=a\nsAMAccountName: svc1\nservicePrincipalName: MSSQL/db.n\n\n"
                    "dn: CN=b\nsAMAccountName: svc2\nservicePrincipalName: MSSQL/db.n\n", 0)
        return ("", 0)
    monkeypatch.setattr(ad_enum, "_ldapsearch", fake)
    got = {r["check_id"]: r for r in ad_enum.domain_checks("10.0.0.1", _cred())}
    assert "ad_machine_account_quota" in got
    assert "ad_krbtgt_stale" in got and "days old" in got["ad_krbtgt_stale"]["title"]
    assert "ad_duplicate_spn" in got
    assert "svc1" in str(got["ad_duplicate_spn"]["detail"]) and \
           "svc2" in str(got["ad_duplicate_spn"]["detail"])
    assert "ad_weak_password_policy" in got               # len<8, no lockout, no complexity
    assert len(got["ad_weak_password_policy"]["detail"]) == 3


def test_domain_checks_quiet_when_healthy(monkeypatch):
    monkeypatch.setattr(ad_enum, "_basedn", lambda host, timeout=15: "DC=north,DC=local")

    def fake(host, bind, secret, base, filt, attrs, scope=None, timeout=30):
        if filt == "(objectClass=domain)":
            return ("dn: DC=north,DC=local\nms-DS-MachineAccountQuota: 0\n", 0)
        return ("", 0)                                   # no krbtgt-age / no dup SPNs
    monkeypatch.setattr(ad_enum, "_ldapsearch", fake)
    assert ad_enum.domain_checks("10.0.0.1", _cred()) == []


def _enroll_sd(trustee):
    """Base64 SD whose DACL grants the Enroll extended right to one trustee SID."""
    import base64

    def gb(g):
        d1, d2, d3, d4, d5 = g.split("-")
        return (int(d1, 16).to_bytes(4, "little") + int(d2, 16).to_bytes(2, "little")
                + int(d3, 16).to_bytes(2, "little") + bytes.fromhex(d4) + bytes.fromhex(d5))
    enroll = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
    body = (0x100).to_bytes(4, "little") + (0x1).to_bytes(4, "little") + gb(enroll) + _sidb(trustee)
    ace = bytes([0x05, 0]) + (4 + len(body)).to_bytes(2, "little") + body   # ALLOWED_OBJECT
    dacl = (bytes([2, 0]) + (8 + len(ace)).to_bytes(2, "little")
            + (1).to_bytes(2, "little") + b"\x00\x00" + ace)
    ob = _sidb("S-1-5-21-1-2-3-512")
    header = (bytes([1, 0]) + (0x8004).to_bytes(2, "little") + (20).to_bytes(4, "little")
              + (20 + len(ob)).to_bytes(4, "little") + (0).to_bytes(4, "little")
              + (20 + 2 * len(ob)).to_bytes(4, "little"))
    return base64.b64encode(header + ob + ob + dacl).decode()


def test_adcs_enum_flags_esc1_template(monkeypatch):
    monkeypatch.setattr(ad_enum, "_basedn", lambda host, timeout=15: "DC=north,DC=local")
    monkeypatch.setattr(ad_enum, "_rootdse_value",
                        lambda host, attr, timeout=15: "CN=Configuration,DC=north,DC=local")
    broad = _enroll_sd("S-1-5-11")                        # Authenticated Users can enroll
    admin = _enroll_sd("S-1-5-21-1-2-3-512")             # Domain Admins only

    def fake(host, bind, secret, base, filt, attrs, scope=None, timeout=30):
        if filt == "(objectClass=pKIEnrollmentService)":
            return ("dn: CN=NORTH-CA\ncn: NORTH-CA\ndNSHostName: dc01.north.local\n"
                    "certificateTemplates: VulnUser\ncertificateTemplates: SafeTpl\n"
                    "certificateTemplates: AdminOnly\n", 0)
        if filt == "(objectClass=pKICertificateTemplate)":
            return (
                # ESC1 + Authenticated Users can enroll -> kept
                "dn: CN=t1\ncn: VulnUser\ndisplayName: VulnUser\n"
                "msPKI-Certificate-Name-Flag: 1\nmsPKI-Enrollment-Flag: 0\n"
                f"msPKI-RA-Signature: 0\npKIExtendedKeyUsage: 1.3.6.1.5.5.7.3.2\n"
                f"nTSecurityDescriptor:: {broad}\n\n"
                # safe: manager approval required (0x2)
                "dn: CN=t2\ncn: SafeTpl\ndisplayName: SafeTpl\n"
                "msPKI-Certificate-Name-Flag: 1\nmsPKI-Enrollment-Flag: 2\n"
                "msPKI-RA-Signature: 0\npKIExtendedKeyUsage: 1.3.6.1.5.5.7.3.2\n\n"
                # ESC1 config but NOT published by the CA -> filtered out
                "dn: CN=t3\ncn: Unpublished\ndisplayName: Unpublished\n"
                "msPKI-Certificate-Name-Flag: 1\nmsPKI-Enrollment-Flag: 0\n"
                "msPKI-RA-Signature: 0\npKIExtendedKeyUsage: 1.3.6.1.5.5.7.3.2\n\n"
                # ESC1 config but only Domain Admins can enroll -> dropped by enroll filter
                "dn: CN=t4\ncn: AdminOnly\ndisplayName: AdminOnly\n"
                "msPKI-Certificate-Name-Flag: 1\nmsPKI-Enrollment-Flag: 0\n"
                f"msPKI-RA-Signature: 0\npKIExtendedKeyUsage: 1.3.6.1.5.5.7.3.2\n"
                f"nTSecurityDescriptor:: {admin}\n", 0)
        return ("", 0)
    monkeypatch.setattr(ad_enum, "_ldapsearch", fake)
    got = ad_enum.adcs_enum("10.0.0.1", _cred())
    assert got["present"] and got["cas"] == ["NORTH-CA"] and got["dns"] == "north.local"
    escs = {s["template"]: s["esc"] for s in got["suspected"]}
    assert escs.get("VulnUser") == "ESC1"                 # broad enroll -> kept
    assert "SafeTpl" not in escs                          # manager approval -> not flagged
    assert "Unpublished" not in escs                      # not published by a CA -> skipped
    assert "AdminOnly" not in escs                        # admin-only enroll -> dropped


def test_parse_certipy_pairs_templates_with_esc():
    from icepick.kali_tools import _parse_certipy
    text = ("    Template Name  : UserAuth\n"
            "    [!] Vulnerabilities\n"
            "      ESC1 : 'NORTH\\\\Domain Users' can enroll and supplies subject\n"
            "    Template Name  : Machine\n"
            "      (no issues)\n")
    got = _parse_certipy(text)
    assert {"template": "UserAuth", "esc": "ESC1"} in [
        {"template": g["template"], "esc": g["esc"]} for g in got]
    assert all(g["template"] != "Machine" for g in got)


def test_dcsync_rights_flags_non_default(monkeypatch):
    import base64
    monkeypatch.setattr(ad_enum, "_basedn", lambda host, timeout=15: "DC=north,DC=local")

    def sidb(s):
        p = s.split("-")[1:]
        rev, auth, subs = int(p[0]), int(p[1]), [int(x) for x in p[2:]]
        return (bytes([rev, len(subs)]) + auth.to_bytes(6, "big")
                + b"".join(x.to_bytes(4, "little") for x in subs))

    def ace(sid):                                         # ACCESS_ALLOWED, GenericAll
        body = (0x10000000).to_bytes(4, "little") + sidb(sid)
        return bytes([0, 0]) + (4 + len(body)).to_bytes(2, "little") + body

    evil, da = "S-1-5-21-1-2-3-1110", "S-1-5-21-1-2-3-512"
    aces = ace(evil) + ace(da)
    dacl = (bytes([2, 0]) + (8 + len(aces)).to_bytes(2, "little")
            + (2).to_bytes(2, "little") + b"\x00\x00" + aces)
    ob = sidb(da)
    header = (bytes([1, 0]) + (0x8004).to_bytes(2, "little") + (20).to_bytes(4, "little")
              + (20 + len(ob)).to_bytes(4, "little") + (0).to_bytes(4, "little")
              + (20 + 2 * len(ob)).to_bytes(4, "little"))
    b64 = base64.b64encode(header + ob + ob + dacl).decode()

    def fake(host, bind, secret, base, filt, attrs, scope=None, timeout=30):
        if any(a.lower() == "ntsecuritydescriptor" for a in attrs):
            return (f"dn: DC=north,DC=local\nnTSecurityDescriptor:: {b64}\n", 0)
        if filt.startswith("(objectSid="):
            return ("dn: CN=backup\nsAMAccountName: backup_svc\n", 0)
        return ("", 0)
    monkeypatch.setattr(ad_enum, "_ldapsearch", fake)
    got = ad_enum.dcsync_rights("10.0.0.1", _cred())
    assert [d["name"] for d in got] == ["backup_svc"]    # Domain Admins (512) excluded
    assert got[0]["sid"] == evil


def _sidb(s):
    p = s.split("-")[1:]
    rev, auth, subs = int(p[0]), int(p[1]), [int(x) for x in p[2:]]
    return (bytes([rev, len(subs)]) + auth.to_bytes(6, "big")
            + b"".join(x.to_bytes(4, "little") for x in subs))


def test_gmsa_readers_lists_principals(monkeypatch):
    import base64
    monkeypatch.setattr(ad_enum, "_basedn", lambda host, timeout=15: "DC=north,DC=local")
    reader = "S-1-5-21-1-2-3-1120"
    body = (0x20).to_bytes(4, "little") + _sidb(reader)                 # one ACCESS_ALLOWED ACE
    ace = bytes([0, 0]) + (4 + len(body)).to_bytes(2, "little") + body
    dacl = (bytes([2, 0]) + (8 + len(ace)).to_bytes(2, "little")
            + (1).to_bytes(2, "little") + b"\x00\x00" + ace)
    ob = _sidb("S-1-5-21-1-2-3-512")
    header = (bytes([1, 0]) + (0x8004).to_bytes(2, "little") + (20).to_bytes(4, "little")
              + (20 + len(ob)).to_bytes(4, "little") + (0).to_bytes(4, "little")
              + (20 + 2 * len(ob)).to_bytes(4, "little"))
    b64 = base64.b64encode(header + ob + ob + dacl).decode()

    def fake(host, bind, secret, base, filt, attrs, scope=None, timeout=30):
        if "msDS-GroupManagedServiceAccount" in filt:
            return (f"dn: CN=g\nsAMAccountName: svc_gmsa$\nmsDS-GroupMSAMembership:: {b64}\n", 0)
        if filt.startswith("(objectSid="):
            return ("dn: CN=web\nsAMAccountName: WebServers\n", 0)
        return ("", 0)
    monkeypatch.setattr(ad_enum, "_ldapsearch", fake)
    assert ad_enum.gmsa_readers("10.0.0.1", _cred()) == [
        {"gmsa": "svc_gmsa$", "readers": ["WebServers"]}]


def test_gmsa_readers_empty_when_none(monkeypatch):
    monkeypatch.setattr(ad_enum, "_basedn", lambda host, timeout=15: "DC=north,DC=local")
    monkeypatch.setattr(ad_enum, "_ldapsearch", lambda *a, **k: ("", 0))
    assert ad_enum.gmsa_readers("10.0.0.1", _cred()) == []


def test_whoami_classifies_domain_admin(monkeypatch):
    monkeypatch.setattr(ad_enum, "_basedn", lambda host, timeout=15: "DC=north,DC=local")
    ldif = ("dn: CN=E\nsAMAccountName: eddard.stark\nuserAccountControl: 512\n"
            "objectClass: user\n"
            "memberOf: CN=Domain Admins,CN=Users,DC=north,DC=local\n"
            "memberOf: CN=Domain Users,CN=Users,DC=north,DC=local\n")
    monkeypatch.setattr(ad_enum, "_ldapsearch", lambda *a, **k: (ldif, 0))
    who = ad_enum.whoami("10.0.0.1", _cred())
    assert who["type"] == "user" and who["privilege"] == "domain_admin"
    assert "Domain Admins" in who["groups"]


def test_whoami_standard_user_and_service(monkeypatch):
    monkeypatch.setattr(ad_enum, "_basedn", lambda host, timeout=15: "DC=north,DC=local")
    monkeypatch.setattr(ad_enum, "_ldapsearch", lambda *a, **k: (
        "dn: CN=R\nsAMAccountName: robb.stark\nuserAccountControl: 512\nobjectClass: user\n", 0))
    who = ad_enum.whoami("10.0.0.1", _cred())
    assert who["privilege"] == "standard" and who["type"] == "user"

    monkeypatch.setattr(ad_enum, "_ldapsearch", lambda *a, **k: (
        "dn: CN=S\nsAMAccountName: sql_svc\nuserAccountControl: 512\nobjectClass: user\n"
        "servicePrincipalName: MSSQL/db.north\n", 0))
    who = ad_enum.whoami("10.0.0.1", _cred())
    assert who["type"] == "service" and "kerberoastable" in who["flags"]


def test_domain_trusts_decodes_direction_and_kind(monkeypatch):
    monkeypatch.setattr(ad_enum, "_basedn",
                        lambda host, timeout=15: "DC=sevenkingdoms,DC=local")
    ldif = (
        "dn: CN=north.sevenkingdoms.local\ntrustPartner: north.sevenkingdoms.local\n"
        "trustDirection: 3\ntrustAttributes: 32\n\n"            # intra-forest, bidirectional
        "dn: CN=essos.local\ntrustPartner: essos.local\n"
        "trustDirection: 3\ntrustAttributes: 8\n\n"             # forest, bidirectional
        "dn: CN=ext.local\ntrustPartner: ext.local\n"
        "trustDirection: 1\ntrustAttributes: 0\n")              # external, inbound
    monkeypatch.setattr(ad_enum, "_ldapsearch", lambda *a, **k: (ldif, 0))
    trusts = {t["partner"]: t for t in ad_enum.domain_trusts("10.0.0.1", _cred())}
    assert trusts["north.sevenkingdoms.local"]["kind"] == "intra-forest"
    assert trusts["north.sevenkingdoms.local"]["direction"] == "bidirectional"
    assert trusts["north.sevenkingdoms.local"]["transitive"] is True
    assert trusts["essos.local"]["kind"] == "forest"
    assert trusts["ext.local"]["kind"] == "external"
    assert trusts["ext.local"]["direction"] == "inbound"
    assert trusts["ext.local"]["transitive"] is False
