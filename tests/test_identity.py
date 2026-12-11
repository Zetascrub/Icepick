"""Identity model (v0.7): rootDSE facts, account/UAC parsing, consolidation."""
from __future__ import annotations

from icepick import identity

# Trimmed from a real ldap-rootdse dump against GOAD-Light (kingslanding DC).
ROOTDSE = """LDAP Results
  <ROOT>
      domainFunctionality: 7
      forestFunctionality: 7
      rootDomainNamingContext: DC=sevenkingdoms,DC=local
      ldapServiceName: sevenkingdoms.local:kingslanding$@SEVENKINGDOMS.LOCAL
      isGlobalCatalogReady: TRUE
      namingContexts: DC=sevenkingdoms,DC=local
      namingContexts: CN=Configuration,DC=sevenkingdoms,DC=local
      serverName: CN=KINGSLANDING,CN=Servers,CN=Sites,CN=Configuration,DC=sevenkingdoms,DC=local
      dnsHostName: kingslanding.sevenkingdoms.local
      defaultNamingContext: DC=sevenkingdoms,DC=local
      configurationNamingContext: CN=Configuration,DC=sevenkingdoms,DC=local
"""

# A misconfigured DC that *does* answer anonymous ldap-search. UAC values:
#   0x10200 (66048)  = NORMAL + DONT_EXPIRE_PASSWD           -> no flags
#   0x410200 (4260352) = above + DONT_REQ_PREAUTH (0x400000) -> asrep_roastable
#   0x10202 (66050)  = NORMAL + DONT_EXPIRE + ACCOUNTDISABLE -> disabled
LDAP_SEARCH = """LDAP Results
  DC=sevenkingdoms,DC=local
    dn: CN=Jon Snow,CN=Users,DC=sevenkingdoms,DC=local
        sAMAccountName: jon.snow
        userAccountControl: 66048
    dn: CN=Brandon Stark,CN=Users,DC=sevenkingdoms,DC=local
        sAMAccountName: brandon.stark
        userAccountControl: 4260352
    dn: CN=Old Account,CN=Users,DC=sevenkingdoms,DC=local
        sAMAccountName: olduser
        userAccountControl: 66050
"""


def test_rootdse_facts_from_real_output():
    facts = identity.extract_from_ldap({"ldap-rootdse": ROOTDSE})
    assert facts["domain"] == "sevenkingdoms.local"
    assert facts["forest_root"] == "sevenkingdoms.local"
    assert facts["functional_level"] == "2016 or later"
    assert facts["dcs"] == ["kingslanding.sevenkingdoms.local"]
    assert "DC=sevenkingdoms,DC=local" in facts["naming_contexts"]
    assert "accounts" not in facts  # rootDSE alone yields no accounts


def test_ldap_search_accounts_and_uac_flags():
    facts = identity.extract_from_ldap(
        {"ldap-rootdse": ROOTDSE, "ldap-search": LDAP_SEARCH})
    by_name = {a["username"]: a for a in facts["accounts"]}
    assert set(by_name) == {"jon.snow", "brandon.stark", "olduser"}
    assert by_name["jon.snow"]["flags"] == []
    assert by_name["brandon.stark"]["flags"] == ["asrep_roastable"]
    assert by_name["olduser"]["flags"] == ["disabled"]
    # Accounts inherit the rootDSE-identified domain.
    assert all(a["domain"] == "sevenkingdoms.local" for a in facts["accounts"])


def test_extract_returns_none_for_non_ad_ldap():
    # An LDAP service with no rootDSE and no searchable objects isn't AD identity.
    assert identity.extract_from_ldap({"ldap-rootdse": "", "ldap-search": ""}) is None
    assert identity.extract_from_ldap({}) is None


def test_build_identity_merges_dcs_and_accounts_across_hosts():
    # Two DCs of the same domain; brandon.stark seen by both (dedup + merge sources).
    obs = [
        {"checks": [{"check_id": "ldap_anon", "identity": {
            "domain": "sevenkingdoms.local", "forest_root": "sevenkingdoms.local",
            "functional_level": "2016 or later",
            "dcs": ["kingslanding.sevenkingdoms.local"], "naming_contexts": [],
            "accounts": [{"username": "brandon.stark", "rid": None,
                          "flags": ["asrep_roastable"], "domain": "sevenkingdoms.local"}]}}]},
        {"checks": [{"check_id": "ldap_anon", "identity": {
            "domain": "sevenkingdoms.local", "dcs": ["winterfell.north.sevenkingdoms.local"],
            "naming_contexts": [],
            "accounts": [{"username": "brandon.stark", "rid": "1114", "flags": [],
                          "domain": "sevenkingdoms.local"}]}}]},
    ]
    model = identity.build_identity(obs)
    assert len(model["domains"]) == 1
    dom = model["domains"][0]
    assert dom["domain"] == "sevenkingdoms.local"
    assert set(dom["dcs"]) == {"kingslanding.sevenkingdoms.local",
                               "winterfell.north.sevenkingdoms.local"}
    assert len(model["accounts"]) == 1
    acc = model["accounts"][0]
    assert acc["username"] == "brandon.stark"
    assert acc["rid"] == "1114"                       # the non-null RID wins
    assert acc["flags"] == ["asrep_roastable"]        # merged from the first source


def test_build_identity_empty_when_no_ad():
    assert identity.build_identity([{"checks": []}, {}]) == {}


# Real rdp-ntlm-info / ms-sql-ntlm-info output shape from GOAD-Light (castelblack).
NTLM_RDP = """rdp-ntlm-info:
  Target_Name: NORTH
  NetBIOS_Domain_Name: NORTH
  NetBIOS_Computer_Name: CASTELBLACK
  DNS_Domain_Name: north.sevenkingdoms.local
  DNS_Computer_Name: castelblack.north.sevenkingdoms.local
  DNS_Tree_Name: sevenkingdoms.local
  Product_Version: 10.0.17763
  System_Time: 2026-12-09T20:47:00+00:00
"""


def test_extract_from_ntlm_real_output():
    facts = identity.extract_from_ntlm({"rdp-ntlm-info": NTLM_RDP})
    assert facts["domain"] == "north.sevenkingdoms.local"
    assert facts["forest_root"] == "sevenkingdoms.local"
    comp = facts["computers"][0]
    assert comp["fqdn"] == "castelblack.north.sevenkingdoms.local"
    assert comp["netbios"] == "CASTELBLACK"
    assert comp["os"] == "Windows build 10.0.17763"


def test_extract_from_ntlm_none_when_absent():
    assert identity.extract_from_ntlm({"rdp-ntlm-info": "ERROR: not windows"}) is None


def test_build_identity_includes_computers_and_child_domain():
    # An LDAP scan of the parent + NTLM from a child-domain member host: the model
    # should show BOTH domains and the Windows host inventory.
    obs = [
        {"checks": [{"check_id": "ldap_anon", "identity": {
            "domain": "sevenkingdoms.local", "forest_root": "sevenkingdoms.local",
            "dcs": ["kingslanding.sevenkingdoms.local"], "naming_contexts": []}}]},
        {"checks": [{"check_id": "rdp_ntlm_info",
                     "identity": identity.extract_from_ntlm({"x": NTLM_RDP})}]},
    ]
    model = identity.build_identity(obs)
    doms = {d["domain"] for d in model["domains"]}
    assert doms == {"sevenkingdoms.local", "north.sevenkingdoms.local"}
    assert len(model["computers"]) == 1
    assert model["computers"][0]["netbios"] == "CASTELBLACK"
    assert model["computers"][0]["sources"] == ["rdp_ntlm_info"]


def test_build_identity_collapses_domain_spellings():
    # Same domain reported three ways (NetBIOS NORTH, lowercase, FQDN) plus the
    # distinct parent domain. krbtgt must collapse to one per *real* domain (2), not 4.
    obs = [{"checks": [
        {"check_id": "enum4linux",
         "identity": {"domain": "NORTH",
                      "accounts": [{"username": "krbtgt", "flags": ["disabled"]}]}},
        {"check_id": "netexec_smb",
         "identity": {"domain": "north",
                      "accounts": [{"username": "robb.stark"}]}},
        {"check_id": "ldap",
         "identity": {"domain": "north.sevenkingdoms.local",
                      "accounts": [{"username": "krbtgt"}, {"username": "robb.stark"}]}},
        {"check_id": "kerb",
         "identity": {"domain": "sevenkingdoms.local",
                      "accounts": [{"username": "krbtgt"}]}},
    ]}]
    model = identity.build_identity(obs)
    doms = {a["domain"] for a in model["accounts"]}
    assert doms == {"north.sevenkingdoms.local", "sevenkingdoms.local"}
    krbtgt = [a for a in model["accounts"] if a["username"] == "krbtgt"]
    assert len(krbtgt) == 2                              # one per real domain, not 3
    robb = [a for a in model["accounts"] if a["username"] == "robb.stark"]
    assert len(robb) == 1                                # NORTH + FQDN spellings merged
    north_krbtgt = next(a for a in krbtgt
                        if a["domain"] == "north.sevenkingdoms.local")
    assert "disabled" in north_krbtgt["flags"]           # flag kept through the merge


def test_uac_flags_delegation_and_risky():
    from icepick.identity import _uac_flags
    assert "unconstrained_delegation" in _uac_flags(0x80000)
    assert "constrained_delegation" in _uac_flags(0x1000000)
    assert _uac_flags(0x0020) == ["passwd_notreqd"]
    assert _uac_flags(0x0002) == ["disabled"]
    assert _uac_flags(0x10200) == []    # normal account, password-never-expires: not flagged
