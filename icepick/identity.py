"""Identity as a first-class object (v0.7 "Breadth").

Turns the Active Directory evidence IcePick already collects into a consolidated
identity model: the domain/forest/DC facts and the discovered accounts, with
safe, userAccountControl-derived flags (disabled, AS-REP-roastable, unconstrained/
constrained delegation, passwd-not-required).

Two halves:
  * ``extract_from_ldap`` runs at *check* time, inside ``checks.run_check``, over
    the full NSE output (the stored excerpt is truncated, so parsing later would
    miss the rootDSE tail). It returns a compact facts dict attached to the check
    result - never the raw directory dump.
  * ``build_identity`` runs at *render* time, merging those per-check facts across
    every observation (each DC contributes its own rootDSE) into one model.

Pure data over the stored view - no network, no new tools - so it works wherever
LDAP/AD enumeration already ran. Kerberos and enum4linux feed the same model in
later slices; their harvesters only need to emit the same compact facts shape.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# userAccountControl bits we can derive safely from directory data (MS-ADTS).
_UAC_DISABLE = 0x0002          # ACCOUNTDISABLE
_UAC_PASSWD_NOTREQD = 0x0020   # PASSWD_NOTREQD (account may have a blank password)
_UAC_DONT_REQ_PREAUTH = 0x400000  # AS-REP roastable (no Kerberos pre-auth)
_UAC_TRUSTED_FOR_DELEGATION = 0x80000     # unconstrained delegation
_UAC_TRUSTED_TO_AUTH = 0x1000000          # constrained delegation w/ protocol transition

# domainFunctionality / forestFunctionality integer -> Windows level.
_FUNC_LEVEL = {
    "0": "2000", "1": "2003 interim", "2": "2003", "3": "2008",
    "4": "2008 R2", "5": "2012", "6": "2012 R2", "7": "2016 or later",
}


@dataclass
class Account:
    username: str
    domain: str = ""
    rid: str | None = None
    flags: list[str] = field(default_factory=list)   # e.g. ["disabled","asrep_roastable"]
    sources: list[str] = field(default_factory=list)  # check_ids that evidenced it

    @property
    def key(self) -> tuple[str, str]:
        return (self.domain.lower(), self.username.lower())

    def to_dict(self) -> dict:
        return {"username": self.username, "domain": self.domain, "rid": self.rid,
                "flags": sorted(set(self.flags)), "sources": sorted(set(self.sources))}


@dataclass
class DomainInfo:
    domain: str
    forest_root: str = ""
    functional_level: str = ""
    dcs: list[str] = field(default_factory=list)            # dnsHostName(s)
    naming_contexts: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"domain": self.domain, "forest_root": self.forest_root,
                "functional_level": self.functional_level,
                "dcs": sorted(set(self.dcs)),
                "naming_contexts": sorted(set(self.naming_contexts))}


def _dn_to_dns(dn: str) -> str:
    """'DC=sevenkingdoms,DC=local' -> 'sevenkingdoms.local' (empty if no DC= parts)."""
    parts = [m.group(1) for m in re.finditer(r"DC=([^,]+)", dn, re.I)]
    return ".".join(parts)


def _uac_flags(uac: int) -> list[str]:
    out = []
    if uac & _UAC_DISABLE:
        out.append("disabled")
    if uac & _UAC_DONT_REQ_PREAUTH:
        out.append("asrep_roastable")
    if uac & _UAC_TRUSTED_FOR_DELEGATION:
        out.append("unconstrained_delegation")
    if uac & _UAC_TRUSTED_TO_AUTH:
        out.append("constrained_delegation")
    if uac & _UAC_PASSWD_NOTREQD:
        out.append("passwd_notreqd")
    return out


def _rootdse_facts(text: str) -> dict:
    """Domain/forest/DC facts from an ldap-rootdse dump (key: value lines)."""
    vals: dict[str, list[str]] = {}
    for m in re.finditer(r"^\s*([A-Za-z]+):\s*(.+?)\s*$", text, re.M):
        vals.setdefault(m.group(1), []).append(m.group(2))

    def first(k: str) -> str:
        return vals.get(k, [""])[0]

    domain = _dn_to_dns(first("defaultNamingContext"))
    if not domain:
        # ldapServiceName is 'domain:dc$@REALM' - the part before ':' is the domain.
        domain = (first("ldapServiceName").split(":", 1)[0] or "").lower()
    facts: dict = {"domain": domain,
                   "forest_root": _dn_to_dns(first("rootDomainNamingContext")),
                   "functional_level": _FUNC_LEVEL.get(first("domainFunctionality"), ""),
                   "naming_contexts": list(vals.get("namingContexts", []))}
    dc = first("dnsHostName")
    if dc:
        facts["dcs"] = [dc]
    return facts


def _ldap_search_accounts(text: str) -> list[dict]:
    """Accounts from an ldap-search dump: one record per LDAP object (dn: block),
    keeping its sAMAccountName and decoding userAccountControl into flags."""
    accounts: list[dict] = []
    cur: dict = {}

    def flush():
        name = cur.get("name")
        if name:
            accounts.append({"username": name, "rid": None,
                             "flags": _uac_flags(cur.get("uac", 0))})

    for line in text.splitlines():
        s = line.strip()
        m = re.match(r"(?:dn):\s", s, re.I)
        if m:                                   # new object boundary
            flush()
            cur = {}
            continue
        ms = re.match(r"sAMAccountName:\s*(.+?)\s*$", s, re.I)
        if ms:
            cur["name"] = ms.group(1)
            continue
        mu = re.match(r"userAccountControl:\s*(\d+)", s, re.I)
        if mu:
            cur["uac"] = int(mu.group(1))
    flush()
    return accounts


def extract_from_ldap(outputs: dict[str, str]) -> dict | None:
    """Compact identity facts from an ``ldap_anon`` check's full NSE output
    (``{script_id: output}``). Returns None when nothing identity-bearing is
    present, so non-AD LDAP services don't carry an empty identity block."""
    rootdse = outputs.get("ldap-rootdse", "")
    search = outputs.get("ldap-search", "")
    facts = _rootdse_facts(rootdse) if rootdse else {"domain": "", "naming_contexts": []}
    accounts = _ldap_search_accounts(search) if search else []
    if accounts:
        dom = facts.get("domain", "")
        facts["accounts"] = [{**a, "domain": dom} for a in accounts]
    # Nothing worth recording: no domain identified and no accounts found.
    if not facts.get("domain") and not accounts and not facts.get("naming_contexts"):
        return None
    return facts


_NTLM_FIELD = re.compile(r"^\s*([A-Za-z_]+):\s*(.+?)\s*$", re.M)


def extract_from_ntlm(outputs: dict[str, str]) -> dict | None:
    """Compact identity facts from an ``*-ntlm-info`` NSE script (rdp/mssql/http/
    smb/…). The NTLM CHALLENGE leaks the AD domain, DNS domain, forest (tree)
    name, computer FQDN and OS build unauthenticated - even on NLA-hardened hosts.
    Returns a Windows-host record plus the domain/forest facts; None if absent."""
    kv: dict[str, str] = {}
    for m in _NTLM_FIELD.finditer("\n".join(outputs.values())):
        kv.setdefault(m.group(1), m.group(2))          # first occurrence wins
    domain = (kv.get("DNS_Domain_Name") or "").lower()
    fqdn = (kv.get("DNS_Computer_Name") or "").lower()
    netbios = kv.get("NetBIOS_Computer_Name") or ""
    if not domain and not fqdn and not netbios:
        return None
    ver = kv.get("Product_Version") or ""
    facts: dict = {"domain": domain, "naming_contexts": [],
                   "forest_root": (kv.get("DNS_Tree_Name") or "").lower()}
    facts["computers"] = [{"fqdn": fqdn, "netbios": netbios, "domain": domain,
                           "os": f"Windows build {ver}" if ver else ""}]
    return facts


def _merge_facts(domains: dict[str, DomainInfo], accounts: dict[tuple, Account],
                 computers: dict[str, dict], facts: dict, source: str) -> None:
    dom = facts.get("domain") or ""
    if dom or facts.get("naming_contexts"):
        di = domains.get(dom)
        if di is None:
            di = DomainInfo(domain=dom)
            domains[dom] = di
        di.forest_root = di.forest_root or facts.get("forest_root", "")
        di.functional_level = di.functional_level or facts.get("functional_level", "")
        di.dcs += facts.get("dcs", [])
        di.naming_contexts += facts.get("naming_contexts", [])
    for a in facts.get("accounts", []):
        acc = Account(username=a["username"], domain=a.get("domain", dom),
                      rid=a.get("rid"), flags=list(a.get("flags", [])), sources=[source])
        existing = accounts.get(acc.key)
        if existing is None:
            accounts[acc.key] = acc
        else:
            existing.flags += acc.flags
            existing.sources.append(source)
            existing.rid = existing.rid or acc.rid
    for c in facts.get("computers", []):
        ckey = (c.get("fqdn") or c.get("netbios") or "").lower()
        if not ckey:
            continue
        existing = computers.get(ckey)
        if existing is None:
            computers[ckey] = {"fqdn": c.get("fqdn", ""), "netbios": c.get("netbios", ""),
                               "domain": c.get("domain", ""), "os": c.get("os", ""),
                               "sources": [source]}
        else:
            existing["os"] = existing["os"] or c.get("os", "")
            existing["domain"] = existing["domain"] or c.get("domain", "")
            if source not in existing["sources"]:
                existing["sources"].append(source)


def _fqdn_for(domain: str, fqdns: set[str]) -> str:
    """Canonicalise a domain to its FQDN when one was observed: a NetBIOS/short name
    (e.g. NORTH) maps to the FQDN whose first label matches (north.sevenkingdoms.local).
    Dotted names and the parent domain (sevenkingdoms.local) are left as-is, so only
    different spellings of the *same* domain collapse, never distinct domains."""
    d = (domain or "").lower()
    if not d or "." in d:
        return d
    for f in fqdns:
        if f.split(".", 1)[0] == d:
            return f
    return d


def _normalize_accounts(accounts: dict[tuple, Account], fqdns: set[str]
                        ) -> dict[tuple, Account]:
    merged: dict[tuple, Account] = {}
    for acc in accounts.values():
        acc.domain = _fqdn_for(acc.domain, fqdns)
        m = merged.get(acc.key)
        if m is None:
            merged[acc.key] = acc
        else:                                    # same identity, different spelling
            m.flags += acc.flags
            m.sources += acc.sources
            m.rid = m.rid or acc.rid
    return merged


def _normalize_domains(domains: dict[str, DomainInfo], fqdns: set[str]
                       ) -> dict[str, DomainInfo]:
    merged: dict[str, DomainInfo] = {}
    for di in domains.values():
        di.domain = _fqdn_for(di.domain, fqdns)
        m = merged.get(di.domain)
        if m is None:
            merged[di.domain] = di
        else:
            m.forest_root = m.forest_root or di.forest_root
            m.functional_level = m.functional_level or di.functional_level
            m.dcs += di.dcs
            m.naming_contexts += di.naming_contexts
    return merged


def build_identity(observations: list[dict]) -> dict:
    """Consolidate per-check identity facts across all observations into one model.

    Each discovered account is unique per (domain, username) and each Windows host
    per FQDN/NetBIOS name; domain facts merge across the sources that reported them.
    Returns {} when no AD identity was seen, so the report only grows an Identity
    section when there is something to show.
    """
    domains: dict[str, DomainInfo] = {}
    accounts: dict[tuple, Account] = {}
    computers: dict[str, dict] = {}
    for obs in observations:
        for c in obs.get("checks", []):
            facts = c.get("identity")
            if isinstance(facts, dict):
                _merge_facts(domains, accounts, computers, facts, c.get("check_id", "?"))
    if not domains and not accounts and not computers:
        return {}
    # Collapse NetBIOS/short domain spellings into the matching FQDN so one domain
    # is not counted several ways (the NORTH / north / north.sevenkingdoms.local dupe).
    fqdns = {d.lower() for d in
             [*domains, *(a.domain for a in accounts.values())] if "." in (d or "")}
    accounts = _normalize_accounts(accounts, fqdns)
    domains = _normalize_domains(domains, fqdns)
    return {
        "domains": [domains[k].to_dict() for k in sorted(domains)],
        "accounts": [accounts[k].to_dict()
                     for k in sorted(accounts, key=lambda k: (k[0], k[1]))],
        "computers": [dict(computers[k], sources=sorted(set(computers[k]["sources"])))
                      for k in sorted(computers)],
    }
