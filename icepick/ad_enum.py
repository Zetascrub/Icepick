"""Authenticated Active Directory enumeration via rpcclient (SAMR), read-only.

Uses an operator-supplied credential to list domain users and groups and resolve
the members of privileged groups, flagging those members with an "admin" flag in
the identity model. The password is passed to rpcclient through the PASSWD
environment variable (see credentials.run_tool), never on the command line, so it
never reaches the stored argv/evidence. No writes, no spraying - one known cred.
"""
from __future__ import annotations

import base64
import datetime
import re
import shutil
import subprocess

from icepick import secdesc
from icepick.credentials import Credential, run_tool
from icepick.identity import _uac_flags

# Groups whose members are effectively domain/host administrators.
_PRIV_GROUPS = {"domain admins", "enterprise admins", "administrators",
                "schema admins", "account operators", "backup operators"}

_USER_RE = re.compile(r"user:\[([^\]]+)\]\s+rid:\[(0x[0-9a-fA-F]+)\]")
_GROUP_RE = re.compile(r"group:\[([^\]]+)\]\s+rid:\[(0x[0-9a-fA-F]+)\]")
_MEM_RE = re.compile(r"rid:\[(0x[0-9a-fA-F]+)\]")
_DOM_RE = re.compile(r"Domain Name:\s*(\S+)")
_AUTH_FAIL = ("NT_STATUS_LOGON_FAILURE", "NT_STATUS_ACCESS_DENIED",
              "NT_STATUS_ACCOUNT_LOCKED_OUT", "NT_STATUS_PASSWORD_EXPIRED")


def _rpc(host: str, cred: Credential, command: str, timeout: int = 25) -> tuple[str, str]:
    """Run one rpcclient command. Returns (output, status) where status is
    ok | auth_failed | error. The secret goes via PASSWD, never argv."""
    argv = ["rpcclient", "-U", cred.principal, f"//{host}", "-c", command]
    try:
        p = run_tool(argv, cred.secret, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return "", "error"
    out = (p.stdout or "") + (p.stderr or "")
    if any(f in out for f in _AUTH_FAIL):
        return out, "auth_failed"
    return out, "ok" if p.returncode == 0 else "error"


def available() -> bool:
    return shutil.which("rpcclient") is not None


def enumerate_domain(host: str, cred: Credential) -> dict | None:
    """Enumerate domain users/groups and privileged-group membership over SAMR.

    Returns an identity-facts dict (domain, accounts with an "admin" flag on
    privileged members, group names), or None if auth failed / nothing returned.
    """
    out, st = _rpc(host, cred, "enumdomusers")
    if st != "ok":
        return None
    users = _USER_RE.findall(out)                     # [(name, rid), ...]
    if not users:
        return None
    groups = _GROUP_RE.findall(_rpc(host, cred, "enumdomgroups")[0])
    admin_rids: set[str] = set()
    for gname, grid in groups:
        if gname.lower() in _PRIV_GROUPS:
            admin_rids |= set(_MEM_RE.findall(_rpc(host, cred, f"querygroupmem {grid}")[0]))
    # Label accounts with the *target's* own domain (lsaquery), not the operator's
    # credential domain - otherwise a cred used against a DC in another domain (e.g.
    # a parent/child trust) mis-tags that DC's accounts and their RIDs collide with
    # the cred domain's. Returns NetBIOS (e.g. "SEVENKINGDOMS"); identity
    # normalisation maps it to the DNS FQDN seen elsewhere. Falls back to the cred.
    m = _DOM_RE.search(_rpc(host, cred, "lsaquery")[0])
    domain = (m.group(1) if m else cred.domain) or ""
    accounts = [{"username": name, "rid": rid, "domain": domain,
                 "flags": ["admin"] if rid.lower() in {r.lower() for r in admin_rids}
                          else []}
                for name, rid in users]
    return {"domain": domain, "naming_contexts": [], "accounts": accounts,
            "groups": [g for g, _ in groups]}


# --- Credentialed LDAP secret sweep -----------------------------------------
# Plaintext password attributes and LAPS are secrets outright; description/info
# are only flagged when they carry a password-like token (keyword + a value with a
# digit/symbol), so default AD descriptions ("User cannot change password", "All
# domain users") do not false-positive.
_SECRET_ATTRS = ("userpassword", "unixuserpassword", "ms-mcs-admpwd", "mslaps-password")
_SECRET_RE = re.compile(
    r"\b(?:pass(?:word)?|pwd|creds?|secret)\b\s*[:=]?\s*(\S*[\d!@#$%^&*]\S*)", re.I)


def ldapsearch_available() -> bool:
    return shutil.which("ldapsearch") is not None


def _dns_from_basedn(basedn: str) -> str:
    return ".".join(m.group(1) for m in re.finditer(r"DC=([^,]+)", basedn, re.I))


def _rootdse_value(host: str, attr: str, timeout: int = 15) -> str:
    """Read one rootDSE attribute anonymously (e.g. defaultNamingContext,
    configurationNamingContext)."""
    out, _ = _ldapsearch(host, None, "", "", "(objectclass=*)", [attr],
                         scope="base", timeout=timeout)
    m = re.search(rf"(?mi)^{re.escape(attr)}:\s*(.+?)\s*$", out)
    return m.group(1).strip() if m else ""


def _basedn(host: str, timeout: int = 15) -> str:
    """The domain's base DN from the anonymous rootDSE (defaultNamingContext)."""
    return _rootdse_value(host, "defaultNamingContext", timeout)


def _ldapsearch(host: str, bind_dn: str | None, secret: str, base: str, filt: str,
                attrs: list[str], *, scope: str | None = None,
                timeout: int = 30) -> tuple[str, int]:
    """One ldapsearch. The bind password is fed via `-y /dev/stdin`, never argv, so
    it never reaches stored evidence. Returns (stdout, returncode)."""
    argv = ["ldapsearch", "-x", "-LLL", "-o", "ldif-wrap=no", "-H", f"ldap://{host}"]
    if scope:
        argv += ["-s", scope]
    if bind_dn:
        argv += ["-D", bind_dn, "-y", "/dev/stdin"]
    argv += ["-b", base, filt, *attrs]
    try:
        p = run_tool(argv, "", timeout=timeout, input_text=(secret if bind_dn else None))
    except (OSError, subprocess.TimeoutExpired):
        return "", 1
    return (p.stdout or ""), p.returncode


def _parse_ldif(text: str) -> list[dict]:
    """LDIF (ldif-wrap=no) -> list of {attr(lowercased): [values]}; decodes base64
    (`attr:: ...`) values."""
    entries: list[dict] = []
    cur: dict = {}
    for line in text.splitlines():
        if not line.strip():
            if cur:
                entries.append(cur)
                cur = {}
            continue
        if line.startswith(("#", "dn:")) or ":" not in line:
            continue
        attr, _, val = line.partition(":")
        attr, val = attr.strip().lower(), val.lstrip()
        if val.startswith(":"):                        # base64-encoded value
            try:
                val = base64.b64decode(val[1:].strip()).decode("utf-8", "replace")
            except ValueError:
                val = ""
        cur.setdefault(attr, []).append(val)
    if cur:
        entries.append(cur)
    return entries


def ldap_secrets(host: str, cred: Credential, timeout: int = 30) -> list[dict]:
    """Authenticated LDAP sweep for credentials stashed in directory attributes:
    plaintext userPassword/LAPS, and description/info carrying a password-like value.
    Read-only. Returns [{username, attribute, value}] - the caller loots the values;
    they are never logged or written to evidence."""
    basedn = _basedn(host)
    dns = _dns_from_basedn(basedn)
    if not dns:
        return []
    # shortcut: bind UPN uses the target DC's own DNS domain, correct when the
    # credential belongs to that domain (the normal case); a cross-domain cred
    # fails the bind and returns []. Upgrade to cred-domain UPN resolution if
    # multi-domain forests become a routine target.
    filt = ("(|(description=*)(info=*)(userPassword=*)(unixUserPassword=*)"
            "(ms-Mcs-AdmPwd=*)(msLAPS-Password=*))")
    attrs = ["sAMAccountName", "cn", "description", "info", "userPassword",
             "unixUserPassword", "ms-Mcs-AdmPwd", "msLAPS-Password"]
    out, _ = _ldapsearch(host, f"{cred.username}@{dns}", cred.secret, basedn,
                        filt, attrs, timeout=timeout)
    found: list[dict] = []
    for e in _parse_ldif(out):
        name = (e.get("samaccountname") or e.get("cn") or ["?"])[0]
        for attr in _SECRET_ATTRS:
            found += [{"username": name, "attribute": attr, "value": v}
                      for v in e.get(attr, []) if v]
        for attr in ("description", "info"):
            found += [{"username": name, "attribute": attr, "value": v}
                      for v in e.get(attr, []) if _SECRET_RE.search(v)]
    return found


# --- AD attack-surface enumeration (delegation + risky account flags) --------
# All read-only LDAP reads. Delegation (unconstrained/constrained/RBCD) and risky
# directory settings (password-not-required, never-expires, protected adminCount,
# SID history, shadow-credential key links) are classic AD privilege-escalation
# paths; we only report them, never abuse them.
_AS_ATTRS = ["sAMAccountName", "userAccountControl", "msDS-AllowedToDelegateTo",
             "msDS-AllowedToActOnBehalfOfOtherIdentity", "adminCount", "sIDHistory",
             "msDS-KeyCredentialLink", "servicePrincipalName"]


def attack_surface(host: str, cred: Credential, timeout: int = 30) -> dict | None:
    """Authenticated LDAP read of delegation + risky-account attributes over every
    user and computer object. Returns identity facts
    {domain, accounts:[{username, domain, flags}]} for accounts carrying at least one
    attack-path flag, or None. Read-only; no secret is ever touched."""
    basedn = _basedn(host)
    dns = _dns_from_basedn(basedn)
    if not dns:
        return None
    out, _ = _ldapsearch(host, f"{cred.username}@{dns}", cred.secret, basedn,
                         "(objectClass=user)", _AS_ATTRS, timeout=timeout)
    accounts: list[dict] = []
    for e in _parse_ldif(out):
        name = (e.get("samaccountname") or [""])[0]
        if not name:
            continue
        flags: list[str] = []
        uac = (e.get("useraccountcontrol") or ["0"])[0]
        if uac.isdigit():
            flags += _uac_flags(int(uac))
        if e.get("msds-allowedtodelegateto"):
            flags.append("constrained_delegation")
        if e.get("msds-allowedtoactonbehalfofotheridentity"):
            flags.append("rbcd")
        if "1" in e.get("admincount", []):
            flags.append("admincount")
        if e.get("sidhistory"):
            flags.append("sid_history")
        if e.get("msds-keycredentiallink"):
            flags.append("shadow_credentials")
        # A *user* (not a computer account, which always has host SPNs) carrying an SPN
        # can be Kerberoasted - its service ticket is requestable and crackable offline.
        # krbtgt owns an SPN too but is not roastable; a disabled account yields no ticket.
        disabled = uac.isdigit() and int(uac) & 0x0002
        if (e.get("serviceprincipalname") and not name.endswith("$")
                and name.lower() != "krbtgt" and not disabled):
            flags.append("kerberoastable")
        # Keep only attack-path flags here; "disabled" alone is not noteworthy.
        flags = [f for f in sorted(set(flags)) if f != "disabled"]
        if flags:
            accounts.append({"username": name, "domain": dns, "flags": flags})
    if not accounts:
        return None
    return {"domain": dns, "naming_contexts": [], "accounts": accounts}


# --- Who are we? classify the authenticating account itself ------------------
# Groups whose direct membership makes the account effectively privileged.
_DA_GROUPS = {"domain admins", "enterprise admins", "schema admins"}
_PRIV_WHOAMI_GROUPS = _DA_GROUPS | {
    "administrators", "account operators", "backup operators", "server operators",
    "print operators", "dnsadmins", "cert publishers", "group policy creator owners"}
_WHOAMI_ATTRS = ["sAMAccountName", "userAccountControl", "memberOf", "adminCount",
                 "servicePrincipalName", "objectClass"]


def whoami(host: str, cred: Credential, timeout: int = 30) -> dict | None:
    """Classify the authenticating account itself from its own directory object:
    {username, domain, type (user/service/computer/gmsa), privilege (standard/
    privileged/domain_admin), groups, flags}. None if it can't be read (e.g. the
    credential's domain is not this DC's - a cross-domain bind fails).

    shortcut: only direct memberOf is read, not nested or primary-group membership,
    so privilege can be under-reported; upgrade with a recursive/tokenGroups lookup."""
    basedn = _basedn(host)
    dns = _dns_from_basedn(basedn)
    if not dns:
        return None
    sam = cred.username.split("\\")[-1].split("@")[0]
    out, _ = _ldapsearch(host, f"{cred.username}@{dns}", cred.secret, basedn,
                         f"(sAMAccountName={sam})", _WHOAMI_ATTRS, timeout=timeout)
    entries = _parse_ldif(out)
    if not entries:
        return None
    e = entries[0]
    name = (e.get("samaccountname") or [sam])[0]
    classes = {c.lower() for c in e.get("objectclass", [])}
    groups = sorted({g.split(",", 1)[0].split("=", 1)[-1] for g in e.get("memberof", [])})
    low_groups = {g.lower() for g in groups}
    uac = (e.get("useraccountcontrol") or ["0"])[0]
    flags = _uac_flags(int(uac)) if uac.isdigit() else []
    has_spn = bool(e.get("serviceprincipalname"))
    if has_spn and not name.endswith("$"):
        flags.append("kerberoastable")
    if name.endswith("$") or "computer" in classes:
        acct_type = "computer"
    elif "msds-groupmanagedserviceaccount" in classes:
        acct_type = "gmsa"
    elif has_spn:
        acct_type = "service"
    else:
        acct_type = "user"
    is_da = bool(low_groups & _DA_GROUPS)
    is_priv = is_da or bool(low_groups & _PRIV_WHOAMI_GROUPS) or "1" in e.get("admincount", [])
    privilege = "domain_admin" if is_da else ("privileged" if is_priv else "standard")
    return {"username": name, "domain": dns, "type": acct_type, "privilege": privilege,
            "groups": groups, "flags": sorted(f for f in set(flags) if f != "disabled")}


# --- Domain-wide AD hygiene checks -------------------------------------------
_FILETIME_EPOCH = 11644473600        # seconds between 1601-01-01 and 1970-01-01


def _filetime_age_days(ft: str) -> int | None:
    """Age in whole days of an AD FILETIME string (100ns ticks since 1601), or None."""
    try:
        n = int(ft)
    except (TypeError, ValueError):
        return None
    if n <= 0:
        return None
    unix = n / 1e7 - _FILETIME_EPOCH
    now = datetime.datetime.now(datetime.timezone.utc).timestamp()
    return int((now - unix) / 86400)


# trustDirection / trustAttributes decode (MS-ADTS 6.1.6.7).
_TRUST_DIR = {"0": "disabled", "1": "inbound", "2": "outbound", "3": "bidirectional"}
_TRUST_ATTR_WITHIN_FOREST = 0x20     # intra-forest (parent/child)
_TRUST_ATTR_FOREST_TRANSITIVE = 0x08  # cross-forest trust


def domain_trusts(host: str, cred: Credential, timeout: int = 30) -> list[dict]:
    """Trusted-domain objects (parent/child, external, forest) via authenticated
    LDAP - read-only. Maps the trust topology an attacker pivots across; a tool
    that enumerates each domain in isolation misses it. Returns
    [{partner, direction, kind, transitive}]."""
    basedn = _basedn(host, timeout)
    if not basedn:
        return []
    dns = _dns_from_basedn(basedn)
    out, _ = _ldapsearch(
        host, f"{cred.username}@{dns}", cred.secret, basedn,
        "(objectClass=trustedDomain)",
        ["trustPartner", "trustDirection", "trustAttributes"], timeout=timeout)
    trusts: list[dict] = []
    for e in _parse_ldif(out):
        partner = (e.get("trustpartner") or [""])[0].strip()
        if not partner:
            continue
        try:
            attr = int((e.get("trustattributes") or ["0"])[0] or 0)
        except ValueError:
            attr = 0
        kind = ("forest" if attr & _TRUST_ATTR_FOREST_TRANSITIVE else
                "intra-forest" if attr & _TRUST_ATTR_WITHIN_FOREST else "external")
        trusts.append({
            "partner": partner,
            "direction": _TRUST_DIR.get((e.get("trustdirection") or ["0"])[0], "unknown"),
            "kind": kind,
            "transitive": bool(attr & (_TRUST_ATTR_WITHIN_FOREST
                                       | _TRUST_ATTR_FOREST_TRANSITIVE))})
    return trusts


def domain_checks(host: str, cred: Credential, *, krbtgt_max_days: int = 180,
                  timeout: int = 30) -> list[dict]:
    """Read-only domain-wide AD hygiene checks over authenticated LDAP: machine-account
    quota, krbtgt password age, and duplicate SPNs. Returns a list of
    {check_id, title, detail, output} ready for the engine to record as findings."""
    basedn = _basedn(host)
    dns = _dns_from_basedn(basedn)
    if not dns:
        return []
    bind = f"{cred.username}@{dns}"
    out: list[dict] = []

    dom_ldif, _ = _ldapsearch(host, bind, cred.secret, basedn, "(objectClass=domain)",
                              ["ms-DS-MachineAccountQuota", "minPwdLength",
                               "lockoutThreshold", "pwdProperties"], scope="base",
                              timeout=timeout)
    for e in _parse_ldif(dom_ldif):
        v = (e.get("ms-ds-machineaccountquota") or ["0"])[0]
        if v.isdigit() and int(v) > 0:
            out.append({"check_id": "ad_machine_account_quota",
                        "title": f"Machine account quota is {v} (default, abusable)",
                        "detail": [f"ms-DS-MachineAccountQuota = {v}"],
                        "output": f"Any authenticated user can join up to {v} computer "
                                  "account(s), enabling RBCD and noPac-style attacks."})
        weak = []
        if "minpwdlength" in e and _int(e.get("minpwdlength")) < 8:
            weak.append(f"minimum password length is {_int(e.get('minpwdlength'))}")
        if "lockoutthreshold" in e and _int(e.get("lockoutthreshold")) == 0:
            weak.append("no account lockout (lockoutThreshold = 0)")
        # pwdProperties bit 0x1 = DOMAIN_PASSWORD_COMPLEX
        if "pwdproperties" in e and not (_int(e.get("pwdproperties")) & 0x1):
            weak.append("password complexity disabled")
        if weak:
            out.append({"check_id": "ad_weak_password_policy",
                        "title": f"Weak domain password policy: {len(weak)} issue(s)",
                        "detail": weak,
                        "output": "; ".join(weak)})

    krb_ldif, _ = _ldapsearch(host, bind, cred.secret, basedn, "(sAMAccountName=krbtgt)",
                              ["pwdLastSet"], timeout=timeout)
    for e in _parse_ldif(krb_ldif):
        age = _filetime_age_days((e.get("pwdlastset") or ["0"])[0])
        if age is not None and age > krbtgt_max_days:
            out.append({"check_id": "ad_krbtgt_stale",
                        "title": f"krbtgt password is {age} days old",
                        "detail": [f"krbtgt pwdLastSet age = {age} days"],
                        "output": f"krbtgt was last rotated {age} days ago; a stale krbtgt "
                                  "widens the validity window of forged golden tickets."})

    spn_ldif, _ = _ldapsearch(host, bind, cred.secret, basedn, "(servicePrincipalName=*)",
                              ["sAMAccountName", "servicePrincipalName"], timeout=timeout)
    owners: dict[str, set[str]] = {}
    for e in _parse_ldif(spn_ldif):
        name = (e.get("samaccountname") or ["?"])[0]
        for spn in e.get("serviceprincipalname", []):
            owners.setdefault(spn.lower(), set()).add(name)
    dups = {s: sorted(o) for s, o in owners.items() if len(o) > 1}
    if dups:
        out.append({"check_id": "ad_duplicate_spn",
                    "title": f"Duplicate SPN(s) registered on multiple accounts: {len(dups)}",
                    "detail": [f"{s} -> {', '.join(o)}" for s, o in sorted(dups.items())],
                    "output": "; ".join(f"{s}: {', '.join(o)}"
                                        for s, o in list(sorted(dups.items()))[:10])})
    return out


# --- DCSync rights -----------------------------------------------------------
# Who, outside the default admin tiers, is granted the replication extended rights on
# the domain head (DS-Replication-Get-Changes + ...-All = DCSync, i.e. "dump every
# hash"). We read the domain object's nTSecurityDescriptor and parse its DACL.
_GETCHANGES = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
_GETCHANGES_ALL = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
# Principals that hold DCSync by design - not findings.
_DEFAULT_DCSYNC_RIDS = {512, 516, 518, 519}      # Domain Admins, DCs, Schema/Enterprise Admins
# System, Enterprise DCs, Principal Self, BUILTIN\Administrators
_DEFAULT_DCSYNC_SIDS = {"S-1-5-18", "S-1-5-9", "S-1-5-10", "S-1-5-32-544"}


def _binary_attr(ldif_text: str, attr: str) -> list[bytes]:
    """Raw bytes of each `attr:: <base64>` value (ldapsearch runs with ldif-wrap=no, so
    one value per line). _parse_ldif is lossy for binary, so SD blobs come through here."""
    low = attr.lower()
    out = []
    for line in ldif_text.splitlines():
        name, _, val = line.partition(":")
        if name.strip().lower() == low and val.startswith(":"):
            try:
                out.append(base64.b64decode(val[1:].strip()))
            except (ValueError, TypeError):
                pass
    return out


def _sid_to_filter(sid: str) -> str:
    """SID string -> escaped-binary form for an (objectSid=...) LDAP filter."""
    p = sid.split("-")
    rev, auth, subs = int(p[1]), int(p[2]), [int(x) for x in p[3:]]
    b = bytes([rev, len(subs)]) + auth.to_bytes(6, "big") \
        + b"".join(s.to_bytes(4, "little") for s in subs)
    return "".join(f"\\{x:02x}" for x in b)


def _is_default_dcsync(sid: str) -> bool:
    if sid in _DEFAULT_DCSYNC_SIDS:
        return True
    try:
        return int(sid.rsplit("-", 1)[1]) in _DEFAULT_DCSYNC_RIDS
    except (ValueError, IndexError):
        return False


def _resolve_sid(host: str, bind: str, secret: str, basedn: str, sid: str, timeout: int) -> str:
    """Best-effort SID -> sAMAccountName; returns the SID unchanged if it can't resolve."""
    out, _ = _ldapsearch(host, bind, secret, basedn, f"(objectSid={_sid_to_filter(sid)})",
                         ["sAMAccountName"], timeout=timeout)
    for e in _parse_ldif(out):
        if e.get("samaccountname"):
            return e["samaccountname"][0]
    return sid


def dcsync_rights(host: str, cred: Credential, timeout: int = 30) -> list[dict] | None:
    """Non-default principals granted DCSync on the domain head, as
    [{sid, name}]. None if the SD can't be read; [] if only default admins hold it."""
    basedn = _basedn(host)
    dns = _dns_from_basedn(basedn)
    if not dns:
        return None
    bind = f"{cred.username}@{dns}"
    out, _ = _ldapsearch(host, bind, cred.secret, basedn, "(objectClass=*)",
                         ["nTSecurityDescriptor"], scope="base", timeout=timeout)
    blobs = _binary_attr(out, "nTSecurityDescriptor")
    if not blobs:
        return None
    sd = secdesc.parse_descriptor(blobs[0])
    if not sd:
        return None
    gc = {a["trustee"] for a in sd["aces"] if secdesc.grants_extended_right(a, _GETCHANGES)}
    gca = {a["trustee"] for a in sd["aces"] if secdesc.grants_extended_right(a, _GETCHANGES_ALL)}
    flagged = sorted(s for s in (gc & gca) if not _is_default_dcsync(s))
    return [{"sid": s, "name": _resolve_sid(host, bind, cred.secret, basedn, s, timeout)}
            for s in flagged]


# --- gMSA password readers ---------------------------------------------------
# Group Managed Service Accounts and the principals allowed to retrieve their managed
# password (msDS-GroupMSAMembership is itself a security descriptor). Controlling a
# reader yields that service account's credentials - a lateral/escalation path.
def gmsa_readers(host: str, cred: Credential, timeout: int = 30) -> list[dict] | None:
    """[{gmsa, readers:[name,...]}] for each gMSA. None if the query failed; [] if the
    domain has no gMSAs."""
    basedn = _basedn(host)
    dns = _dns_from_basedn(basedn)
    if not dns:
        return None
    bind = f"{cred.username}@{dns}"
    out, rc = _ldapsearch(host, bind, cred.secret, basedn,
                          "(objectClass=msDS-GroupManagedServiceAccount)",
                          ["sAMAccountName", "msDS-GroupMSAMembership"], timeout=timeout)
    result = []
    for block in out.split("\n\n"):
        name, blob = None, None
        for line in block.splitlines():
            key, _, v = line.partition(":")
            key = key.strip().lower()
            if key == "samaccountname" and not v.startswith(":"):
                name = v.strip()
            elif key == "msds-groupmsamembership" and v.startswith(":"):
                try:
                    blob = base64.b64decode(v[1:].strip())
                except (ValueError, TypeError):
                    blob = None
        if not name:
            continue
        sd = secdesc.parse_descriptor(blob) if blob else None
        readers = [_resolve_sid(host, bind, cred.secret, basedn, s, timeout)
                   for s in secdesc.allow_trustees(sd)] if sd else []
        result.append({"gmsa": name, "readers": readers})
    if not result and rc != 0:
        return None
    return result


# --- AD Certificate Services (ADCS) enumeration ------------------------------
# Native LDAP read of the Configuration NC: the CAs and certificate templates, with an
# ESC1/ESC2 heuristic from the template's own attributes, filtered by who can actually
# enroll (the template's nTSecurityDescriptor DACL). Still leads to confirm with certipy
# for the full ESC matrix; read-only, no certs are requested.
_NAME_FLAG_SUPPLIES_SUBJECT = 0x00000001   # msPKI-Certificate-Name-Flag
_ENROLL_PEND_ALL_REQUESTS = 0x00000002     # msPKI-Enrollment-Flag (manager approval)
_ANY_PURPOSE_EKU = "2.5.29.37.0"
_AUTH_EKUS = {"1.3.6.1.5.5.7.3.2",         # client authentication
              "1.3.6.1.4.1.311.20.2.2",    # smartcard logon
              "1.3.6.1.5.2.3.4",           # PKINIT client authentication
              _ANY_PURPOSE_EKU}


_ENROLL = "0e10c968-78fb-11d2-90d4-00c04f79dc55"       # Certificate-Enrollment extended right
_AUTOENROLL = "a05b8cc2-17bc-4802-a710-e7c15ab866a2"   # Certificate-AutoEnrollment
# Broad principals; enroll granted to any of these = low-privilege-enrollable.
_BROAD_ENROLL_SIDS = {"S-1-1-0", "S-1-5-11", "S-1-5-32-545"}  # Everyone, Auth Users, BUILTIN\Users
_BROAD_ENROLL_RIDS = {513, 515}                              # Domain Users, Domain Computers


def _int(vals: list[str]) -> int:
    try:
        return int((vals or ["0"])[0])
    except (TypeError, ValueError):
        return 0


def _sd_by_cn(ldif_text: str) -> dict[str, bytes]:
    """Map each entry's lowercased cn to its raw nTSecurityDescriptor bytes (binary, so
    read per LDIF block rather than via the lossy _parse_ldif)."""
    out: dict[str, bytes] = {}
    for block in ldif_text.split("\n\n"):
        cn, blob = None, None
        for line in block.splitlines():
            key, _, v = line.partition(":")
            key = key.strip().lower()
            if key == "cn" and not v.startswith(":"):
                cn = v.strip().lower()
            elif key == "ntsecuritydescriptor" and v.startswith(":"):
                try:
                    blob = base64.b64decode(v[1:].strip())
                except (ValueError, TypeError):
                    blob = None
        if cn and blob:
            out[cn] = blob
    return out


def _enroll_low_priv(blob: bytes) -> bool | None:
    """True if a broad principal is granted Enroll/AutoEnroll on this template, False if
    only non-broad principals are, None if the SD can't be parsed."""
    sd = secdesc.parse_descriptor(blob)
    if not sd:
        return None
    for a in sd["aces"]:
        if not (secdesc.grants_extended_right(a, _ENROLL)
                or secdesc.grants_extended_right(a, _AUTOENROLL)):
            continue
        t = a["trustee"]
        if t in _BROAD_ENROLL_SIDS:
            return True
        try:
            if int(t.rsplit("-", 1)[1]) in _BROAD_ENROLL_RIDS:
                return True
        except (ValueError, IndexError):
            pass
    return False


def adcs_enum(host: str, cred: Credential, timeout: int = 30) -> dict | None:
    """Native authenticated LDAP enumeration of AD Certificate Services: the CAs and
    certificate templates in the Configuration NC, with an ESC1/ESC2 heuristic. Returns
    {present, dns, cas, templates, suspected:[{template, esc}]} or None if no AD CS."""
    config_nc = _rootdse_value(host, "configurationNamingContext")
    dns = _dns_from_basedn(_basedn(host))
    if not config_nc or not dns:
        return None
    bind = f"{cred.username}@{dns}"
    pks = f"CN=Public Key Services,CN=Services,{config_nc}"
    ca_ldif, _ = _ldapsearch(host, bind, cred.secret, f"CN=Enrollment Services,{pks}",
                             "(objectClass=pKIEnrollmentService)",
                             ["cn", "dNSHostName", "certificateTemplates"], timeout=timeout)
    cas: list[str] = []
    published: set[str] = set()                 # template cn's actually offered by a CA
    for e in _parse_ldif(ca_ldif):
        cas.append((e.get("cn") or ["?"])[0])
        published |= {t.lower() for t in e.get("certificatetemplates", [])}
    tpl_ldif, _ = _ldapsearch(
        host, bind, cred.secret, f"CN=Certificate Templates,{pks}",
        "(objectClass=pKICertificateTemplate)",
        ["cn", "displayName", "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag",
         "pKIExtendedKeyUsage", "msPKI-RA-Signature", "nTSecurityDescriptor"], timeout=timeout)
    sd_by_cn = _sd_by_cn(tpl_ldif)              # cn -> raw SD bytes (binary, parsed separately)
    templates: list[str] = []
    suspected: list[dict] = []
    for e in _parse_ldif(tpl_ldif):
        name = (e.get("displayname") or e.get("cn") or ["?"])[0]
        templates.append(name)
        cn = (e.get("cn") or [name])[0]
        # Only templates a CA actually publishes are enrollable; skip the rest (cuts the
        # default Root/SubCA/Router templates that match the config heuristic but which no
        # low-priv user can request). Fall back to all templates if no CA listed any.
        if published and cn.lower() not in published:
            continue
        supplies = bool(_int(e.get("mspki-certificate-name-flag"))
                        & _NAME_FLAG_SUPPLIES_SUBJECT)
        manager = bool(_int(e.get("mspki-enrollment-flag")) & _ENROLL_PEND_ALL_REQUESTS)
        no_ra = _int(e.get("mspki-ra-signature")) == 0
        ekus = set(e.get("pkiextendedkeyusage", []))
        can_auth = (not ekus) or bool(ekus & _AUTH_EKUS)
        esc = None
        if not manager and no_ra and supplies and can_auth:
            esc = "ESC1"
        elif not manager and no_ra and (_ANY_PURPOSE_EKU in ekus or not ekus):
            esc = "ESC2"
        if not esc:
            continue
        # The ESC config only matters if a non-admin can enroll. Drop templates whose DACL
        # grants enroll to admins only; keep it if a broad principal can, or if we could
        # not read the SD (unknown -> still a lead).
        blob = sd_by_cn.get(cn.lower())
        if blob and _enroll_low_priv(blob) is False:
            continue
        suspected.append({"template": name, "esc": esc})
    if not cas and not templates:
        return None
    return {"present": True, "dns": dns, "cas": cas, "templates": templates,
            "suspected": suspected}
