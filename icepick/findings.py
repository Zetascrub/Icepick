"""Correlation and finding consolidation (design §4.3, §8 - Signal Noise).

Observations are evaluated against a small, transparent, hand-authored ruleset
(no CVE/vuln database, no third-party plugin content). Each rule match becomes a
Finding; matches that share a (rule, signature) consolidate across hosts into one
Finding listing every affected asset, while distinct rules/signatures stay
separate (design §4.3). Severity comes from the rule - these are exposure and
hygiene findings, never asserted CVEs.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from icepick import cve, webrecon

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
# Highest corroboration present wins when rolling observation verification up.
_VERIF_RANK = {"confirmed": 0, "inconclusive": 1, "suspected": 2, "not_verified": 3}

# --- service rules: service name -> (rule_id, category, severity, title, fix) ---
# Each service maps to its single most relevant rule to avoid near-duplicate
# findings; distinct problems still get distinct rules.
_SERVICE_RULES: dict[str, tuple] = {}


def _reg(services, rule_id, category, severity, title, fix):
    for s in services:
        _SERVICE_RULES[s] = (rule_id, category, severity, title, fix)


# cleartext / unencrypted
_reg(["telnet"], "cleartext.telnet", "cleartext", "high",
     "Cleartext remote login (telnet)",
     "Disable telnet; use SSH.")
_reg(["ftp"], "cleartext.ftp", "cleartext", "medium",
     "Cleartext file transfer (FTP)",
     "Use SFTP/FTPS; disable anonymous access.")
_reg(["http"], "cleartext.http", "cleartext", "low",
     "Cleartext web service (HTTP)",
     "Serve over HTTPS and redirect HTTP; enable HSTS.")
_reg(["pop3"], "cleartext.pop3", "cleartext", "medium",
     "Mail retrieval without TLS (POP3)", "Require POP3S/STARTTLS.")
_reg(["imap"], "cleartext.imap", "cleartext", "medium",
     "Mail retrieval without TLS (IMAP)", "Require IMAPS/STARTTLS.")
_reg(["smtp"], "cleartext.smtp", "cleartext", "low",
     "Mail transfer without implicit TLS (SMTP)", "Enforce STARTTLS.")

# dangerous / backdoor-prone
_reg(["exec", "login", "shell"], "dangerous.rservices", "dangerous", "high",
     "Insecure Berkeley r-services (rexec/rlogin/rsh)",
     "Disable r-services; use SSH with key auth.")
_reg(["distccd", "distcc"], "dangerous.distcc", "dangerous", "critical",
     "distcc daemon exposed (remote code execution risk)",
     "Disable distccd or firewall it to trusted build hosts only.")
_reg(["bindshell"], "dangerous.bindshell", "dangerous", "critical",
     "Unauthenticated bind shell",
     "Remove the listening shell; this is a backdoor/compromise indicator.")
_reg(["x11"], "dangerous.x11", "dangerous", "medium",
     "X11 service exposed", "Restrict X11 to localhost; use SSH X-forwarding.")
_reg(["irc", "ircd"], "dangerous.irc", "dangerous", "medium",
     "IRC service exposed", "Remove if unexpected; patch and restrict.")
_reg(["java-rmi", "rmiregistry"], "dangerous.rmi", "dangerous", "high",
     "Java RMI registry exposed (deserialization risk)",
     "Firewall RMI; disable remote class loading.")
_reg(["nfs", "nfs_acl"], "dangerous.nfs", "dangerous", "medium",
     "NFS export service exposed", "Restrict exports and client ranges.")
_reg(["rpcbind"], "dangerous.rpcbind", "dangerous", "low",
     "RPC portmapper exposed", "Firewall port 111 to trusted hosts.")

# exposed management / database surfaces
_reg(["mysql"], "exposed.mysql", "exposed", "medium",
     "Database service exposed (MySQL)", "Bind to localhost or firewall; require auth.")
_reg(["postgresql"], "exposed.postgres", "exposed", "medium",
     "Database service exposed (PostgreSQL)", "Bind to localhost or firewall; require auth.")
_reg(["redis"], "exposed.redis", "exposed", "high",
     "Database service exposed (Redis)", "Enable auth/TLS; never expose unauthenticated.")
_reg(["mongodb", "mongod"], "exposed.mongodb", "exposed", "high",
     "Database service exposed (MongoDB)", "Enable auth; bind to localhost or firewall.")
_reg(["ms-sql-s", "mssql"], "exposed.mssql", "exposed", "medium",
     "Database service exposed (MS SQL)", "Firewall; require auth.")
_reg(["vnc"], "exposed.vnc", "exposed", "medium",
     "Remote desktop exposed (VNC)", "Tunnel over SSH/VPN; require strong auth.")
_reg(["ms-wbt-server", "rdp"], "exposed.rdp", "exposed", "medium",
     "Remote desktop exposed (RDP)", "Restrict via VPN; enable NLA.")
_reg(["netbios-ssn", "microsoft-ds", "smb"], "exposed.smb", "exposed", "medium",
     "SMB/NetBIOS file sharing exposed", "Restrict to trusted networks; disable SMBv1.")

# --- legacy / end-of-life version floors (product substring -> (major, minor)) ---
# Below the floor is flagged as legacy/EOL. A small static list of well-known
# floors - NOT a CVE feed; version is a hint (design §8).
_VERSION_FLOORS: dict[str, tuple[int, int]] = {
    # "apache httpd" only - a bare "apache" key would also catch "Apache Tomcat".
    "apache httpd": (2, 4),
    "openssh": (8, 0),
    "samba": (4, 0),
    "mysql": (5, 6),
    "postgresql": (10, 0),
    "vsftpd": (3, 0),
    "proftpd": (1, 3),
    # Not Tomcat/Coyote: nmap reports the Coyote engine version (e.g. "1.1"),
    # not the Tomcat release, so a version-floor compare there misfires.
    "isc bind": (9, 16), "bind": (9, 16),
    "nginx": (1, 18),
    "exim": (4, 94),
}
_LEGACY_RULE = ("legacy.eol", "legacy", "low")


@dataclass
class Finding:
    id: str
    rule_id: str
    category: str
    severity: str
    title: str
    remediation: str
    signature: str
    affected: list[dict] = field(default_factory=list)  # observation refs
    verification: str = "not_verified"   # finding-level: incl. "partial"
    verified_count: int = 0
    references: list[str] = field(default_factory=list)  # e.g. CVE ids
    notes: list[str] = field(default_factory=list)  # correlation / caveats

    def to_dict(self) -> dict:
        return {
            "id": self.id, "rule_id": self.rule_id, "category": self.category,
            "severity": self.severity, "title": self.title,
            "remediation": self.remediation, "signature": self.signature,
            "verification": self.verification,
            "verified_count": self.verified_count,
            "references": self.references,
            "notes": self.notes,
            "affected_count": len(self.affected), "affected": self.affected,
        }


# --- web rules (v0.4 Neon Mirage): applied when an observation has web data ---
# path -> (rule_id, severity, title, remediation); signature is the path.
_WEB_PATH_RULES: dict[str, tuple] = {
    "/.git/HEAD": ("web.exposure.vcs", "high", "Version-control metadata exposed (.git)",
                   "Block access to .git; keep it out of the web root."),
    "/.svn/entries": ("web.exposure.vcs", "high", "Version-control metadata exposed (.svn)",
                      "Block access to .svn."),
    "/.git/config": ("web.exposure.vcs", "high", "Version-control metadata exposed (.git)",
                     "Block access to .git; keep it out of the web root."),
    "/.env": ("web.exposure.secrets", "high", "Environment file exposed (.env)",
              "Remove .env from the web root and rotate any secrets."),
    "/api-docs": ("web.exposure.apidocs", "low", "API documentation exposed (OpenAPI)",
                  "Restrict API docs/specs in production if not intended to be public."),
    "/v2/api-docs": ("web.exposure.apidocs", "low", "API documentation exposed (OpenAPI)",
                     "Restrict API docs/specs in production if not intended to be public."),
    "/openapi.json": ("web.exposure.apidocs", "low", "API documentation exposed (OpenAPI)",
                      "Restrict API docs/specs in production if not intended to be public."),
    "/swagger.json": ("web.exposure.apidocs", "low", "API documentation exposed (Swagger)",
                      "Restrict API docs/specs in production if not intended to be public."),
    "/swagger-ui.html": ("web.exposure.apidocs", "low", "Swagger UI exposed",
                         "Restrict Swagger UI in production if not intended to be public."),
    "/actuator": ("web.exposure.actuator", "medium", "Spring Boot Actuator exposed",
                  "Restrict actuator endpoints; expose only /health if needed."),
    "/actuator/health": ("web.exposure.actuator", "low", "Spring Boot Actuator exposed",
                         "Restrict actuator endpoints; expose only /health if needed."),
    "/actuator/env": ("web.exposure.actuator", "high",
                      "Spring Boot Actuator /env exposed (config/secret disclosure)",
                      "Disable or restrict actuator /env; rotate any leaked secrets."),
    "/actuator/heapdump": ("web.exposure.actuator", "high",
                           "Spring Boot Actuator heapdump exposed (memory/secret disclosure)",
                           "Disable the heapdump endpoint; rotate any leaked secrets."),
    "/server-status": ("web.exposure.status", "medium", "Apache server-status exposed",
                       "Restrict mod_status to localhost."),
    "/server-info": ("web.exposure.status", "medium", "Apache server-info exposed",
                     "Restrict mod_info to localhost."),
    "/phpinfo.php": ("web.exposure.phpinfo", "medium", "phpinfo() page exposed",
                     "Remove phpinfo pages from production."),
    "/phpMyAdmin/": ("web.exposure.adminapp", "medium", "phpMyAdmin interface exposed",
                     "Restrict access and require strong auth."),
    "/manager/html": ("web.exposure.adminapp", "high", "Tomcat Manager exposed",
                      "Restrict the Manager app; remove default credentials."),
    "/host-manager/html": ("web.exposure.adminapp", "high", "Tomcat Host Manager exposed",
                           "Restrict the Host Manager app; remove default credentials."),
    # WordPress
    "/wp-config.php.bak": ("web.exposure.secrets", "high",
                           "WordPress config backup exposed (wp-config)",
                           "Remove backup files from the web root; rotate DB credentials."),
    "/wp-config.php~": ("web.exposure.secrets", "high",
                        "WordPress config backup exposed (wp-config)",
                        "Remove backup files from the web root; rotate DB credentials."),
    "/wp-content/debug.log": ("web.exposure.logs", "medium",
                              "WordPress debug log exposed",
                              "Disable WP_DEBUG_LOG and remove the log from the web root."),
    "/wp-json/wp/v2/users": ("web.enum.users", "medium",
                             "WordPress user enumeration via REST API",
                             "Restrict the users REST endpoint."),
    "/xmlrpc.php": ("web.exposure.xmlrpc", "low", "WordPress XML-RPC enabled",
                    "Disable xmlrpc.php if unused (amplifies brute-force/DDoS)."),
    # ASP.NET
    "/elmah.axd": ("web.exposure.errorlog", "high", "ELMAH error log exposed",
                   "Restrict ELMAH; it can leak requests, cookies and secrets."),
    "/trace.axd": ("web.exposure.trace", "medium", "ASP.NET trace viewer exposed",
                   "Disable tracing in production."),
    "/web.config": ("web.exposure.config", "high", "web.config exposed",
                    "Block access to web.config; rotate any secrets it held."),
    # CMS version / dependency disclosure
    "/CHANGELOG.txt": ("web.disclosure.version", "low",
                       "CMS changelog exposed (version disclosure)",
                       "Remove CHANGELOG.txt from the web root."),
    "/composer.json": ("web.disclosure.deps", "low",
                       "Dependency manifest exposed (composer.json)",
                       "Keep composer.json out of the web root."),
    # SPA source maps (reveal original source)
    "/main.js.map": ("web.exposure.sourcemap", "low", "JavaScript source map exposed",
                     "Strip source maps from production builds."),
    "/static/js/main.js.map": ("web.exposure.sourcemap", "low",
                               "JavaScript source map exposed",
                               "Strip source maps from production builds."),
    "/js/app.js.map": ("web.exposure.sourcemap", "low", "JavaScript source map exposed",
                       "Strip source maps from production builds."),
    "/dvwa/": ("web.exposure.vulnapp", "medium",
               "Intentionally-vulnerable app exposed (DVWA)", "Remove from any exposed host."),
    "/mutillidae/": ("web.exposure.vulnapp", "medium",
                     "Intentionally-vulnerable app exposed (Mutillidae)",
                     "Remove from any exposed host."),
    "/twiki/": ("web.exposure.app", "medium", "TWiki application exposed",
                "Patch and restrict TWiki."),
    "/dav/": ("web.exposure.webdav", "medium", "WebDAV path exposed",
              "Disable WebDAV or require authentication."),
    "/webdav/": ("web.exposure.webdav", "medium", "WebDAV path exposed",
                 "Disable WebDAV or require authentication."),
}
_WEB_PATH_DEFAULT = ("web.exposure.path", "low", "Notable path accessible",
                     "Review whether this path should be publicly reachable.")

_WEBDAV_METHODS = {"PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK"}


def _method_rule(method: str) -> tuple:
    if method == "PUT":
        return ("web.method.put", "high", "HTTP PUT method enabled (file upload risk)",
                "Disable PUT unless explicitly required.", "PUT")
    if method == "DELETE":
        return ("web.method.delete", "high", "HTTP DELETE method enabled",
                "Disable the DELETE method.", "DELETE")
    if method in _WEBDAV_METHODS:
        return ("web.method.webdav", "medium", "WebDAV methods enabled",
                "Disable WebDAV if not required.", "webdav")
    if method in ("TRACE", "TRACK"):
        return ("web.method.trace", "low", "HTTP TRACE/TRACK enabled (cross-site tracing)",
                "Disable TRACE/TRACK.", "trace")
    if method == "CONNECT":
        return ("web.method.connect", "medium", "HTTP CONNECT enabled (open-proxy risk)",
                "Disable the CONNECT method.", "CONNECT")
    return ()


def _web_findings(obs: dict):
    """Yield (rule_id, category, severity, title, fix, signature, detail) for web data."""
    web = obs.get("web")
    if not web or not web.get("reachable"):
        return

    # Missing security headers (one consolidated finding; headers in the detail).
    missing = (web.get("security_headers") or {}).get("missing") or []
    if missing:
        yield ("web.headers.missing", "web", "low", "Missing security response headers",
               "Set the standard security headers (CSP, X-Frame-Options, "
               "X-Content-Type-Options, HSTS over TLS, etc.).",
               "web.headers.missing", "missing: " + ", ".join(missing))

    # Server / tech version disclosure.
    discl = " ".join(x for x in (web.get("server"), web.get("powered_by")) if x)
    if discl and re.search(r"\d", discl):
        yield ("web.disclosure.version", "web", "low",
               "Web server / technology version disclosed",
               "Suppress version banners (ServerTokens Prod, remove X-Powered-By).",
               "web.disclosure.version", discl[:120])

    # Dangerous / WebDAV methods.
    for method in (web.get("methods") or {}).get("dangerous") or []:
        rule = _method_rule(method)
        if rule:
            rid, sev, title, fix, sig = rule
            yield (rid, "web", sev, title, fix, sig, method)

    # Interesting paths that exist.
    for entry in web.get("paths") or []:
        path, status = entry.get("path"), entry.get("status")
        length = entry.get("length")
        # 401/403: the path exists but is access-controlled, not exposed. A 200
        # with an empty body disclosed nothing. Neither is a real exposure.
        if status in (401, 403):
            yield ("web.path.protected", "web", "informational",
                   f"Path exists but is access-controlled: {path}",
                   "No action needed; access to the path is restricted.",
                   path, f"HTTP {status}")
            continue
        if status == 200 and length == 0:
            continue
        rid, sev, title, fix = _WEB_PATH_RULES.get(path, _WEB_PATH_DEFAULT)
        yield (rid, "web", sev, f"{title}" if path in _WEB_PATH_RULES
               else f"{title}: {path}", fix, path, f"HTTP {status}")

    # Server-generated directory listings (source/file disclosure).
    for path in web.get("directory_listing") or []:
        yield ("web.exposure.dirlisting", "web", "medium",
               f"Directory listing enabled: {path}",
               "Disable automatic directory indexing (Options -Indexes / autoindex off).",
               f"dirlist:{path}", f"listing at {path}")


# A content-discovery hit URL -> its path component.
_URL_PATH = re.compile(r"https?://[^/\s]+(/\S*)")
# AD CS web enrollment: certsrv is the enrollment web app (an NTLM-relay / ESC8
# target), certenroll the CA cert/CRL distribution point. Their presence is the
# signal, so flag them even on 401 (IIS Windows auth on certsrv is the norm).
_ADCS_PATHS = {"/certsrv", "/certenroll"}


def _content_discovery_findings(obs: dict):
    """Route active content-discovery (feroxbuster) results through the web-path
    ruleset: raise the specific finding for any known-interesting path found, and
    an AD CS finding when the certsrv/certenroll enrollment surface appears.
    Unknown paths stay in the generic content_discovery finding, keeping
    feroxbuster's bulk 200/301 noise out of the findings list. Reads the check's
    structured `paths` (full status+url list), not the length-capped, sometimes
    sensitive-only text output."""
    seen: set[str] = set()
    adcs_status = None
    for c in obs.get("checks", []):
        if c.get("check_id") != "content_discovery":
            continue
        for hit in c.get("paths") or []:
            m = _URL_PATH.search(hit.get("url") or "")
            if not m:
                continue
            path, status = (m.group(1).rstrip("/") or "/"), hit.get("status")
            if path in _ADCS_PATHS:
                adcs_status = adcs_status or status
            elif status == 200 and path not in seen:
                rule = _WEB_PATH_RULES.get(path) or _WEB_PATH_RULES.get(path + "/")
                if rule:
                    seen.add(path)
                    rid, sev, title, fix = rule
                    yield (rid, "web", sev, title, fix, path, f"HTTP {status}")
    if adcs_status is not None:
        yield ("web.exposure.adcs", "web", "medium",
               "AD CS web enrollment exposed",
               "Active Directory Certificate Services web enrollment is reachable. "
               "It is a prime NTLM-relay target (ESC8): restrict it to trusted hosts, "
               "enable channel binding / Extended Protection, and review certificate "
               "template enrollment rights.",
               "web.exposure.adcs", f"certsrv/certenroll reachable (HTTP {adcs_status})")


def _parse_major_minor(version: str | None) -> tuple[int, int] | None:
    if not version:
        return None
    m = re.search(r"(\d+)\.(\d+)", version)
    return (int(m.group(1)), int(m.group(2))) if m else None


def _legacy_hit(obs: dict) -> tuple | None:
    product = (obs.get("product") or "").lower()
    ver = _parse_major_minor(obs.get("version"))
    if not product or not ver:
        return None
    for key, floor in _VERSION_FLOORS.items():
        if key in product and ver < floor:
            return key, floor
    return None


def _affected_ref(obs: dict, detail: str | None = None) -> dict:
    ref = {
        "asset": obs["asset"], "port": obs["port"], "protocol": obs["protocol"],
        "service": obs["service"], "product": obs.get("product"),
        "version": obs.get("version"), "verification": obs.get("verification"),
        "observation_key": obs.get("key"), "source_execution": obs.get("source_execution"),
    }
    if detail:
        ref["detail"] = detail
    return ref


# --- verification findings (v0.5): confirmed check/tool hits become findings ---
# check_id -> (severity, remediation). Title comes from the stored check result.
_CHECK_META: dict[str, tuple[str, str]] = {
    "tls_native": ("low", "Renew/replace the certificate and disable deprecated TLS "
                   "protocols (TLS 1.1 and older); use sslscan for a full cipher audit."),
    "netexec_smb": ("low", "Restrict anonymous/null SMB access; require SMB signing and "
                    "disable SMBv1."),
    "mysql_hashes": ("high", "Rotate every MySQL account password and set a strong root "
                     "password; the stored password hashes are now crackable offline."),
    "postgres_hashes": ("high", "Rotate every PostgreSQL account password and replace the "
                        "default postgres login; the pg_shadow hashes are crackable offline."),
    "ldap_secrets": ("high", "Remove credentials stored in AD attributes "
                     "(description/info/userPassword) and restrict who can read LAPS "
                     "passwords; rotate every exposed password."),
    "ftp_vsftpd_backdoor": ("critical", "Rebuild the host; a backdoored vsftpd "
                            "indicates compromise."),
    "irc_unrealircd_backdoor": ("critical", "Remove the trojaned UnrealIRCd; "
                                "rebuild the host."),
    "distcc_rce": ("critical", "Disable distccd or restrict it to trusted build hosts."),
    "rmi_classloader": ("high", "Disable remote class loading on the RMI service; "
                        "firewall it."),
    "ftp_anonymous": ("medium", "Disable anonymous FTP access."),
    "mysql_empty_password": ("critical", "Set a strong MySQL root password and "
                             "restrict remote access."),
    "nfs_exports": ("high", "Restrict NFS exports; never export / with no_root_squash."),
    "rpc_enum": ("low", "The RPC portmapper (rpcbind/111) exposes the registered RPC "
                 "services and their dynamically-assigned ports. Firewall port 111 and "
                 "the RPC services (NFS, mountd, nlockmgr, …) to trusted hosts and "
                 "disable any that are unused."),
    "ldap_anon": ("medium", "Disable anonymous LDAP bind / directory read; require "
                  "authentication so unauthenticated clients can't enumerate domain "
                  "users, groups and computers."),
    "kerberos_userenum": ("low", "Kerberos username enumeration is largely inherent "
                          "to the protocol; treat the enumerated accounts as known to "
                          "attackers, enforce strong/unique passwords, remove stale "
                          "accounts, and monitor for AS-REQ enumeration bursts (event "
                          "4768/4771)."),
    "kerberos_asrep": ("high", "Enable Kerberos pre-authentication on these accounts "
                       "(clear 'Do not require Kerberos preauthentication'); without it "
                       "their AS-REP can be requested unauthenticated and cracked "
                       "offline (AS-REP roasting)."),
    "rdp_ntlm_info": ("low", "The RDP service discloses the AD domain, computer "
                      "name and OS build via unauthenticated NTLM negotiation - "
                      "largely inherent to the protocol. Restrict RDP exposure to "
                      "trusted networks (VPN) and keep NLA enabled."),
    "mssql_ntlm_info": ("low", "The MSSQL service discloses the AD domain, computer "
                        "name and OS build via unauthenticated NTLM negotiation. "
                        "Firewall the database to trusted hosts."),
    "mssql_authed": ("high", "A recovered/supplied credential logged in to this MSSQL "
                     "instance and could read its databases. Linked servers and sysadmin "
                     "membership (flagged when present) enable lateral movement and, with "
                     "xp_cmdshell, host command execution. Scope SQL logins to least "
                     "privilege, remove unused linked servers, disable xp_cmdshell, and "
                     "firewall the database to trusted hosts."),
    "ad_authed_enum": ("low", "Authenticated domain users can enumerate all accounts, "
                       "groups and privileged-group membership (inherent to AD). Treat "
                       "the enumerated admins as high-value targets, enforce "
                       "least-privilege group membership, and tier administrative "
                       "accounts."),
    "ad_delegation": ("high", "Kerberos delegation lets these accounts impersonate other "
                      "users to back-end services. Remove unconstrained delegation (clear "
                      "'Trust this computer for delegation to any service'); scope or remove "
                      "constrained delegation (msDS-AllowedToDelegateTo) and resource-based "
                      "constrained delegation (msDS-AllowedToActOnBehalfOfOtherIdentity); and "
                      "mark sensitive/admin accounts 'Account is sensitive and cannot be "
                      "delegated' or add them to Protected Users."),
    "ad_kerberoastable": ("medium", "These user accounts have a servicePrincipalName, so any "
                          "authenticated user can request their Kerberos service ticket and "
                          "crack it offline (Kerberoasting). Use gMSA or long (25+ char) "
                          "managed passwords for service accounts, and remove unused SPNs."),
    "ad_domain_trust": ("medium", "The domain trusts the listed partner domain(s)/forest(s). "
                        "Trusts widen the attack surface: a foothold in one domain can be "
                        "pivoted across the trust (SID history, printer/coerce + relay, "
                        "Kerberos ticket forging). Review each trust's need, prefer selective "
                        "authentication and SID filtering on external/forest trusts, and treat "
                        "the trusted forest as part of this one's security boundary."),
    "ad_risky_accounts": ("medium", "These accounts carry weak directory settings: password "
                          "not required (PASSWD_NOTREQD), protected-admin adminCount "
                          "leftovers, SID history, or shadow-credential key links "
                          "(msDS-KeyCredentialLink). Enforce password requirements, clean up "
                          "adminCount/adminSDHolder residue, clear stale sIDHistory, and "
                          "audit key-credential links for abuse."),
    "ad_machine_account_quota": ("medium", "ms-DS-MachineAccountQuota is above 0, so any "
                                 "authenticated user can join computer accounts to the "
                                 "domain. Set it to 0 and delegate machine joins to a "
                                 "dedicated group; a non-zero quota enables RBCD and "
                                 "noPac-style privilege escalation."),
    "ad_weak_password_policy": ("medium", "The domain password policy is weak (short minimum "
                                "length, no account lockout, and/or complexity disabled). "
                                "Enforce a longer minimum length (14+), enable complexity, and "
                                "set a lockout threshold so online password guessing and "
                                "spraying are slowed and detectable."),
    "ad_krbtgt_stale": ("medium", "The krbtgt account password is old. Rotate it (twice, "
                        "with a gap longer than ticket lifetime) on a regular schedule; a "
                        "stale krbtgt lets any previously forged golden ticket stay valid."),
    "ad_duplicate_spn": ("low", "The same servicePrincipalName is registered on more than "
                         "one account, which breaks Kerberos for that service and can mask "
                         "a malicious SPN. Remove the duplicate registrations so each SPN is "
                         "unique."),
    "ad_credential_identity": ("low", "Identifies the account this credential authenticates "
                               "as and its effective privilege. A standard account is context "
                               "for the assessment; a privileged or Domain Admin credential is "
                               "a high-value foothold - protect it, scope its use, and rotate "
                               "it after the engagement. Privilege is lifted from direct group "
                               "membership only (nested/primary groups are not resolved)."),
    "ad_dcsync_rights": ("critical", "These principals, outside the built-in admin tiers, "
                         "are granted the directory-replication rights (DS-Replication-Get-"
                         "Changes and -Get-Changes-All) on the domain. That is DCSync: they "
                         "can pull every account's password hash, including krbtgt. Remove the "
                         "grant unless the account is a known replication service."),
    "ad_gmsa_readers": ("medium", "The managed password of these Group Managed Service "
                        "Accounts can be retrieved by the listed principals. Anyone who "
                        "controls a reader gains that service account's credentials and its "
                        "privileges. Keep each gMSA's reader list to the minimum and review it."),
    "ad_cs_present": ("low", "Active Directory Certificate Services is deployed. CAs and "
                      "certificate templates are a high-value attack surface (ESC1-ESC8); "
                      "review template enrollment rights and settings, restrict who can "
                      "enroll, and require manager approval for templates that allow a "
                      "requester-supplied subject."),
    "ad_adcs_vulnerable": ("critical", "certipy confirmed abusable certificate template(s): "
                           "a low-privileged user can obtain a certificate that authenticates "
                           "as a privileged account (ESC escalation to domain compromise). "
                           "Remediate the flagged templates: require manager approval, remove "
                           "enrollee-supplied-subject, restrict enrollment rights, and remove "
                           "dangerous EKUs; then revoke any mis-issued certificates."),
    "ad_esc_suspected": ("high", "Certificate template(s) are configured in an ESC1/ESC2-prone "
                         "way (requester-supplied subject and/or an authentication or "
                         "any-purpose EKU, with no manager approval). Enrollment rights were "
                         "not checked here - confirm with certipy; if low-privileged users can "
                         "enroll, this is a domain-takeover path. Require manager approval and "
                         "lock down the template."),
    "kerberoast": ("high", "These service accounts have SPNs, so any authenticated user "
                   "can request their service tickets and crack them offline "
                   "(Kerberoasting). Use long (25+ char) managed/group-managed service "
                   "account passwords, or gMSA, and remove unused SPNs."),
    "smb_authed": ("medium", "An authenticated user can read these shares; review them "
                   "for secrets (scripts, configs, credentials) and apply "
                   "least-privilege share/NTFS permissions."),
    "cred_reuse": ("high", "This credential authenticates to multiple hosts - a single "
                   "compromised account grants lateral reach. Use unique per-host "
                   "local accounts (LAPS) and tier administrative credentials."),
    "smb_enum": ("low", "Restrict anonymous SMB access; confirm shares are intended."),
    "smb_signing": ("medium", "Require SMB signing on all hosts (enforce it on "
                    "domain controllers via Group Policy); without it, captured "
                    "NTLM authentication can be relayed to take over other hosts."),
    "redis_unauth": ("high", "Require authentication (requirepass / ACLs) and bind "
                     "Redis to localhost or a trusted network; never expose it "
                     "unauthenticated."),
    "memcached_unauth": ("high", "Enable SASL auth and bind Memcached to localhost or "
                         "a trusted network; an exposed instance leaks cached data and "
                         "is a UDP amplification vector."),
    "mongodb_unauth": ("high", "Enable authentication/authorization and bind MongoDB "
                       "to a trusted network; never expose it unauthenticated."),
    "elasticsearch_unauth": ("high", "Enable Elasticsearch security (authentication + "
                             "TLS) and bind it to a trusted network; an open cluster "
                             "exposes all indexed data and allows tampering."),
    "ssh_enum": ("medium", "Disable the deprecated SSH KEX/host-key/cipher/MAC "
                 "algorithms the server still offers (CBC, 3DES, group1-sha1, "
                 "ssh-dss, arcfour, MD5/SHA1-96 MACs)."),
    "smtp_user_enum": ("low", "Disable SMTP VRFY/EXPN."),
    "rmi_registry": ("low", "Firewall the RMI registry; disable remote class loading."),
    "x11_open": ("medium", "Restrict X11 access; disable TCP listening (-nolisten tcp)."),
    "rservices_creds": ("high", "Disable the Berkeley r-services (rexec/rlogin/rsh); "
                        "use SSH with key authentication."),
    "postgres_default_creds": ("critical", "Set a strong PostgreSQL password and "
                               "restrict remote access to trusted hosts."),
    "vnc_weak_auth": ("critical", "Set a strong VNC password (or patch the server); "
                      "require authentication and tunnel over SSH/VPN."),
    "mysql_databases": ("high", "Set a strong MySQL root password and restrict "
                        "network access; review the exposed databases for sensitive data."),
    "pgsql_databases": ("high", "Set a strong PostgreSQL password and restrict network "
                        "access; review the exposed databases for sensitive data."),
    "smb_spider": ("high", "Restrict anonymous/guest access to SMB shares; require "
                   "authentication and apply least-privilege share permissions."),
    "snmp_community": ("medium", "Restrict SNMP (firewall 161/udp), change default "
                       "community strings, and prefer SNMPv3 with authentication."),
    "tls_config": ("medium", "Disable weak TLS protocols/ciphers; fix the certificate."),
    "nuclei": ("medium", "Review and remediate each reported issue."),
    "content_discovery": ("medium", "Remove exposed files/paths from the web root "
                          "or require authentication."),
    "enum4linux": ("medium", "Restrict anonymous/null SMB sessions; limit share and "
                   "user enumeration to authenticated clients."),
    "dns_recon": ("low", "Hide the BIND version (version.bind), restrict zone "
                  "transfers to authorised secondaries, and - if this resolver is "
                  "reachable from untrusted networks - disable open recursion."),
    "sqlmap": ("critical", "Use parameterised queries; the endpoint is injectable."),
    "sslscan": ("medium", "Disable weak TLS protocols/ciphers; fix certificate issues."),
    "default_creds": ("critical", "Change the default/weak service account password "
                      "immediately and restrict the service to trusted networks."),
    "cracked_credential": ("critical", "This account's password was recovered by "
                           "offline cracking of a captured hash, so it is weak and now "
                           "known - reset it to a long unique passphrase, and prefer a "
                           "(g)MSA for service accounts to remove the crackable secret."),
}
_CHECK_DEFAULT = ("medium", "Review and remediate.")

# Severity tokens a check may carry per-hit (nuclei stores these in `detail`).
_SEV_TOKENS = {"critical", "high", "medium", "low", "info", "informational"}


def _rollup_severity(base: str, detail) -> str:
    """Lift a check's severity to the most severe of its per-hit severity tokens,
    so e.g. a nuclei `high` can't hide inside the default `medium`. Only exact
    severity tokens count, so a check whose detail holds paths/usernames is
    unaffected. Never lowers the base severity."""
    best = base
    if isinstance(detail, list):
        for d in detail:
            tok = str(d).strip().lower()
            if tok == "info":
                tok = "informational"
            if tok in _SEV_TOKENS and \
                    SEVERITY_ORDER.get(tok, 9) < SEVERITY_ORDER.get(best, 9):
                best = tok
    return best


def _check_findings(obs: dict):
    """Yield a finding tuple per confirmed check - latest entry per check_id, so
    re-running `icepick check` (which appends to obs["checks"]) doesn't double-count."""
    latest: dict[str, dict] = {}
    for c in obs.get("checks", []):
        if c.get("verdict") == "confirmed":
            latest[c.get("check_id", "")] = c
    for cid, c in latest.items():
        if cid == "nuclei" and c.get("hits"):
            yield from _nuclei_findings(c["hits"])
            continue
        sev, fix = _CHECK_META.get(cid, _CHECK_DEFAULT)
        sev = _rollup_severity(sev, c.get("detail"))
        title = f"Verified: {c.get('title', cid)}"
        yield (f"check.{cid}", "verified", sev, title, fix, cid,
               (c.get("output") or "")[:300])


_NUCLEI_SEV = {"critical": "critical", "high": "high", "medium": "medium",
               "low": "low", "info": "informational", "informational": "informational"}


def _nuclei_findings(hits: list[dict]):
    """One finding per nuclei template (not a single rolled-up blob), at the
    template's own severity and naming where it matched - so a low cipher nit on
    one port is not dragged to critical by an unrelated hit elsewhere."""
    by_t: dict[str, tuple[str, str]] = {}
    for h in hits:
        if not isinstance(h, dict):
            continue
        t = h.get("template") or "nuclei"
        sev = _NUCLEI_SEV.get((h.get("severity") or "").lower(), "informational")
        matched = h.get("matched_at") or ""
        cur = by_t.get(t)
        if cur is None or SEVERITY_ORDER.get(sev, 9) < SEVERITY_ORDER.get(cur[0], 9):
            by_t[t] = (sev, matched)
    for t, (sev, matched) in by_t.items():
        yield ("check.nuclei", "verified", sev, f"Verified (nuclei): {t}",
               "Review and remediate what this template flagged; confirm it is "
               "not a false positive.", t,
               f"matched at {matched}" if matched else "")


def _exploit_lead(obs: dict):
    """Yield an exploit-availability lead from a recorded searchsploit result.

    A lead on the *suspected* version - the finding inherits the observation's
    verification (so it rolls up as suspected, never 'confirmed'), and never
    claims the host is vulnerable, only that a public exploit exists for the line.
    """
    latest = None
    for c in obs.get("checks", []):
        if c.get("check_id") == "exploit_research" and c.get("detail"):
            latest = c                                   # keep the most recent
    if not latest:
        return
    sig = f"{obs.get('product') or ''} {obs.get('version') or ''}".strip()
    titles = latest["detail"]
    detail = f"{len(titles)} public exploit(s): " + "; ".join(titles[:4])
    if len(titles) > 4:
        detail += f" (+{len(titles) - 4} more)"
    # Severity from exploit type: a remote exploit is the real risk; a DoS-only or
    # local-privilege lead should not read as High (engagement review FP 7-8).
    etypes = latest.get("etypes") or []
    if any(t == "remote" for t in etypes):
        sev = "high"
    elif etypes and all(t == "dos" for t in etypes):
        sev = "low"
    elif etypes and not any(t == "remote" for t in etypes):
        sev = "medium"          # local / webapps / privesc - needs a foothold
    else:
        sev = "high"            # type unknown -> stay conservative
    # Confidence that *this host* runs the version is carried by the finding's
    # verification (rolled up from the observation), so the title states only the
    # certain fact: a public exploit exists for the version line.
    yield ("exploit.available", "exploit", sev,
           f"Public exploit available for {sig}",
           "Confirm the running version, then prioritise patching - a public "
           "exploit sharply lowers the effort to compromise.",
           sig, detail, latest.get("refs") or [])


def _cve_findings(obs: dict):
    """Yield (rule_id, category, severity, title, fix, signature, detail, refs) for
    each product+version in the observation that matches the NVD catalog. A match
    is a version hint, not a confirmation (design §8) - the finding inherits the
    observation's suspected/not_verified status."""
    for rep in cve.observation_cves(obs):
        yield ("cve.version", "cve", rep["severity"], rep["title"],
               rep["recommendation"], rep["signature"], rep["detail"],
               rep["references"])


def _corroborating_signals(obs: dict) -> list[str]:
    """check_ids of confirmed checks on this observation. They come from probes
    independent of the NVD version lookup, so they corroborate (or, by their
    absence, fail to corroborate) a version→CVE hint on the same service."""
    out, seen = [], set()
    for c in obs.get("checks", []):
        cid = c.get("check_id", "")
        if c.get("verdict") == "confirmed" and cid and cid not in seen:
            seen.add(cid)
            out.append(cid)
    return out


def _correlate_cve(f: Finding, obs_by_key: dict[str, dict]) -> None:
    """v0.6 epic 2: make a CVE hint's confidence honest and auditable. If an
    independent confirmed check sits on the same service, name it (the elevation
    to confirmed already happens via the observation's verification); otherwise
    flag the finding as a version hint needing manual verification."""
    signals = sorted({s for a in f.affected
                      for s in _corroborating_signals(obs_by_key.get(
                          a.get("observation_key"), {}))})
    if signals:
        f.notes.append(
            "Corroborated by independent confirmed check(s): " + ", ".join(signals)
            + ". These raise confidence that the service and version are real; they "
            "do not themselves prove the specific CVE is exploitable.")
    else:
        f.notes.append(
            "Needs manual verification - version-based hint only; no independent "
            "signal corroborates this CVE on the host.")


def build_findings(observations: list[dict]) -> list[Finding]:
    """Correlate open observations into consolidated findings (design §4.3)."""
    groups: dict[tuple[str, str], Finding] = {}
    obs_by_key = {o.get("key"): o for o in observations}

    def _add(rule_id, category, severity, title, fix, signature, obs, detail=None,
             refs=None):
        key = (rule_id, signature)
        f = groups.get(key)
        if f is None:
            fid = rule_id if signature == rule_id else f"{rule_id}:{_slug(signature)}"
            f = Finding(id=fid, rule_id=rule_id, category=category,
                        severity=severity, title=title, remediation=fix,
                        signature=signature, references=list(refs or []))
            groups[key] = f
        elif SEVERITY_ORDER.get(severity, 9) < SEVERITY_ORDER.get(f.severity, 9):
            # Consolidated hosts can carry different severities (e.g. nuclei);
            # the finding takes the most severe, so a high isn't lost in the merge.
            f.severity = severity
        f.affected.append(_affected_ref(obs, detail))

    # A domain controller is identified by an open Kerberos KDC (port 88): the
    # services a DC exposes (SMB/RDP/LDAP/MSSQL) are required by its role.
    dc_assets = {o["asset"] for o in observations if o.get("state") == "open"
                 and ((o.get("service") or "") == "kerberos-sec" or o.get("port") == 88)}
    # (asset, exposed-rule) pairs where a confirmed check already proves the
    # service, so the generic exposure finding is suppressed host-wide - SMB maps
    # 139 and 445 to one rule, but the check sits on only one of the two ports.
    exposed_confirmed: set[tuple[str, str]] = set()
    for o in observations:
        if o.get("state") != "open":
            continue
        r = _SERVICE_RULES.get((o.get("service") or "").lower())
        if r and r[1] == "exposed" and _corroborating_signals(o):
            exposed_confirmed.add((o["asset"], r[0]))

    for obs in observations:
        if obs.get("state") != "open":
            continue
        rule = _SERVICE_RULES.get((obs.get("service") or "").lower())
        if rule and not (rule[0] == "cleartext.http" and webrecon.is_winrm(obs)):
            rid, cat, sev, title, fix = rule
            # An `exposed.*` rule only says the port is open; a confirmed check on
            # the same service proves more and implies exposure, so drop the
            # generic finding to avoid stacking duplicates on one service.
            if not (cat == "exposed" and (obs["asset"], rid) in exposed_confirmed):
                # One rule = one issue: group its services and hosts together.
                _add(rid, cat, sev, title, fix, signature=rid, obs=obs)
        # A cve.version finding already says the product is old and lists its
        # CVEs, so a Legacy/EOL note on the same observation is pure duplication -
        # keep the EOL note only when the catalog yielded no CVE match.
        cve_results = list(_cve_findings(obs))
        legacy = _legacy_hit(obs)
        if legacy and not cve_results:
            key, floor = legacy
            product = obs.get("product") or key
            sig = f"{product} {obs.get('version')}"
            rid, cat, sev = _LEGACY_RULE
            _add(rid, cat, sev,
                 f"Legacy/end-of-life software: {product} {obs.get('version')}",
                 f"Upgrade {product} to a supported release "
                 f"(>= {floor[0]}.{floor[1]}).",
                 signature=sig, obs=obs)
        for rid, cat, sev, title, fix, sig, detail in _web_findings(obs):
            _add(rid, cat, sev, title, fix, signature=sig, obs=obs, detail=detail)
        for rid, cat, sev, title, fix, sig, detail in _check_findings(obs):
            _add(rid, cat, sev, title, fix, signature=sig, obs=obs, detail=detail)
        for rid, cat, sev, title, fix, sig, detail in _content_discovery_findings(obs):
            _add(rid, cat, sev, title, fix, signature=sig, obs=obs, detail=detail)
        for rid, cat, sev, title, fix, sig, detail, refs in cve_results:
            _add(rid, cat, sev, title, fix, signature=sig, obs=obs, detail=detail,
                 refs=refs)
        for rid, cat, sev, title, fix, sig, detail, refs in _exploit_lead(obs):
            _add(rid, cat, sev, title, fix, signature=sig, obs=obs, detail=detail,
                 refs=refs)

    for f in groups.values():
        f.verified_count = sum(1 for a in f.affected
                               if a.get("verification") == "confirmed")
        f.verification = _rollup_verification(f.affected, f.verified_count)
        if f.category == "cve":
            _correlate_cve(f, obs_by_key)
        if f.category == "exposed":
            dcs = sorted({a["asset"] for a in f.affected if a["asset"] in dc_assets})
            if dcs:
                f.notes.append(
                    "Expected by role on domain controller(s): " + ", ".join(dcs)
                    + ". A DC must run this service, so treat the exposure as a "
                    "network-segmentation question, not a service to remove.")
    return sorted(groups.values(),
                  key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.title))


def _rollup_verification(affected: list[dict], verified_count: int) -> str:
    """Honest finding-level status across affected observations.

    ``confirmed`` only if every affected asset is confirmed; ``partial`` if some
    (but not all) are - never claim a whole finding confirmed off one host.
    Otherwise fall back to the strongest non-confirmed signal present.
    """
    total = len(affected)
    if total and verified_count == total:
        return "confirmed"
    if verified_count:
        return "partial"
    present = {a.get("verification") or "not_verified" for a in affected}
    for state in ("inconclusive", "suspected", "not_verified"):
        if state in present:
            return state
    return "not_verified"


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "x"
