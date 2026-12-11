"""NSE-backed verification checks - the v0.5 `verify_checks` capability (Live Wire).

Maps a discovered service to the nmap NSE script(s) that gather real evidence
for its known weakness, turning a version-hint finding into confirmed evidence.

Two tiers (design: scope-first, safe by default):
  * safe checks (``active=False``) only enumerate/inspect - they never alter the
    target - and run by default.
  * active checks (``active=True``) fire a backdoor/exploit script to *confirm*
    exploitability; they run only when the operator passes ``confirm=True``.
"""
from __future__ import annotations

import datetime as _dt
import shutil
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from icepick import identity

_WORDLISTS = Path(__file__).resolve().parent / "wordlists"
_USERDB = _WORDLISTS / "default-user.lst"
_PASSDB = _WORDLISTS / "default-pass.lst"


@dataclass(frozen=True)
class NseCheck:
    id: str
    services: tuple[str, ...]      # nmap service names this applies to (lowercased)
    scripts: tuple[str, ...]       # NSE scripts to run
    title: str
    active: bool = False           # True => only runs with confirm=True
    brute: bool = False            # seed a small default-cred list, stop at first hit
    udp: bool = False              # probe the port as UDP (-sU; needs root)
    script_args: str = ""          # extra --script-args (e.g. bound result size)
    markers: tuple[str, ...] = ()  # any (case-insensitive) in output => confirmed
    # "error" is deliberately NOT here: enum scripts (smb-enum-shares) can list
    # real results and still print "ERROR" for one item, which would mask a hit.
    negatives: tuple[str, ...] = field(
        default=("couldn't", "not vulnerable", "access denied", "no accounts"))


# Metasploitable-focused registry. Service names match how nmap labels them.
CHECKS: tuple[NseCheck, ...] = (
    NseCheck("ftp_vsftpd_backdoor", ("ftp",), ("ftp-vsftpd-backdoor",),
             "vsftpd 2.3.4 backdoor", active=True, markers=("vulnerable",)),
    NseCheck("ftp_anonymous", ("ftp",), ("ftp-anon",),
             "Anonymous FTP access", markers=("anonymous ftp login allowed",)),
    NseCheck("irc_unrealircd_backdoor", ("irc", "ircs"), ("irc-unrealircd-backdoor",),
             "UnrealIRCd backdoor", active=True, markers=("vulnerable",)),
    NseCheck("distcc_rce", ("distccd",), ("distcc-cve2004-2687",),
             "distcc daemon RCE", active=True, markers=("vulnerable",)),
    NseCheck("smb_enum", ("netbios-ssn", "microsoft-ds", "smb"),
             ("smb-os-discovery", "smb-enum-shares"),
             "SMB OS / shares", markers=("samba", "unix", "sharename")),
    # Read-only negotiation: confirm only when the server itself reports signing
    # is not required (the NTLM-relay enabler). "enabled and required" (hardened /
    # DC default) matches no marker and stays inconclusive.
    NseCheck("smb_signing", ("netbios-ssn", "microsoft-ds", "smb"),
             ("smb2-security-mode", "smb-security-mode"),
             "SMB message signing not required",
             markers=("enabled but not required", "signing disabled")),
    # rootDSE (domain/forest/DC identity) always reads anonymously and is captured
    # as evidence; confirmed only when anonymous bind returns actual directory
    # objects (sAMAccountName) - the real misconfig. A hardened DC that allows
    # rootDSE but denies anonymous search matches no marker and stays inconclusive.
    # maxobjects bounds the search so an open DC can't be dumped wholesale.
    NseCheck("ldap_anon",
             ("ldap", "ldaps", "ldapssl", "globalcat", "globalcatldap"),
             ("ldap-rootdse", "ldap-search"),
             "Anonymous LDAP directory enumeration",
             markers=("samaccountname",), script_args="ldap.maxobjects=50"),
    NseCheck("nfs_exports", ("rpcbind", "nfs", "mountd"),
             ("nfs-showmount", "nfs-ls"), "NFS exports", markers=("/",)),
    # Full RPC service inventory behind the portmapper: reveals which RPC programs
    # (NFS, mountd, nlockmgr, status, ypserv, …) are registered and the dynamic
    # ports they listen on - useful recon and follow-up surface. Confirmed only
    # when a real program beyond the portmapper itself is registered, so a bare
    # rpcbind stays inconclusive. Read-only.
    NseCheck("rpc_enum", ("rpcbind",), ("rpcinfo",),
             "RPC service enumeration (portmapper)",
             markers=("nfs", "mountd", "nlockmgr", "status", "ypserv",
                      "rquotad", "rusersd", "sprayd")),
    NseCheck("mysql_empty_password", ("mysql",), ("mysql-empty-password",),
             "MySQL empty root password", markers=("empty password",)),
    NseCheck("ssh_enum", ("ssh",),
             ("ssh2-enum-algos", "ssh-hostkey", "ssh-auth-methods"),
             "SSH weak host key / KEX / cipher algorithms",
             # Confirmed when the server itself offers a deprecated algorithm (read
             # directly from its negotiation - not a version guess). A hardened
             # server offering only modern algorithms matches none and stays
             # inconclusive, with its host key / auth methods still captured.
             markers=("ssh-dss", "diffie-hellman-group1-sha1",
                      "diffie-hellman-group-exchange-sha1", "-cbc",
                      "arcfour", "3des", "hmac-md5", "hmac-sha1-96")),
    NseCheck("redis_unauth", ("redis",), ("redis-info",),
             "Unauthenticated Redis access", markers=("version",)),
    NseCheck("memcached_unauth", ("memcached",), ("memcached-info",),
             "Unauthenticated Memcached access", markers=("uptime",)),
    # MongoDB unauth is the native OP_MSG probe in tools.MongoDbUnauthAdapter
    # (mongodb-info NSE uses OP_QUERY, removed in MongoDB 5.1+).
    NseCheck("smtp_user_enum", ("smtp", "smtps", "submission"),
             ("smtp-enum-users",), "SMTP user enumeration"),
    NseCheck("rmi_registry", ("java-rmi", "rmiregistry"), ("rmi-dumpregistry",),
             "Java RMI registry contents"),
    NseCheck("rmi_classloader", ("java-rmi", "rmiregistry"),
             ("rmi-vuln-classloader",), "Java RMI remote class loading",
             active=True, markers=("vulnerable",)),
    NseCheck("x11_open", ("x11",), ("x11-access",), "X11 open access",
             markers=("granted",)),
    NseCheck("rservices_creds", ("exec", "login", "shell"),
             ("rexec-brute", "rlogin-brute", "rsh-brute"),
             "Berkeley r-services accept credentials", active=True, brute=True,
             markers=("valid credentials",)),
    NseCheck("postgres_default_creds", ("postgresql",), ("pgsql-brute",),
             "PostgreSQL default/weak credentials", active=True, brute=True,
             markers=("valid credentials",)),
    NseCheck("vnc_weak_auth", ("vnc",), ("realvnc-auth-bypass", "vnc-brute"),
             "VNC weak/default password or auth bypass", active=True, brute=True,
             markers=("valid credentials", "vulnerable")),
    NseCheck("snmp_community", ("snmp", "snmptrap"),
             ("snmp-brute", "snmp-info", "snmp-sysdescr"),
             "SNMP exposed / guessable community string", udp=True,
             markers=("valid credentials",)),
    NseCheck("tls_config", ("https", "ssl/http", "https-alt", "smtps", "imaps",
                            "pop3s"), ("ssl-enum-ciphers", "ssl-cert"),
             "TLS configuration"),
    # NTLM identity disclosure: a Windows service's NTLM negotiation leaks the AD
    # domain, DNS domain, forest/tree name, computer FQDN and OS build - all
    # unauthenticated and pre-auth, so it works even on NLA-hardened hosts. Feeds
    # the identity model (see _IDENTITY_EXTRACTORS). Read-only.
    NseCheck("rdp_ntlm_info", ("ms-wbt-server", "rdp"), ("rdp-ntlm-info",),
             "RDP NTLM identity disclosure",
             markers=("dns_computer_name", "netbios_domain_name")),
    NseCheck("mssql_ntlm_info", ("ms-sql-s", "mssql", "ms-sql"),
             ("ms-sql-ntlm-info",), "MSSQL NTLM identity disclosure",
             markers=("dns_computer_name", "netbios_domain_name")),
)


# check_id -> a parser that turns the check's full NSE output into compact
# identity facts (consumed by store.current_view -> the Identity report section).
_IDENTITY_EXTRACTORS = {
    "ldap_anon": identity.extract_from_ldap,
    "rdp_ntlm_info": identity.extract_from_ntlm,
    "mssql_ntlm_info": identity.extract_from_ntlm,
}


def select_checks(service: str, port: int, confirm: bool) -> list[NseCheck]:
    s = (service or "").lower()
    return [c for c in CHECKS if s in c.services and (confirm or not c.active)]


def nmap_present() -> bool:
    return shutil.which("nmap") is not None


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def build_argv(host: str, port: int, check: NseCheck) -> list[str]:
    # -Pn: the host is already known up; -sT: connect scan (firewall-reliable);
    # -sU: UDP (snmp et al., needs root - only reached when the UDP scan that
    # discovered the port already ran, which itself requires root).
    scan = "-sU" if check.udp else "-sT"
    argv = ["nmap", "-Pn", scan, "-p", str(port),
            "--script", ",".join(check.scripts)]
    if check.brute:
        # Seed a small curated default-cred list and stop at the first hit, so a
        # brute check confirms fast instead of grinding nmap's full lists.
        argv += ["--script-args",
                 f"userdb={_USERDB},passdb={_PASSDB},brute.firstonly=true,"
                 "brute.retries=1,unpwdb.timelimit=40s"]
    elif check.script_args:
        argv += ["--script-args", check.script_args]
    argv += ["-oX", "-", host]
    return argv


def parse_script_output(xml_text: str, port: int) -> dict[str, str]:
    """{script_id: output} for the given port plus any host-level scripts."""
    out: dict[str, str] = {}
    if not xml_text.strip():
        return out
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return out
    for p in root.iter("port"):
        if p.get("portid") == str(port):
            for s in p.findall("script"):
                out[s.get("id")] = s.get("output") or ""
    for hs in root.iter("hostscript"):
        for s in hs.findall("script"):
            out.setdefault(s.get("id"), s.get("output") or "")
    return out


def decide(check: NseCheck, outputs: dict[str, str]) -> str:
    """confirmed only on a positive marker with no negative ('not vulnerable'
    contains 'vulnerable', so negatives are checked first to avoid false-confirm).
    """
    text = " ".join(outputs.values()).lower()
    if not text.strip():
        return "inconclusive"
    if any(n in text for n in check.negatives):
        return "inconclusive"
    if check.markers and any(m.lower() in text for m in check.markers):
        return "confirmed"
    # A script that threw (nmap writes this sentinel) is neither a clean negative
    # nor a confirm; flag it "error" so a broken check is distinguishable from
    # "ran, found nothing". Checked after markers so a multi-script check whose
    # other script succeeded still confirms.
    if "script execution failed" in text:
        return "error"
    return "inconclusive"


def _excerpt(outputs: dict[str, str], limit: int = 600) -> str:
    joined = "\n".join(f"[{k}] {v.strip()}" for k, v in outputs.items() if v.strip())
    return joined[:limit]


def run_check(host: str, port: int, check: NseCheck, timeout: float = 120) -> dict:
    """Run one check's NSE script(s). Full XML is returned for evidence storage."""
    argv = build_argv(host, port, check)
    started = _now()
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        xml_text, stderr, code = p.stdout, p.stderr, p.returncode
    except subprocess.TimeoutExpired:
        xml_text, stderr, code = "", f"timeout after {timeout}s", None
    except OSError as exc:
        xml_text, stderr, code = "", str(exc), None
    outputs = parse_script_output(xml_text, port)
    result = {
        "check_id": check.id, "title": check.title, "active": check.active,
        "scripts": list(check.scripts), "detail": list(check.scripts),
        "tool": "nmap", "module": "nse_check", "ext": "xml", "available": True,
        "argv": argv, "raw": xml_text, "xml": xml_text,
        "stderr": stderr, "exit_code": code,
        "started_at": started, "ended_at": _now(),
        "outputs": outputs, "verdict": decide(check, outputs),
        "output": _excerpt(outputs),
    }
    # Capture AD identity facts here, from the full (untruncated) NSE output, so
    # the stored result carries domain/DC/host facts the excerpt would lose.
    extractor = _IDENTITY_EXTRACTORS.get(check.id)
    if extractor:
        ident = extractor(outputs)
        if ident:
            result["identity"] = ident
    return result
