"""Next-steps advisor — the offline "what to try next" playbook.

Turns the services and findings IcePick already gathered into an operator-facing
``NEXT_STEPS.md``: confirmed quick wins first, then per-service enumeration
guidance with ready-to-run commands. Deterministic and offline — static,
versioned data, the same on a Pi as on a full Kali box. It only *suggests*; it
never authenticates, brute-forces or exploits.

Ported from the earlier IcePick baseline (same author, MIT); commands refreshed.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from icepick.findings import SEVERITY_ORDER


@dataclass
class Step:
    note: str              # what to do and why, tool-agnostic
    modern: str = ""       # ffuf / feroxbuster / netexec style
    classic: str = ""      # gobuster / enum4linux-ng / nikto
    exploit: str = ""      # searchsploit / metasploit lead


@dataclass
class Rule:
    title: str
    why: str
    steps: list[Step] = field(default_factory=list)


SERVICE_RULES: dict[str, Rule] = {
    "ssh": Rule("SSH enumeration",
        "Remote admin surface — weak passwords, exposed keys and old versions are footholds.",
        [Step("Fingerprint version, auth methods and algorithms.",
              modern="nmap -p{port} --script ssh2-enum-algos,ssh-auth-methods {target}",
              classic="ssh -v {target} -p {port}")]),
    "ftp": Rule("FTP enumeration",
        "Often allows anonymous access or runs a backdoored daemon.",
        [Step("Check anonymous access and the banner/version.",
              modern="nmap -p{port} --script ftp-anon,ftp-syst {target}",
              classic="ftp {target} {port}")]),
    "http": Rule("Web enumeration",
        "Largest attack surface — hidden content, tech stack and app bugs lead to footholds.",  # noqa: E501
        [Step("Content discovery (directories, files, backups).",
              modern=("feroxbuster -u {url} -w "
                      "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt"),
              classic=("gobuster dir -u {url} -w "
                       "/usr/share/wordlists/dirb/common.txt -x php,txt,html,bak")),
         Step("Fingerprint the stack, scan known issues, then look up the version.",
              modern="nuclei -u {url} -tags exposure,misconfig,cve",
              classic="whatweb {url} ; nikto -h {url}",
              exploit="searchsploit <product> <version>"),
         Step("Always read robots.txt, sitemap.xml, page source and response headers for leads.")]),
    "smb": Rule("SMB enumeration",
        "Shares, users and OS info often leak without creds; old SMB is directly exploitable.",
        [Step("Enumerate shares/users/policy over a null or guest session first.",
              modern="nxc smb {target} -u '' -p '' --shares --users --pass-pol",
              classic="enum4linux-ng -A {target}"),
         Step("Check for the classic SMB RCEs on legacy stacks.",
              modern="nmap -p{port} --script smb-vuln-ms17-010,smb-vuln-cve-2017-7494 {target}",
              exploit="searchsploit samba <version>")]),
    "smtp": Rule("SMTP enumeration",
        "Can leak valid usernames and the mail server/version.",
        [Step("Enumerate commands and (carefully) valid users.",
              modern="nmap -p{port} --script smtp-commands,smtp-enum-users {target}",
              classic="smtp-user-enum -M VRFY -U users.txt -t {target}")]),
    "snmp": Rule("SNMP enumeration",
        "A guessable community string exposes processes, users, routes and sometimes creds.",
        [Step("Spray common community strings, then walk.",
              modern="snmpwalk -v2c -c public {target}",
              classic="snmp-check {target}",
              exploit=("onesixtyone -c "
                       "/usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt "
                       "{target}"))]),
    "mysql": Rule("MySQL enumeration",
        "Blank/default root passwords and remote access expose the whole database.",
        [Step("Probe empty/default credentials and server info.",
              modern="nmap -p{port} --script mysql-info,mysql-empty-password {target}",
              classic="mysql -h {target} -P {port} -u root")]),
    "postgresql": Rule("PostgreSQL enumeration",
        "Default postgres/postgres and trust auth are common; RCE via COPY/large objects once in.",
        [Step("Try the default account and enumerate databases.",
              classic="psql -h {target} -p {port} -U postgres",
              exploit="msfconsole -q -x 'use auxiliary/scanner/postgres/postgres_login'")]),
    "telnet": Rule("Telnet enumeration",
        "Cleartext protocol — credentials can be sniffed and devices often ship default logins.",
        [Step("Connect, read the banner, note the device/OS for a default-credential lookup.",
              classic="telnet {target} {port}")]),
    "vnc": Rule("VNC enumeration",
        "Frequently exposed with no/weak auth, giving a full interactive desktop.",
        [Step("Check the auth type, then connect.",
              modern="nmap -p{port} --script vnc-info,realvnc-auth-bypass {target}",
              classic="vncviewer {target}::{port}")]),
    "dns": Rule("DNS enumeration",
        "Zone transfers and open resolvers leak internal names and enable abuse.",
        [Step("Attempt a zone transfer and enumerate records (replace the domain).",
              classic="dig axfr @{target} <domain>",
              modern="dnsrecon -n {target} -d <domain>")]),
    "nfs": Rule("NFS enumeration",
        "World-readable/writable exports let you read or plant files, sometimes as root.",
        [Step("List exports, then mount and inspect.",
              classic="showmount -e {target}",
              modern="mount -t nfs {target}:/<export> /mnt/nfs -o nolock")]),
    "rpc": Rule("RPC / portmapper enumeration",
        "Maps RPC programs (NFS, NIS, …) that reveal further services to attack.",
        [Step("Query the portmapper for registered programs.", classic="rpcinfo -p {target}")]),
    "rservices": Rule("Berkeley r-services",
        "rsh/rlogin/rexec trust .rhosts — a '+ +' entry grants passwordless access.",
        [Step("Try rlogin as common users; check for trust.",
              classic="rlogin -l root {target} ; rsh {target} id")]),
}

SERVICE_ALIASES = {
    "https": "http", "http-proxy": "http", "http-alt": "http", "https-alt": "http",
    "microsoft-ds": "smb", "netbios-ssn": "smb", "netbios-ns": "smb",
    "domain": "dns", "submission": "smtp", "smtps": "smtp",
    "ms-sql-s": "mysql", "mssql": "mysql", "postgres": "postgresql",
    "ssh2": "ssh", "ftps": "ftp", "rpcbind": "rpc", "mountd": "nfs",
    "exec": "rservices", "login": "rservices", "shell": "rservices",
    "snmptrap": "snmp",
}


def service_rule(name: str | None) -> Rule | None:
    if not name:
        return None
    key = name.lower()
    return SERVICE_RULES.get(SERVICE_ALIASES.get(key, key))


def _fill(cmd: str, target: str, port, name: str | None) -> str:
    scheme = "https" if (name or "").lower() in ("https", "ssl/http") else "http"
    port_s = str(port) if port else ""
    url = f"{scheme}://{target}:{port_s}" if port_s else f"{scheme}://{target}"
    return (cmd.replace("{target}", str(target)).replace("{port}", port_s)
            .replace("{url}", url).replace("{scheme}", scheme))


def _render_steps(L: list[str], steps: list[Step], target: str, port, name: str | None):
    for s in steps:
        L.append(f"- {s.note}")
        for cmd in (s.modern, s.classic, s.exploit):
            if cmd:
                L.append(f"  - `{_fill(cmd, target, port, name)}`")


def render_next_steps(view: dict) -> str:
    """Build NEXT_STEPS.md from a store current-view dict."""
    assets = view.get("assets", [])
    findings = view.get("findings", [])
    L = ["# Next steps", "",
         "Operator guidance generated from this run. Suggestions only — nothing here "
         "was executed against the targets. Run only what you are authorised to.", ""]

    # Quick wins: confirmed findings first, then other high/critical ones.
    def _rank(f):
        return (0 if f.get("verification") == "confirmed" else 1,
                SEVERITY_ORDER.get(f.get("severity"), 9))
    quick = sorted((f for f in findings
                    if f.get("verification") == "confirmed"
                    or f.get("severity") in ("critical", "high")), key=_rank)[:12]
    if quick:
        L += ["## Quick wins", ""]
        for f in quick:
            tag = ("CONFIRMED" if f.get("verification") == "confirmed"
                   else f.get("severity", "").upper())
            where = ", ".join(sorted({a["asset"] for a in f.get("affected", [])})) or "—"
            L.append(f"- **[{tag}] {f['title']}** ({where})")
            L.append(f"  - {f['remediation']}")
            if f.get("references"):
                L.append(f"  - refs: {', '.join(f['references'][:8])}")
        L.append("")

    # Per-host, per-service enumeration guidance.
    L += ["## Enumeration by host", ""]
    for asset in assets:
        host = asset["address"] + (f" ({asset['hostname']})" if asset.get("hostname") else "")
        L += [f"### {host}", ""]
        for svc in sorted(asset.get("services", []), key=lambda s: s["port"]):
            name = svc.get("name") or "unknown"
            rule = service_rule(name)
            head = f"{svc['port']}/{svc.get('protocol', 'tcp')} {name}"
            L.append(f"#### {head}" + (f" — {rule.title}" if rule else ""))
            if rule:
                L.append(f"_{rule.why}_")
                _render_steps(L, rule.steps, asset["address"], svc["port"], name)
            else:
                L.append("- No service playbook entry; fingerprint it and look up the version "
                         "(`searchsploit`, vendor advisories).")
            L.append("")
    L += ["---", "_Generated by IcePick. Authorised testing only._"]
    return "\n".join(L)
