"""External-tool verification adapters - v0.5.1 (Live Wire, continued).

Each adapter wraps a mature tool (nuclei, feroxbuster/ffuf, sqlmap, sslscan)
behind the same check-result shape as the NSE checks in `checks.py`, so
`icepick check` runs them uniformly. Safe adapters run by default; active
(intrusive) ones run only with confirm=True. A tool that is not installed is
reported as unavailable and skipped - never fatal.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
import shutil
import socket
import struct
import subprocess

# Web service names (mirror webrecon) + common web ports.
_WEB = {"http", "https", "http-proxy", "http-alt", "https-alt", "ssl/http"}
_WEB_PORTS = {80, 443, 591, 3000, 3001, 4200, 5000, 8000, 8008, 8080, 8081,
              8088, 8443, 8888, 9000, 9090}
_TLS = {"https", "https-alt", "ssl/http", "smtps", "imaps", "pop3s", "ldapssl",
        "ftps", "ms-wbt-server"}
# Common implicit-TLS ports: https, ftps, smtps, ldaps, imaps, pop3s, gc-ldaps, winrm-https.
_TLS_PORTS = {443, 8443, 9443, 990, 465, 636, 993, 995, 3269, 5986}
_SMB = {"netbios-ssn", "microsoft-ds", "smb"}
_SMB_PORTS = {139, 445}
# WinRM speaks HTTP but is not a browsable web app (mirror webrecon.WINRM_PORTS).
_WINRM_PORTS = {5985, 5986, 47001}
# Web-app adapters that only make sense against a real HTML/web app, not WinRM.
_WINRM_DROP = {"content_discovery", "sqlmap", "screenshot"}
_DNS = {"domain", "dns"}
_DNS_PORTS = {53}

# A larger discovery wordlist to merge with the curated high-signal paths when
# present (exegol/Kali ship SecLists). First existing path wins.
_SECLISTS_DIRS = (
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/wordlists/dirb/common.txt",
)


def _discovery_wordlist_file() -> str | None:
    for p in _SECLISTS_DIRS:
        if __import__("pathlib").Path(p).is_file():
            return p
    return None

# Curated, high-signal paths for content discovery (targets the known lab
# exposures: Juice Shop /ftp files, VCS/secret/backup leftovers).
CONTENT_PATHS = [
    "ftp", "ftp/acquisition.md", "ftp/coupons_2013.md.bak", "ftp/package.json.bak",
    "ftp/legal.md", "ftp/eastere.gg", "ftp/encrypt.pyc", "ftp/suspicious_errors.yml",
    "ftp/incident-support.kdbx", "ftp/announcement_encrypted.md",
    ".git/config", ".git/HEAD", ".env", ".svn/entries", ".htaccess", ".htpasswd",
    "backup", "backup.zip", "backup.sql", "db.sql", "dump.sql",
    "admin", "administrator", "config.php", "config.json", "web.config",
    "wp-config.php.bak", "phpinfo.php", "server-status", "server-info",
    "robots.txt", "sitemap.xml", "metrics", "api", "rest", "swagger.json",
    "api-docs", "console", "debug", "test", "phpMyAdmin",
]
_SENSITIVE = re.compile(
    r"\.bak$|\.git|\.env|\.svn|backup|\.sql$|\.kdbx|\.pyc|password|secret|"
    r"config|htpasswd|id_rsa|phpinfo|server-(status|info)|\.key", re.I)


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def web_url(asset: str, port: int, service: str) -> str:
    scheme = "https" if (service or "").lower() in _TLS or port in _TLS_PORTS else "http"
    return f"{scheme}://{asset}:{port}/"


def _run(argv: list[str], timeout: float, stdin: str | None = None):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                           input=stdin)
        return p.stdout, p.stderr, p.returncode
    except subprocess.TimeoutExpired as exc:
        return (exc.stdout or "") if isinstance(exc.stdout, str) else "", \
               f"timeout after {timeout}s", None
    except OSError as exc:
        return "", str(exc), None


def _excerpt(lines: list[str], limit: int = 600) -> str:
    return "\n".join(lines)[:limit]


class _Base:
    module = "tool_check"
    active = False
    ext = "txt"

    def available(self) -> bool:
        return shutil.which(self.tool) is not None

    def applies(self, service: str, port: int) -> bool:
        raise NotImplementedError

    def run(self, asset: str, port: int, service: str, timeout: float,
            gentle: bool = False) -> dict:
        raise NotImplementedError

    def _result(self, argv, raw, stderr, code, started, verdict, output, detail):
        return {"check_id": self.id, "title": self.title, "active": self.active,
                "tool": self.tool, "module": self.module, "ext": self.ext,
                "available": True, "argv": argv, "raw": raw, "stderr": stderr,
                "exit_code": code, "started_at": started, "ended_at": _now(),
                "verdict": verdict, "output": output, "detail": detail}


class NucleiAdapter(_Base):
    id = "nuclei"
    tool = "nuclei"
    title = "nuclei templated web scan"
    ext = "jsonl"

    def applies(self, service, port):
        return (service or "").lower() in _WEB or port in _WEB_PORTS

    def run(self, asset, port, service, timeout, gentle=False):
        url = web_url(asset, port, service)
        # Detection-only tags (no payload-sending sqli/xss/rce/ssrf - those are
        # the active tier / sqlmap). Bounding also keeps the run inside the
        # per-check timeout; a full template run is far too slow.
        argv = ["nuclei", "-u", url, "-jsonl", "-silent", "-nc",
                "-tags", ("exposure,exposures,misconfig,misconfiguration,config,"
                          "backup,tech,cve,default-login,disclosure,takeover"),
                "-severity", "low,medium,high,critical",
                "-rate-limit", "20" if gentle else "150",
                "-c", "10" if gentle else "25",
                "-timeout", "6", "-retries", "1"]
        started = _now()
        out, err, code = _run(argv, timeout)
        hits, structured = [], []
        for line in out.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                j = json.loads(line)
            except json.JSONDecodeError:
                continue
            sev = (j.get("info") or {}).get("severity", "?")
            tid = j.get("template-id")
            matched = j.get("matched-at", url)
            hits.append(f"{sev}: {tid} @ {matched}")
            structured.append({"severity": sev, "template": tid, "matched_at": matched})
        verdict = "confirmed" if hits else "inconclusive"
        r = self._result(argv, out, err, code, started, verdict,
                         _excerpt(hits), [h.split(':', 1)[0] for h in hits])
        r["hits"] = structured   # per-template routing/severity for findings
        return r


class ContentDiscoveryAdapter(_Base):
    id = "content_discovery"
    title = "content discovery (exposed files/paths)"

    @property
    def tool(self):
        return "feroxbuster" if shutil.which("feroxbuster") else "ffuf"

    def applies(self, service, port):
        return (service or "").lower() in _WEB or port in _WEB_PORTS

    def _wordlist(self, gentle: bool = False) -> str:
        import tempfile
        paths = list(CONTENT_PATHS)
        extra = None if gentle else _discovery_wordlist_file()  # deep sweep when calm
        if extra:
            seen = set(paths)
            for line in open(extra, encoding="utf-8", errors="ignore"):
                w = line.strip().lstrip("/")
                if w and not w.startswith("#") and w not in seen:
                    seen.add(w)
                    paths.append(w)
        f = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
        f.write("\n".join(paths) + "\n")
        f.close()
        return f.name

    def run(self, asset, port, service, timeout, gentle=False, base_url=None):
        # base_url: set by the follow-up wave to fuzz *under* a directory the
        # first pass discovered, instead of the site root.
        url = base_url or web_url(asset, port, service)
        if not url.endswith("/"):
            url += "/"
        wl = self._wordlist(gentle)
        started = _now()
        # -k/--insecure: internal HTTPS almost always uses a self-signed cert;
        # without this feroxbuster refuses to connect ("Could not connect to any
        # target") and content discovery silently skips every HTTPS service.
        if self.tool == "feroxbuster":
            argv = ["feroxbuster", "-u", url, "-w", wl, "--silent", "-k",
                    "--no-recursion", "--json", "-s", "200,301,302,401,403",
                    "-t", "4" if gentle else "20"]
            if gentle:
                argv += ["--rate-limit", "20"]
        else:  # ffuf
            argv = ["ffuf", "-u", f"{url}FUZZ", "-w", wl, "-mc",
                    "200,301,302,401,403", "-of", "json", "-o", "/dev/stdout", "-s",
                    "-k", "-t", "4" if gentle else "40"]
        out, err, code = _run(argv, timeout)
        import contextlib
        import os
        with contextlib.suppress(OSError):
            os.unlink(wl)
        found = _parse_discovery(out, self.tool)
        # A sensitive name only counts as exposed if it was actually served: not
        # 401/403 (access-controlled) and not an empty 200 (e.g. phpMyAdmin's
        # phpinfo.php returns 200 with a zero-length body and discloses nothing).
        sensitive = [f for f in found if _SENSITIVE.search(f["url"])
                     and f["status"] not in (401, 403) and f.get("length") != 0]
        verdict = "confirmed" if sensitive else "inconclusive"
        lines = [f"{f['status']} {f['url']}" for f in (sensitive or found)]
        r = self._result(argv, out, err, code, started, verdict,
                         _excerpt(lines), [f["url"] for f in found])
        # Full structured hit list (status+url) for findings routing: the text
        # output above is sensitive-only when a sensitive hit exists and is
        # length-capped, so known paths (e.g. /certsrv) would otherwise be lost.
        r["paths"] = found
        return r


def _parse_discovery(out: str, tool: str) -> list[dict]:
    found = []
    if tool == "feroxbuster":
        for line in out.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                j = json.loads(line)
            except json.JSONDecodeError:
                continue
            if j.get("type") == "response" and j.get("url"):
                found.append({"url": j["url"], "status": j.get("status", "?"),
                              "length": j.get("content_length")})
    else:  # ffuf json blob
        try:
            j = json.loads(out)
            for r in j.get("results", []):
                found.append({"url": r.get("url", ""), "status": r.get("status", "?"),
                              "length": r.get("length")})
        except json.JSONDecodeError:
            pass
    return found


class SqlmapAdapter(_Base):
    id = "sqlmap"
    tool = "sqlmap"
    title = "SQL injection (sqlmap)"
    active = True

    def applies(self, service, port):
        return (service or "").lower() in _WEB or port in _WEB_PORTS

    def run(self, asset, port, service, timeout, gentle=False):
        url = web_url(asset, port, service)
        argv = ["sqlmap", "-u", url, "--batch", "--crawl=1", "--forms",
                "--level=1", "--risk=1", "--smart", "--flush-session",
                "--disable-coloring", "--threads=1" if gentle else "--threads=4"]
        if gentle:
            argv.append("--delay=1")
        started = _now()
        out, err, code = _run(argv, timeout)
        low = out.lower()
        injectable = ("is vulnerable" in low or "sqlmap identified the following"
                      in low or re.search(r"parameter:.*(injectab|type:)", low))
        verdict = "confirmed" if injectable else "inconclusive"
        params = re.findall(r"Parameter: .*", out)
        return self._result(argv, out, err, code, started, verdict,
                            _excerpt(params or out.splitlines()[-8:]), params)


class SslscanAdapter(_Base):
    id = "sslscan"
    tool = "sslscan"
    title = "TLS configuration (sslscan)"

    def applies(self, service, port):
        return (service or "").lower() in _TLS or port in _TLS_PORTS

    def run(self, asset, port, service, timeout, gentle=False):  # sslscan is light already
        target = f"{asset}:{port}"
        argv = ["sslscan", "--no-colour", target]
        started = _now()
        out, err, code = _run(argv, timeout)
        weak = []
        for line in out.splitlines():
            low = line.lower()
            if "enabled" in low and any(p in low for p in
                                        ("sslv2", "sslv3", "tlsv1.0", "tlsv1.1")):
                weak.append(line.strip())
            elif re.search(r"(rc4|des|md5|null|export|40|56)\b", low) and "enabled" in low:
                weak.append(line.strip())
            elif "expired" in low or "self-signed" in low:
                weak.append(line.strip())
        verdict = "confirmed" if weak else "inconclusive"
        return self._result(argv, out, err, code, started, verdict,
                            _excerpt(weak), weak[:10])


_SEV_RANK = ("critical", "high", "medium", "low", "info")


class NativeTlsAdapter(_Base):
    """Native TLS hygiene (stdlib): cert trust/expiry/self-signed + protocol support.
    Always available (no external binary); complements sslscan's deep cipher sweep."""
    id = "tls_native"
    tool = "icepick-tls"
    title = "TLS configuration (native)"
    module = "tls_native"
    ext = "json"

    def available(self) -> bool:
        return True

    def applies(self, service, port):
        return (service or "").lower() in _TLS or port in _TLS_PORTS

    def run(self, asset, port, service, timeout, gentle=False):
        from icepick import tlscheck
        started = _now()
        data = tlscheck.inspect(asset, port, min(timeout, 10))
        if not data.get("reachable"):
            return self._result(["(native-tls)", f"{asset}:{port}"], "", "", 0,
                                started, "inconclusive", "no TLS handshake", [])
        probs = tlscheck.issues(data)
        neg = data.get("negotiated") or {}
        summary = "; ".join(t for _, t in probs) or "no TLS issues detected"
        output = f"{neg.get('protocol')} / {neg.get('cipher')} - {summary}"
        worst = min((s for s, _ in probs), default=None,
                    key=lambda s: _SEV_RANK.index(s) if s in _SEV_RANK else 9)
        detail = ([worst] if worst else []) + [t for _, t in probs]
        return self._result(["(native-tls)", f"{asset}:{port}"],
                            json.dumps(data, indent=2), "", 0, started,
                            "confirmed" if probs else "inconclusive", output, detail)


def _browser() -> str | None:
    for b in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        p = shutil.which(b)
        if p:
            return p
    return None


class ScreenshotAdapter(_Base):
    id = "screenshot"
    tool = "chromium"
    title = "web page screenshot"
    module = "screenshot"
    ext = "png"

    def available(self):
        if os.environ.get("ICEPICK_NO_SCREENSHOTS"):
            return False
        return _browser() is not None

    def applies(self, service, port):
        return (service or "").lower() in _WEB or port in _WEB_PORTS

    def run(self, asset, port, service, timeout, gentle=False):
        import contextlib
        import os
        import tempfile
        url = web_url(asset, port, service)
        fd = tempfile.NamedTemporaryFile(suffix=".png", delete=False)
        fd.close()
        argv = [_browser(), "--headless=new", "--disable-gpu", "--no-sandbox",
                "--hide-scrollbars", "--ignore-certificate-errors",
                "--window-size=1280,800", "--virtual-time-budget=6000",
                f"--screenshot={fd.name}", url]
        started = _now()
        out, err, code = _run(argv, timeout)
        png = b""
        with contextlib.suppress(OSError):
            with open(fd.name, "rb") as f:
                png = f.read()
        with contextlib.suppress(OSError):
            os.unlink(fd.name)
        ok = len(png) > 0
        # Evidence, not a vuln -> always inconclusive; the PNG is the raw output.
        output = (f"screenshot captured ({len(png)} bytes) of {url}" if ok
                  else f"screenshot failed: {(err or out)[:120]}")
        return self._result(argv, png if ok else (err or out or "no output"),
                            "" if ok else err, code or 0, started,
                            "inconclusive", output, [url])


def _enum4linux_domain(data: dict) -> str:
    """Best-effort AD/NetBIOS domain from an enum4linux-ng JSON (several shapes)."""
    for k in ("domain", "smb_domain", "workgroup"):
        v = data.get(k)
        if isinstance(v, str) and v:
            return v
    oi = data.get("os_info") or {}
    for k in ("Domain", "domain", "Workgroup", "workgroup"):
        v = oi.get(k)
        if isinstance(v, str) and v:
            return v
    return ""


def _parse_enum4linux_json(path: str):
    """(shares, users, os, accounts) from an enum4linux-ng JSON file; empty on error.

    enum4linux-ng keys ``users`` by *username* for a workgroup/Samba host but by
    *RID* (with the name inside the value) when it RID-cycles a domain - so the old
    `users.keys()` showed bare RIDs on AD (the v0.7 bug). Resolve the real username
    from the value, keep the RID, and strip any ``DOMAIN\\`` prefix for the domain.
    """
    import json as _json
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            data = _json.load(fh)
    except (OSError, ValueError):
        return [], [], "", []
    oi = data.get("os_info") or {}
    base_domain = _enum4linux_domain(data)
    users: list[str] = []
    accounts: list[dict] = []
    for rid, info in (data.get("users") or {}).items():
        name = info.get("username") if isinstance(info, dict) else info
        if not isinstance(name, str) or not name:
            name = str(rid)                       # fall back to the RID itself
        domain = base_domain
        if "\\" in name:                          # e.g. "SEVENKINGDOMS\\brandon.stark"
            domain, name = name.split("\\", 1)
        users.append(name)
        accounts.append({"username": name, "domain": domain, "flags": [],
                         "rid": str(rid) if str(rid).isdigit() else None})
    accounts.sort(key=lambda a: a["username"].lower())
    return (sorted((data.get("shares") or {}).keys()), sorted(users),
            oi.get("OS") or oi.get("os") or "", accounts)


class Enum4linuxAdapter(_Base):
    id = "enum4linux"
    tool = "enum4linux-ng"
    title = "SMB enumeration (enum4linux-ng)"
    module = "smb_enum_tool"
    ext = "json"

    def applies(self, service, port):
        return (service or "").lower() in _SMB or port in _SMB_PORTS

    def run(self, asset, port, service, timeout, gentle=False):
        import tempfile
        jf = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
        jf.close()
        # -A: all simple enumeration (null session); -oJ writes structured JSON.
        argv = ["enum4linux-ng", "-A", "-oJ", jf.name[:-5], asset]
        started = _now()
        out, err, code = _run(argv, timeout)
        shares, users, os_info, accounts = _parse_enum4linux_json(jf.name)
        import contextlib
        import os
        with contextlib.suppress(OSError):
            os.unlink(jf.name)
        # Confirmed when a null/guest session yields real data (shares or users).
        verdict = "confirmed" if (shares or users) else "inconclusive"
        lines = []
        if os_info:
            lines.append(f"OS: {os_info}")
        if shares:
            lines.append("shares: " + ", ".join(shares))
        if users:
            lines.append(f"users ({len(users)}): " + ", ".join(users[:30]))
        res = self._result(argv, out, err, code, started, verdict,
                           _excerpt(lines) or (out[:600]), shares + users)
        if accounts:                              # feed the identity model (v0.7)
            res["identity"] = {"domain": accounts[0]["domain"],
                               "naming_contexts": [], "accounts": accounts}
        return res


_NXC_LINE = re.compile(r"^SMB\s+\S+\s+\d+\s+\S+\s+(.*)$")
_NXC_BANNER = re.compile(
    r"\(name:(?P<name>[^)]*)\).*?\(domain:(?P<domain>[^)]*)\)"
    r"(?:.*?\(signing:(?P<signing>\w+)\))?(?:.*?\(SMBv1:(?P<smbv1>\w+)\))?"
    r"(?:.*?\(Null Auth:(?P<nullauth>\w+)\))?")


def _parse_nxc_smb(output: str) -> dict:
    """netexec SMB output -> {os, name, domain, signing, smbv1, shares, users}.
    Lines are 'SMB <host> <port> <netbios> <message>'; sections are introduced by
    '[*]/[+] Enumerated ...' markers. shortcut: column layout parsing, loose by
    design - revisit if a future nxc release reshapes the share/user rows."""
    out: dict = {"os": None, "name": None, "domain": None, "signing": None,
                 "smbv1": None, "null_auth": None, "shares": [], "users": []}
    section = None
    for line in output.splitlines():
        m = _NXC_LINE.match(line.strip())
        if not m:
            continue
        msg = m.group(1).strip()
        if msg.startswith("[*]") and "(name:" in msg:
            b = _NXC_BANNER.search(msg)
            if b:
                out["name"] = b.group("name")
                out["domain"] = b.group("domain")
                tf = {"True": True, "False": False}
                out["signing"] = tf.get(b.group("signing"))
                out["smbv1"] = tf.get(b.group("smbv1"))
                out["null_auth"] = tf.get(b.group("nullauth"))
                out["os"] = msg[3:msg.index("(name:")].strip().lstrip("* ")
            continue
        low = msg.lower()
        if "enumerated shares" in low:
            section = "shares"
            continue
        if "enumerated domain user" in low or "enumerated users" in low:
            section = "users"
            continue
        if msg.startswith(("[*]", "[+]", "[-]")):
            section = None
            continue
        if section == "shares":
            tok = msg.split()
            if tok and tok[0].lower() not in ("share", "-----"):
                out["shares"].append(tok[0])
        elif section == "users" and "\\" in msg:
            out["users"].append(msg.split()[0])
    return out


class NetexecSmbAdapter(_Base):
    """Null-session SMB enumeration with netexec (nxc): shares, users, and the
    signing / SMBv1 posture. Read-only anonymous bind - no password guessing, so
    no lockout risk. Complements enum4linux-ng (whichever is installed)."""
    id = "netexec_smb"
    tool = "nxc"
    title = "SMB enumeration (netexec)"
    module = "netexec_smb"

    def applies(self, service, port):
        return (service or "").lower() in _SMB or port in _SMB_PORTS

    def run(self, asset, port, service, timeout, gentle=False):
        argv = ["nxc", "smb", asset, "--port", str(port), "-u", "", "-p", "",
                "--shares", "--users", "--pass-pol"]
        started = _now()
        out, err, code = _run(argv, timeout)
        p = _parse_nxc_smb(out)
        lines, detail = [], []
        if p["os"]:
            lines.append(f"OS: {p['os']}")
        if p["shares"]:
            lines.append("shares: " + ", ".join(p["shares"]))
            detail += p["shares"]
        if p["users"]:
            lines.append(f"users ({len(p['users'])}): " + ", ".join(p["users"][:30]))
            detail += p["users"]
        if p["signing"] is False:
            lines.append("SMB signing not required")
            detail += ["medium", "signing:off"]
        if p["smbv1"] is True:
            lines.append("SMBv1 enabled")
            detail += ["medium", "SMBv1"]
        if p["null_auth"] is True:
            lines.append("null authentication accepted")
            detail += ["low", "null-auth"]
        verdict = "confirmed" if (p["shares"] or p["users"] or p["signing"] is False
                                  or p["smbv1"] or p["null_auth"]) else "inconclusive"
        res = self._result(argv, out, err, code, started, verdict,
                           _excerpt(lines) or "no null-session SMB data", detail)
        if p["users"] and p["domain"]:                 # feed the identity model
            accounts = [{"username": u.split("\\", 1)[-1], "domain": p["domain"],
                         "rid": None, "flags": [], "sources": ["nxc_smb_null"]}
                        for u in p["users"]]
            res["identity"] = {"domain": p["domain"], "naming_contexts": [],
                               "accounts": accounts}
        return res


class DnsReconAdapter(_Base):
    id = "dns_recon"
    tool = "dig"
    title = "DNS recon (version, zone transfer)"

    def applies(self, service, port):
        return (service or "").lower() in _DNS or port in _DNS_PORTS

    def run(self, asset, port, service, timeout, gentle=False, hostname=None):
        started = _now()
        lines, argvs, raw = [], [], []
        ver_out, _, _ = _run(["dig", f"@{asset}", "-p", str(port),
                              "version.bind", "chaos", "txt", "+short"], timeout)
        argvs.append(f"dig @{asset} version.bind chaos txt")
        raw.append("# version.bind\n" + ver_out)
        if ver_out.strip():
            lines.append("version.bind: " + ver_out.strip().strip('"'))
        # Recursion check: query a name the server isn't authoritative for and look
        # for the RA (recursion available) flag the server sets when it offers it.
        rec_out, _, _ = _run(["dig", f"@{asset}", "-p", str(port), "+recurse",
                              "-t", "a", "example.com"], timeout)
        argvs.append(f"dig @{asset} +recurse a example.com")
        raw.append("# recursion probe\n" + rec_out)
        # Open recursion only if the server actually recursed and resolved the
        # name (NOERROR + a real ANSWER section) - a hardened resolver may
        # advertise the RA flag yet REFUSE queries from outside its allow-list.
        recursion = bool(re.search(r"flags:[^;]*\bra\b", rec_out)
                         and re.search(r"status:\s*NOERROR", rec_out)
                         and re.search(r"ANSWER SECTION", rec_out))
        if recursion:
            lines.append("open recursion confirmed (resolved external name)")
        # Attempt a zone transfer for the host's own domain, when one is known.
        domain = (hostname or "").split(".", 1)[1] if hostname and "." in hostname else None
        axfr_hit = False
        if domain:
            axfr, _, _ = _run(["dig", f"@{asset}", "-p", str(port), "axfr", domain], timeout)
            argvs.append(f"dig @{asset} axfr {domain}")
            raw.append(f"# axfr {domain}\n" + axfr)
            records = [ln for ln in axfr.splitlines()
                       if ln and not ln.startswith(";") and "\t" in ln]
            if len(records) > 1:   # more than the SOA => transfer succeeded
                axfr_hit = True
                lines.append(f"zone transfer of {domain} succeeded: {len(records)} records")
        verdict = "confirmed" if (axfr_hit or recursion) else "inconclusive"
        return self._result(argvs, "\n".join(raw), "", 0, started,
                            verdict, _excerpt(lines) or "no DNS findings", argvs)


_MONGO = {"mongodb", "mongod"}
_MONGO_PORTS = {27017, 27018, 27019}


def _mongo_request() -> bytes:
    """An OP_MSG (2013) carrying {listDatabases:1, $db:"admin"} - a command that
    needs the listDatabases privilege, so an auth-enabled server rejects it
    unauthenticated while an open one answers. OP_MSG works on MongoDB 3.6+,
    unlike the legacy OP_QUERY the mongodb-info NSE uses (gone in 5.1+)."""
    doc = (b"\x10listDatabases\x00" + struct.pack("<i", 1)          # int32 field = 1
           + b"\x02$db\x00" + struct.pack("<i", 6) + b"admin\x00")  # string field
    doc = struct.pack("<i", len(doc) + 5) + doc + b"\x00"           # len prefix + end
    body = struct.pack("<I", 0) + b"\x00" + doc                    # flagBits, section 0
    return struct.pack("<iiii", 16 + len(body), 1, 0, 2013) + body  # msg header


def _mongo_classify(resp: bytes) -> tuple[str, str]:
    """(verdict, output) from a MongoDB wire reply. 'confirmed' only when
    listDatabases returned data with no auth; an auth demand is *not* a finding."""
    if len(resp) < 16:
        return "inconclusive", "no MongoDB wire response"
    low = resp.lower()
    if any(m in low for m in (b"requires authentication", b"not authorized",
                              b"unauthorized", b"authentication failed")):
        return "inconclusive", "MongoDB enforces authentication (access controlled)"
    if b"databases" in low or b"totalsize" in low:
        return "confirmed", "listDatabases succeeded without credentials"
    return "inconclusive", "no unauthenticated MongoDB access confirmed"


def _mongo_probe(host: str, port: int, timeout: float) -> bytes:
    """Send the OP_MSG and read back one framed reply (header says its length)."""
    try:
        with socket.create_connection((host, port), timeout) as s:
            s.settimeout(timeout)
            s.sendall(_mongo_request())
            resp = b""
            while len(resp) < 16:
                chunk = s.recv(16 - len(resp))
                if not chunk:
                    return resp
                resp += chunk
            total = struct.unpack("<i", resp[:4])[0]
            while len(resp) < total:
                chunk = s.recv(total - len(resp))
                if not chunk:
                    break
                resp += chunk
            return resp
    except OSError:
        return b""


class MongoDbUnauthAdapter(_Base):
    """Native MongoDB unauth check (no external client; Kali ships none that
    speaks the modern protocol). Supersedes the mongodb-info NSE for 3.6+."""
    id = "mongodb_unauth"
    tool = "icepick"
    title = "Unauthenticated MongoDB access"
    module = "mongodb_probe"
    ext = "bin"

    def available(self):
        return True

    def applies(self, service, port):
        return (service or "").lower() in _MONGO or port in _MONGO_PORTS

    def run(self, asset, port, service, timeout, gentle=False):
        started = _now()
        resp = _mongo_probe(asset, port, min(timeout, 15))
        verdict, output = _mongo_classify(resp)
        argv = ["mongodb-opmsg", f"{asset}:{port}", "listDatabases"]
        return self._result(argv, resp, "", 0, started, verdict, output,
                            [output])


_ELASTIC_PORTS = {9200, 9201}


def _http_get(host: str, port: int, path: str, timeout: float) -> tuple[int, str]:
    """Minimal plaintext HTTP/1.0 GET -> (status, body). (0, "") on any failure.
    shortcut: plaintext only - a TLS-secured Elasticsearch (which almost always
    also requires auth) won't parse and stays inconclusive, which is correct."""
    try:
        with socket.create_connection((host, port), timeout) as s:
            s.settimeout(timeout)
            s.sendall(f"GET {path} HTTP/1.0\r\nHost: {host}\r\n"
                      "User-Agent: icepick\r\nConnection: close\r\n\r\n".encode())
            data = b""
            while len(data) < 65536:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
    except OSError:
        return 0, ""
    head, _, body = data.partition(b"\r\n\r\n")
    m = re.match(rb"HTTP/\d\.\d (\d+)", head)
    return (int(m.group(1)) if m else 0), body.decode("utf-8", "replace")


def _elastic_classify(status: int, body: str) -> tuple[str, str]:
    """'confirmed' only when the REST API answers unauthenticated; a 401/403 (auth
    enforced) is not a finding."""
    low = body.lower()
    if "you know, for search" in low or ('"cluster_name"' in low and '"number"' in low):
        return "confirmed", "Elasticsearch REST API responded unauthenticated (GET /)"
    if status in (401, 403):
        return "inconclusive", "Elasticsearch enforces authentication"
    return "inconclusive", "no unauthenticated Elasticsearch access confirmed"


class ElasticsearchUnauthAdapter(_Base):
    """Native unauthenticated-Elasticsearch check (GET / on the REST API). Safe,
    read-only; closes the v0.6 confirmation-coverage gap for Elasticsearch."""
    id = "elasticsearch_unauth"
    tool = "icepick"
    title = "Unauthenticated Elasticsearch access"
    module = "elasticsearch_probe"
    ext = "json"

    def available(self):
        return True

    def applies(self, service, port):
        return port in _ELASTIC_PORTS or "elasticsearch" in (service or "").lower()

    def run(self, asset, port, service, timeout, gentle=False):
        started = _now()
        status, body = _http_get(asset, port, "/", min(timeout, 15))
        verdict, output = _elastic_classify(status, body)
        argv = ["http-get", f"{asset}:{port}/"]
        return self._result(argv, body[:2000], "", status, started, verdict,
                            output, [output])


# Default-credentials sweep (v0.6). Validates a small curated list of
# service-general default logins via netexec (nxc), non-destructively (auth
# only). Deliberately limited to DB/service protocols where repeated failures
# do NOT lock accounts - NOT domain SMB/LDAP/RDP/WinRM, where a sweep could lock
# out real users. shortcut: MSSQL only for now; add a protocol by extending
# _DEFAULT_CREDS + _DEFAULT_CRED_PROTO once its lockout-safety is confirmed.
_DEFAULT_CREDS: dict[str, list[tuple[str, str]]] = {
    "mssql": [("sa", ""), ("sa", "sa"), ("sa", "password"),
              ("sa", "Password1"), ("sa", "P@ssw0rd"), ("sa", "sql")],
}
_DEFAULT_CRED_PROTO: dict[object, str] = {
    "ms-sql-s": "mssql", "mssql": "mssql", "ms-sql": "mssql", 1433: "mssql",
}
# Per-protocol extra nxc flags. MSSQL `sa` is a SQL login, so nxc needs
# --local-auth or it attempts Windows/Integrated auth and never tests the SQL
# password at all.
_DEFAULT_CRED_ARGS: dict[str, list[str]] = {"mssql": ["--local-auth"]}


class DefaultCredsAdapter(_Base):
    """Confirm default/weak service credentials by actually authenticating with
    a tiny curated list (active tier). A success turns an exposed-service hint
    into a confirmed finding - the whole point of v0.6's confidence work."""
    id = "default_creds"
    tool = "nxc"
    title = "Default credentials"
    module = "default_creds"
    active = True

    def _proto(self, service, port):
        return (_DEFAULT_CRED_PROTO.get((service or "").lower())
                or _DEFAULT_CRED_PROTO.get(port))

    def applies(self, service, port):
        return self._proto(service, port) is not None

    def run(self, asset, port, service, timeout, gentle=False):
        proto = self._proto(service, port)
        creds = _DEFAULT_CREDS.get(proto, [])
        per = max(10, int(timeout / max(len(creds), 1)))
        started = _now()
        transcript: list[str] = []
        argv_used: list[str] = []
        for user, pw in creds:
            argv = ["nxc", proto, asset, "--port", str(port),
                    *_DEFAULT_CRED_ARGS.get(proto, []), "-u", user, "-p", pw]
            argv_used = argv
            out, err, code = _run(argv, per)
            transcript.append(out)
            if _nxc_success(out):
                shown = f"{proto} {user}:{pw or '<blank>'}"
                admin = " (admin)" if "Pwn3d!" in out else ""
                return self._result(argv, "\n".join(transcript), err, code, started,
                                    "confirmed", f"default credentials - {shown}{admin}",
                                    [f"{shown}{admin}"])
        return self._result(argv_used, "\n".join(transcript), "", 0, started,
                            "inconclusive", "no default credentials accepted", [])


def _nxc_success(output: str) -> bool:
    """netexec prints a '[+]' line on a successful login and '[-]' on failure."""
    return any("[+]" in ln for ln in output.splitlines())


ADAPTERS: tuple[_Base, ...] = (
    NucleiAdapter(), ContentDiscoveryAdapter(), SqlmapAdapter(), SslscanAdapter(),
    NativeTlsAdapter(), Enum4linuxAdapter(), NetexecSmbAdapter(),
    DnsReconAdapter(), ScreenshotAdapter(),
    MongoDbUnauthAdapter(), ElasticsearchUnauthAdapter(), DefaultCredsAdapter(),
)


def searchsploit_available() -> bool:
    return shutil.which("searchsploit") is not None


_SMB_ADMIN = {"IPC$", "ADMIN$", "print$"}        # noise: not loot shares
_SMB_SKIP = ("NT_STATUS", "Domain=", "blocks of size", "session setup",
             "Anonymous login", "smb:")


def smb_spider_available() -> bool:
    return shutil.which("smbclient") is not None


def mysql_databases(host: str, port: int = 3306, timeout: float = 20) -> dict:
    """List databases over an empty-root MySQL login (the confirmed weakness).
    --skip-ssl: legacy MySQL (e.g. 5.0) rejects the modern client's TLS."""
    argv = ["mysql", "-h", host, "-P", str(port), "-u", "root", "--skip-ssl",
            "-N", "-e", "show databases;"]
    started = _now()
    out, err, code = _run(argv, timeout)
    dbs = [ln.strip() for ln in out.splitlines() if ln.strip()] if code == 0 else []
    return {"dbs": dbs, "argv": argv, "raw": out + (("\n" + err) if err else ""),
            "started_at": started, "ended_at": _now(),
            "exit_code": code if code is not None else 1}


def postgres_databases(host: str, port: int = 5432, timeout: float = 20) -> dict:
    """List non-template databases over the default postgres/postgres login."""
    uri = f"postgresql://postgres:postgres@{host}:{port}/postgres"
    argv = ["psql", uri, "-At", "-c",
            "SELECT datname FROM pg_database WHERE NOT datistemplate;"]
    started = _now()
    out, err, code = _run(argv, timeout)
    dbs = [ln.strip() for ln in out.splitlines() if ln.strip()] if code == 0 else []
    return {"dbs": dbs, "argv": argv, "raw": out + (("\n" + err) if err else ""),
            "started_at": started, "ended_at": _now(),
            "exit_code": code if code is not None else 1}


def mysql_hashes(host: str, port: int = 3306, timeout: float = 20) -> dict:
    """Dump mysql.user password hashes over the empty-root login, for OFFLINE
    cracking. The hash column is authentication_string (5.7+) or password (<=5.6),
    so try the modern one and fall back. Hashcat -m 300 wants the 40-hex without
    MySQL's leading '*', so strip it."""
    def q(col: str) -> str:
        return (f"SELECT CONCAT(user,0x3a,{col}) FROM mysql.user "
                f"WHERE {col} IS NOT NULL AND {col}<>'';")
    base = ["mysql", "-h", host, "-P", str(port), "-u", "root", "--skip-ssl", "-N", "-e"]
    started = _now()
    out, err, code = _run(base + [q("authentication_string")], timeout)
    if code != 0:
        out, err, code = _run(base + [q("password")], timeout)
    rows = [ln.strip() for ln in out.splitlines() if ln.strip() and ":" in ln] if code == 0 else []
    users = [r.split(":", 1)[0] for r in rows]
    hashes_out = [h for h in (r.split(":", 1)[1].lstrip("*") for r in rows) if h]
    return {"users": users, "hashes": hashes_out, "argv": base + ["<mysql.user dump>"],
            "raw": out + (("\n" + err) if err else ""), "started_at": started,
            "ended_at": _now(), "exit_code": code if code is not None else 1}


def postgres_hashes(host: str, port: int = 5432, timeout: float = 20) -> dict:
    """Dump pg_shadow hashes over the default postgres superuser login, for OFFLINE
    cracking. pg_shadow stores 'md5<hash>'; hashcat -m 12 wants '<hash>:<user>' (the
    user is the salt) with no 'md5' prefix, so strip it."""
    uri = f"postgresql://postgres:postgres@{host}:{port}/postgres"
    argv = ["psql", uri, "-At", "-F", ":", "-c",
            "SELECT passwd, usename FROM pg_shadow WHERE passwd IS NOT NULL;"]
    started = _now()
    out, err, code = _run(argv, timeout)
    users, hashes_out = [], []
    if code == 0:
        for ln in out.splitlines():
            ln = ln.strip()
            if ":" not in ln:
                continue
            passwd, usename = ln.split(":", 1)
            if passwd.startswith("md5"):
                hashes_out.append(f"{passwd[3:]}:{usename}")   # drop 'md5' for -m 12
                users.append(usename)
    return {"users": users, "hashes": hashes_out, "argv": argv,
            "raw": out + (("\n" + err) if err else ""), "started_at": started,
            "ended_at": _now(), "exit_code": code if code is not None else 1}


def _smb_entries(ls_output: str) -> list[str]:
    """File/dir names from an `smbclient ls`, dropping headers, totals and . .."""
    names = []
    for line in ls_output.splitlines():
        s = line.strip()
        if not s or s in (".", "..") or any(s.startswith(p) or p in s for p in _SMB_SKIP):
            continue
        name = s.split("  ")[0].strip()               # first column, before the flags
        if name and name not in (".", ".."):
            names.append(name)
    return names


def smb_spider(host: str, timeout: float = 60) -> dict:
    """Anonymously list shares and their top-level contents - a direct check of
    what a null session can actually read (loot), not a suspected lead."""
    # Allow SMB1 negotiation (min protocol floor, not a force) so legacy Samba
    # hosts answer; modern servers still negotiate SMB2/3.
    nt1 = "--option=client min protocol=NT1"
    started = _now()
    out, err, code = _run(["smbclient", "-L", f"//{host}", "-N", "-g", nt1], timeout)
    shares = []
    for line in out.splitlines():
        parts = line.split("|")                        # -g: Disk|name|comment
        if len(parts) >= 2 and parts[0].strip() == "Disk":
            name = parts[1].strip()
            if name and name not in _SMB_ADMIN:
                shares.append(name)
    readable: dict[str, list[str]] = {}
    raws = [f"# shares\n{out}\n{err}"]
    for sh in shares[:10]:
        o, e, _ = _run(["smbclient", f"//{host}/{sh}", "-N", nt1, "-c", "ls"], timeout)
        raws.append(f"# //{host}/{sh}\n{o}\n{e}")
        if "NT_STATUS_ACCESS_DENIED" in (o + e) or "NT_STATUS_LOGON_FAILURE" in (o + e):
            continue
        entries = _smb_entries(o)
        if entries:
            readable[sh] = entries
    return {"shares": shares, "readable": readable, "raw": "\n".join(raws),
            "argv": ["smbclient", "-L", f"//{host}", "-N"],
            "started_at": started, "ended_at": _now(),
            "exit_code": code if code is not None else 1}


def _edb_term(product: str, version: str) -> str:
    """product + major.minor - specific enough to be relevant, loose enough to
    match titles (which rarely carry the full patch version)."""
    m = re.match(r"\d+(?:\.\d+)?", (version or "").strip())
    ver = m.group(0) if m else ""
    return f"{product} {ver}".strip()


def _primary_token(product: str) -> str:
    """The longest alphabetic token of a product name - its most identifying word
    (NTP, Apache, BIND, OpenSSH). Used to word-anchor searchsploit relevance."""
    toks = re.findall(r"[A-Za-z]{2,}", product or "")
    return max(toks, key=len) if toks else ""


def _relevant_hit(title: str, token: str) -> bool:
    """A searchsploit hit is relevant only if its title carries the product's
    primary token as a whole word - so a bare 'NTP' query stops matching 'NNTP',
    'Blat ... NNTP Mailer' or unrelated 'Adobe Flash' rows (the FP class seen in
    real runs). Precision over recall: a public-exploit lead must be trustworthy."""
    return bool(token) and re.search(rf"\b{re.escape(token)}\b", title, re.I) is not None


def _version_relevant(title: str, target_major: str | None) -> bool:
    """Drop a hit whose title names only other major version(s) than the target
    (e.g. 'Apache Tomcat mod_jk 1.2.20' for Apache 2.2.8). Titles with no version
    token stay (can't tell); a shared major keeps the hit."""
    if not target_major:
        return True
    majors = re.findall(r"\b(\d+)\.\d", title)
    return not majors or target_major in majors


def searchsploit(product: str, version: str, timeout: float = 60) -> dict:
    """Offline Exploit-DB lookup for a product+version. A *lead* on the suspected
    version, never proof the service is vulnerable. Returns hits + provenance."""
    argv = ["searchsploit", "--json", _edb_term(product, version)]
    started = _now()
    out, err, code = _run(argv, timeout)
    token = _primary_token(product)
    tmaj = re.match(r"(\d+)", (version or "").strip())
    tmaj = tmaj.group(1) if tmaj else None
    hits: list[dict] = []
    try:
        for r in (json.loads(out).get("RESULTS_EXPLOIT") or []):
            title = r.get("Title", "")
            if not _relevant_hit(title, token):      # drop substring false positives
                continue
            if not _version_relevant(title, tmaj):   # drop a different major version
                continue
            hits.append({"title": title, "id": r.get("EDB-ID", ""),
                         "path": r.get("Path", ""), "type": (r.get("Type") or "").lower()})
    except json.JSONDecodeError:
        pass
    return {"hits": hits, "argv": argv, "raw": out, "stderr": err,
            "exit_code": code if code is not None else 1,
            "started_at": started, "ended_at": _now()}


def select_adapters(service: str, port: int, confirm: bool) -> list[_Base]:
    """Installed, applicable adapters (active ones only when confirm=True)."""
    sel = [a for a in ADAPTERS if a.applies(service, port)
           and (confirm or not a.active) and a.available()]
    ids = {a.id for a in sel}
    # Native TLS is a fallback for when sslscan is absent; running both just
    # yields two findings for one endpoint, so drop it when sslscan is present.
    if "sslscan" in ids:
        sel = [a for a in sel if a.id != "tls_native"]
    # nmap labels WinRM (5985/5986/47001) as http/https, but dirbusting and SQLi
    # crawling a SOAP endpoint is pure noise; TLS and nuclei still carry signal.
    if port in _WINRM_PORTS:
        sel = [a for a in sel if a.id not in _WINRM_DROP]
    return sel


def missing_adapters(service: str, port: int, confirm: bool) -> list[str]:
    """Names of applicable adapters whose tool is NOT installed (for a warning)."""
    return [a.tool for a in ADAPTERS if a.applies(service, port)
            and (confirm or not a.active) and not a.available()]
