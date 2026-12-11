"""Initial web reconnaissance - the v0.4 `recon_web` capability (Neon Mirage).

Native HTTP probing (stdlib only, no external tools): per discovered web service
it captures an HTTP fingerprint, analyses security headers, probes a small
curated list of interesting paths, and checks allowed methods (incl. WebDAV).
Results enrich the service observation and feed the findings engine.

This is *initial* reconnaissance, not a web vulnerability scanner: it reports
what is exposed, never exploits it.
"""
from __future__ import annotations

import http.client
import re
import ssl

_UA = "IcePick/0.4 (web-recon)"
_BODY_CAP = 65536  # bytes of body to read for title/tech detection

WEB_SERVICE_NAMES = {"http", "https", "http-proxy", "http-alt", "https-alt",
                     "ssl/http", "ajp13"}
# nmap often mislabels modern servers (e.g. a Node/Express SPA shows as "ppp"),
# so we also treat common web ports as candidates and let the HTTP probe decide.
COMMON_WEB_PORTS = {80, 443, 591, 3000, 3001, 4200, 5000, 8000, 8008, 8080,
                    8081, 8088, 8443, 8888, 9000, 9090}
_TLS_SERVICES = {"https", "https-alt", "ssl/http"}
_TLS_PORTS = {443, 8443, 9443}

# Security headers to check. HSTS only matters over TLS.
_SEC_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "CSP",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}

# Curated, low-noise path list (not dirbusting). Known vulnerable app roots on
# Metasploitable included deliberately.
INTERESTING_PATHS = [
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
    "/.git/HEAD", "/.git/config", "/.svn/entries", "/.env", "/.htaccess",
    "/server-status", "/server-info", "/phpinfo.php", "/phpMyAdmin/",
    "/dvwa/", "/mutillidae/", "/twiki/", "/dav/", "/webdav/", "/ftp/",
    "/manager/html", "/api/", "/rest/", "/backup/", "/test/",
    # API docs / specs
    "/api-docs", "/swagger.json", "/swagger-ui.html", "/v2/api-docs",
    "/openapi.json",
    # Spring Boot actuator (env/heapdump can leak secrets)
    "/actuator", "/actuator/health", "/actuator/env", "/actuator/heapdump",
]

# Server-generated directory-listing markers (Apache/nginx/Python http.server).
_DIR_LISTING_RE = re.compile(
    r"<title>\s*(?:Index of|Directory listing for|listing directory)\b"
    r"|>\s*Parent Directory\s*<", re.I)


def is_directory_listing(body) -> bool:
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    return bool(_DIR_LISTING_RE.search(body or ""))


# Extra paths probed only when the matching framework is detected (keyed on the
# labels detect_tech emits), so we don't fire framework-specific requests at every
# host - important for large scopes. High-value ones are classified in findings.py.
FRAMEWORK_PATHS: dict[str, list[str]] = {
    "WordPress": ["/wp-login.php", "/xmlrpc.php", "/wp-json/wp/v2/users",
                  "/wp-config.php.bak", "/wp-config.php~", "/wp-content/debug.log"],
    "Drupal": ["/CHANGELOG.txt", "/user/login"],
    "Joomla": ["/administrator/", "/configuration.php.bak"],
    "Apache Tomcat": ["/host-manager/html", "/examples/"],
    "ASP.NET": ["/elmah.axd", "/trace.axd", "/web.config"],
    "PHP": ["/composer.json", "/vendor/composer/installed.json"],
    "Angular": ["/main.js.map", "/ngsw.json"],
    "React": ["/static/js/main.js.map"],
    "Vue.js": ["/js/app.js.map"],
}


def framework_paths(tech: list[str]) -> list[str]:
    out: list[str] = []
    for t in tech:
        out += FRAMEWORK_PATHS.get(t, [])
    return out

_DANGEROUS_METHODS = {"PUT", "DELETE", "CONNECT", "TRACE", "TRACK",
                      "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK"}

# tech signature: (where, needle_lower) -> label. where in {server, powered, cookie, body}
_TECH_SIGNATURES = [
    ("server", "apache", "Apache"),
    ("server", "nginx", "nginx"),
    ("server", "iis", "Microsoft-IIS"),
    ("server", "coyote", "Apache Tomcat"),
    ("server", "tomcat", "Apache Tomcat"),
    ("powered", "php", "PHP"),
    ("powered", "asp.net", "ASP.NET"),
    ("powered", "express", "Express/Node.js"),
    ("cookie", "phpsessid", "PHP"),
    ("cookie", "jsessionid", "Java/Servlet"),
    ("cookie", "asp.net_sessionid", "ASP.NET"),
    ("cookie", "ci_session", "CodeIgniter"),
    ("body", "wp-content", "WordPress"),
    ("body", "drupal", "Drupal"),
    ("body", "joomla", "Joomla"),
    ("body", "<app-root", "Angular"),
    ("body", "ng-version", "Angular"),
    ("body", "data-reactroot", "React"),
    ("body", "__next_data__", "Next.js"),
    ("body", "data-v-app", "Vue.js"),
]


# WinRM / WS-Management (Microsoft HTTPAPI) speak HTTP but are SOAP management
# endpoints, not browsable web apps - treating them as web yields a bogus
# "cleartext HTTP" finding and wasted web scanning. TLS on 5986 is still covered
# by the sslscan/tls_native adapters, which select independently of this.
WINRM_PORTS = {5985, 5986, 47001}


def is_winrm(obs: dict) -> bool:
    return (obs.get("port") in WINRM_PORTS
            or "httpapi" in (obs.get("product") or "").lower())


def is_web_service(service: str, port: int) -> bool:
    if port in WINRM_PORTS:
        return False
    return (service or "").lower() in WEB_SERVICE_NAMES or port in COMMON_WEB_PORTS


def _use_tls(service: str, port: int) -> bool:
    return (service or "").lower() in _TLS_SERVICES or port in _TLS_PORTS


def _request(host: str, port: int, use_tls: bool, method: str, path: str,
             timeout: float) -> tuple[int | None, dict, bytes]:
    """One HTTP request. Returns (status|None, headers_lowercased, body)."""
    conn = None
    try:
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # lab self-signed certs
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.request(method, path, headers={"User-Agent": _UA, "Accept": "*/*",
                                            "Connection": "close"})
        resp = conn.getresponse()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        body = resp.read(_BODY_CAP) if method == "GET" else b""
        return resp.status, headers, body
    except (TimeoutError, OSError, http.client.HTTPException, ssl.SSLError):
        return None, {}, b""
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


def extract_title(body: bytes) -> str | None:
    m = re.search(rb"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    if not m:
        return None
    return " ".join(m.group(1).decode("latin-1", "replace").split())[:200] or None


def detect_tech(headers: dict, body: bytes) -> list[str]:
    server = (headers.get("server") or "").lower()
    powered = (headers.get("x-powered-by") or "").lower()
    cookie = (headers.get("set-cookie") or "").lower()
    text = body[:_BODY_CAP].decode("latin-1", "replace").lower()
    found: list[str] = []
    for where, needle, label in _TECH_SIGNATURES:
        hay = {"server": server, "powered": powered, "cookie": cookie, "body": text}[where]
        if needle in hay and label not in found:
            found.append(label)
    return found


def analyze_headers(headers: dict, use_tls: bool) -> dict:
    present, missing = [], []
    for key, label in _SEC_HEADERS.items():
        if key == "strict-transport-security" and not use_tls:
            continue  # HSTS is meaningful only over TLS
        (present if key in headers else missing).append(label)
    return {"present": present, "missing": missing}


def dangerous_methods(allow_header: str | None) -> list[str]:
    if not allow_header:
        return []
    allowed = {m.strip().upper() for m in allow_header.split(",") if m.strip()}
    return sorted(allowed & _DANGEROUS_METHODS)


def path_is_distinct(status: int, body: bytes,
                     base_status: int | None, base_len: int) -> bool:
    """True if a probed path differs from the server's catch-all baseline.

    SPAs and soft-404 servers answer 200 (same body) for unknown paths, so a
    bare "not 404" test yields false positives. A path counts only if its
    status differs from the baseline, or (same status) its body size does.
    """
    if status == 404:
        return False
    if base_status is None:          # baseline itself failed; fall back to not-404
        return True
    if status != base_status:
        return True
    # shortcut: length-only comparison (cheap, SPA indexes are identical bytes);
    # upgrade to a content hash if a target returns same-length distinct pages.
    return abs(len(body) - base_len) > max(48, int(0.02 * max(len(body), base_len)))


def sniff_http(asset: str, port: int, timeout: float = 5.0) -> str | None:
    """Detect HTTP(S) on a port by probing it, not by guessing from its number.

    Returns 'https'/'http' if the port answers an HTTP request, else None - so a
    web app on a non-standard port (e.g. a UI on :9091) is still classified.
    """
    order = (True, False) if port in _TLS_PORTS else (False, True)
    for use_tls in order:
        status, _, _ = _request(asset, port, use_tls, "GET", "/", timeout)
        if status is not None:
            return "https" if use_tls else "http"
    return None


def has_injectable_surface(web: dict) -> bool:
    """True when a web-recon result shows something sqlmap could test: an HTML
    form on the landing page, or a discovered path with a query string. Lets the
    engine skip sqlmap against static sites with no injectable surface."""
    return bool(web.get("forms")) or any(
        "?" in (p.get("path") or "") for p in web.get("paths") or [])


def recon_service(asset: str, port: int, service: str, timeout: float = 5.0,
                  paths: list[str] | None = None) -> dict:
    """Probe one web service. Returns a web-data dict (may mark unreachable)."""
    use_tls = _use_tls(service, port)
    scheme = "https" if use_tls else "http"
    url = f"{scheme}://{asset}:{port}/"

    status, headers, body = _request(asset, port, use_tls, "GET", "/", timeout)
    if status is None:
        return {"url": url, "reachable": False}

    opt_status, opt_headers, _ = _request(asset, port, use_tls, "OPTIONS", "/", timeout)
    allow = opt_headers.get("allow") or opt_headers.get("public")

    # Baseline from a path that cannot exist, to detect SPA/soft-404 catch-alls.
    base_status, _, base_body = _request(
        asset, port, use_tls, "GET", "/icepick-no-such-path-9z8y7x", timeout)
    base_len = len(base_body)

    tech = detect_tech(headers, body)
    found_paths = []
    dir_listing = ["/"] if is_directory_listing(body) else []
    if paths is not None:
        probe = paths
    else:
        probe = list(dict.fromkeys(INTERESTING_PATHS + framework_paths(tech)))
    for p in probe:
        st, _, pbody = _request(asset, port, use_tls, "GET", p, timeout)
        if st is not None and path_is_distinct(st, pbody, base_status, base_len):
            found_paths.append({"path": p, "status": st, "length": len(pbody)})
            if is_directory_listing(pbody):
                dir_listing.append(p)

    cookies = headers.get("set-cookie")
    return {
        "url": url, "reachable": True, "status": status,
        "title": extract_title(body),
        "server": headers.get("server"),
        "powered_by": headers.get("x-powered-by"),
        "location": headers.get("location"),
        "cookies": [cookies] if cookies else [],
        "tech": tech,
        "security_headers": analyze_headers(headers, use_tls),
        "methods": {"allow": allow, "dangerous": dangerous_methods(allow)},
        "path_baseline": {"status": base_status, "length": base_len},
        "paths": found_paths,
        "directory_listing": dir_listing,
        # Does the landing page carry an HTML form? sqlmap has nothing to inject
        # without a form or query parameter, so this gates it off static sites.
        "forms": bool(re.search(rb"<form", body, re.I)),
    }
