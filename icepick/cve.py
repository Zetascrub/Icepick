"""Offline version→CVE matching against a bundled NVD catalog (v0.5 deepen).

Reads the product + version a service advertises (nmap CPE/product, HTTP Server
header, SSH banner) and matches it against ``icepick/data/nvd_catalog.db`` - version
ranges distilled from the NVD 2.0 feed. Deliberately declarative and offline:
no code execution, no live API dependency at match time (``import nvd`` refreshes
the catalog separately).

Matching is banner-based, so a hit is a *hint*, not a confirmed vulnerability
(design §8): a distribution may backport a fix while keeping the old version
string. Findings built from this carry suspected/not_verified status; the v0.5
`check` layer can later confirm a specific one.

NVD data is US-government public domain, so the catalog ships in the repo and
needs no vendor licence. No third-party plugin content is used here.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
from pathlib import Path

_DEFAULT_DB = str(Path(__file__).resolve().parent / "data" / "nvd_catalog.db")
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Products CVE-bearing services commonly expose; the default `import nvd` set.
DEFAULT_KEYWORDS = [
    "nginx", "apache http server", "apache tomcat", "lighttpd", "squid", "haproxy",
    "openssh", "openssl", "vsftpd", "proftpd", "pure-ftpd",
    "dovecot", "postfix", "exim", "sendmail",
    "mysql", "mariadb", "postgresql", "redis", "memcached", "mongodb",
    "samba", "isc bind", "openldap", "php",
]

# CPE vendor:product -> catalog key. The catalog keys on the raw CPE product
# token, with one exception that matters: Apache httpd CVEs are stored under
# "apache", but nmap reports cpe:/a:apache:http_server.
CPE_PRODUCT = {"apache:http_server": "apache"}

# Friendly display names for products whose plain capitalisation reads wrong.
_PRODUCT_DISPLAY = {
    "openssh": "OpenSSH", "openssl": "OpenSSL", "nginx": "nginx", "php": "PHP",
    "mysql": "MySQL", "mariadb": "MariaDB", "postgresql": "PostgreSQL",
    "bind": "BIND", "openldap": "OpenLDAP", "vsftpd": "vsftpd", "proftpd": "ProFTPD",
    "apache": "Apache httpd", "samba": "Samba", "dovecot": "Dovecot",
    "haproxy": "HAProxy", "lighttpd": "lighttpd", "exim": "Exim", "postfix": "Postfix",
    "tomcat": "Apache Tomcat", "squid": "Squid",
}

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def normalize_cpe_product(vendor: str, product: str) -> str:
    """CPE vendor:product -> the catalog's product key (raw token, few aliases)."""
    return CPE_PRODUCT.get(f"{vendor}:{product}".lower(), product.lower())


def _display(product: str) -> str:
    return _PRODUCT_DISPLAY.get(product.lower(), product[:1].upper() + product[1:])


def _norm_severity(sev: str | None) -> str:
    s = (sev or "").lower()
    return "informational" if s in ("", "info", "none", "unknown") else s


# --- version comparison -----------------------------------------------------

def _ver_tuple(v: str) -> tuple[int, ...]:
    # shortcut: integer groups only ("8.2p1" -> (8,2,1)); good enough to order
    # releases. Revisit if epochs/letter releases ever need exact ranking.
    nums = tuple(int(x) for x in re.findall(r"\d+", v))
    return nums or (0,)


def _cmp(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def _has_lower_bound(constraints: str) -> bool:
    return any(c.strip().startswith((">", ">=")) for c in constraints.split(","))


def _has_upper_bound(constraints: str) -> bool:
    """Only an advisory with a fixed-in version (``<``/``<=``/``==``) is
    actionable; open-ended ``>=X`` ranges match every modern release and are
    config/feature notes, not 'upgrade past this to fix'. Drop them."""
    return any(c.strip().startswith(("<", "==")) for c in constraints.split(","))


def _satisfies(version: str, constraints: str) -> bool:
    vt = _ver_tuple(version)
    for raw in constraints.split(","):
        m = re.match(r"\s*(<=|>=|==|<|>)\s*(.+?)\s*$", raw)
        if not m:
            return False
        op, ref = m.group(1), _ver_tuple(m.group(2))
        c = _cmp(vt, ref)
        if not {"<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0, "==": c == 0}[op]:
            return False
    return True


def _title_floor(title: str) -> tuple[int, ...] | None:
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+|x))?", title or "")
    if not m:
        return None
    patch = m.group(3)
    return (int(m.group(1)), int(m.group(2)), 0 if patch in (None, "x") else int(patch))


def _branch_ok(version: str, affected: str, title: str) -> bool:
    """Guard ``<X``-only advisories (no lower bound) against matching an ancient
    unrelated branch, using the version in the advisory title as a floor."""
    if _has_lower_bound(affected):
        return True
    floor = _title_floor(title)
    return floor is None or _cmp(_ver_tuple(version), floor) >= 0


def _highest_fixed(sigs: list[dict]) -> str | None:
    best: str | None = None
    best_t: tuple[int, ...] | None = None
    for s in sigs:
        for m in re.finditer(r"<=?\s*([0-9][\w.\-]*)", s.get("affected", "") or ""):
            t = _ver_tuple(m.group(1))
            if best_t is None or _cmp(t, best_t) > 0:
                best_t, best = t, m.group(1)
    return best


_DISTRO_VER_SUFFIX = re.compile(
    r"[-+~].*?(ubuntu|debian|deb\d|dfsg|build|bpo|raspbian|lenny|squeeze|wheezy|jessie|"
    r"stretch|buster|bullseye|bookworm|precise|trusty|xenial|bionic|focal|jammy|noble)"
    r".*$", re.IGNORECASE)


def _clean_version(version: str) -> str:
    """Strip a trailing distro/package revision for display ("5.0.51a-3ubuntu5")."""
    return _DISTRO_VER_SUFFIX.sub("", version).strip() or version


# Distro package revision at which a CVE's backported fix landed, keyed
# CVE -> upstream version -> distro. Distros ship the fix without bumping the
# upstream version, so a version-only match false-positives without this.
# shortcut: regreSSHion only; extend per advisory as coverage grows.
_DISTRO_BACKPORTS = {
    "CVE-2024-6387": {
        "9.6p1": {"Ubuntu": "3ubuntu13.3"},
        "8.9p1": {"Ubuntu": "3ubuntu0.10"},
        "9.2p1": {"Debian": "2+deb12u3"},
    },
}
_DISTRO_RE = re.compile(r"\b(Ubuntu|Debian|Raspbian)[-\s]([0-9][\w.+~:]*)", re.IGNORECASE)


def _backport_status(cves: list[str], version: str, banner: str) -> str:
    """'patched' (drop), 'unknown' (distro build, no entry - keep, low confidence)
    or 'vulnerable' (upstream banner, or a distro revision below the fixed one)."""
    m = _DISTRO_RE.search(banner or "")
    if not m:
        return "vulnerable"
    distro, rev = m.group(1).capitalize(), m.group(2)
    fixed = next((_DISTRO_BACKPORTS.get(c, {}).get(version, {}).get(distro)
                  for c in cves if _DISTRO_BACKPORTS.get(c, {}).get(version, {}).get(distro)),
                 None)
    if fixed is None:
        return "unknown"
    return "patched" if _cmp(_ver_tuple(rev), _ver_tuple(fixed)) >= 0 else "vulnerable"


# --- product detection ------------------------------------------------------

_PRODUCT_PATTERNS = {
    "nginx": re.compile(r"nginx/(\d[\w.]*)", re.IGNORECASE),
    "apache": re.compile(r"Apache/(\d[\w.]*)", re.IGNORECASE),
    "openssh": re.compile(r"OpenSSH[_/](\d[\w.]*)", re.IGNORECASE),
    "php": re.compile(r"PHP/(\d[\w.]*)", re.IGNORECASE),
    "openssl": re.compile(r"OpenSSL/(\d[\w.]*)", re.IGNORECASE),
    "lighttpd": re.compile(r"lighttpd/(\d[\w.]*)", re.IGNORECASE),
    "proftpd": re.compile(r"ProFTPD\s+(\d[\w.]*)", re.IGNORECASE),
}
_RE_CPE = re.compile(r"cpe:/a:([a-z0-9_.\-]+):([a-z0-9_.\-]+)(?::([^:*]+))?", re.IGNORECASE)


def _detect_from_banner(text: str) -> list[tuple[str, str]]:
    return [(p, m.group(1)) for p, pat in _PRODUCT_PATTERNS.items()
            if (m := pat.search(text or ""))]


def _products_from_cpe(cpes: list[str], fallback_version: str | None) -> list[tuple[str, str]]:
    out = []
    for cpe in cpes:
        m = _RE_CPE.match(cpe or "")
        if not m:
            continue
        name = normalize_cpe_product(m.group(1), m.group(2))
        version = m.group(3) or fallback_version
        if name and version:
            out.append((name, version))
    return out


def _normalize_version(v: str | None) -> str | None:
    """Leading clean version token from a raw nmap version string.

    nmap reports noisy versions: "4.7p1 Debian 8ubuntu1", ranges "8.3.0 - 8.3.7",
    or "3.X - 4.X". Take the first numeric-dotted token (with an optional letter
    release like p1/a) so one service yields one version, not several variants.
    """
    if not v:
        return None
    # "3.X - 4.X" is a major-only range (nmap couldn't pin the version), not a
    # version. Taking the low end ("3") matches every CVE ever filed -> unknown.
    if re.search(r"\d+\.[xX](?:\D|$)", v):
        return None
    m = re.match(r"\d+(?:\.\d+)*(?:[a-z]\d*)?", v.strip())
    return m.group(0) if m else None


def products_from_obs(obs: dict) -> list[tuple[str, str]]:
    """At most one (catalog-product, normalised version) per product, preferring
    the CPE (most reliable), then the banner, then nmap's free-text product."""
    chosen: dict[str, str] = {}
    text_low = (obs.get("product") or "").lower()
    # Apache Tomcat's HTTP connector reports as "...Coyote JSP engine" with the
    # connector version (e.g. 1.1), which is not a Tomcat release and must never
    # be matched as Apache httpd or as a Tomcat version.
    coyote = "coyote" in text_low

    def _add(product: str, version: str | None) -> None:
        if coyote and product in ("apache", "tomcat"):
            return
        nv = _normalize_version(version)
        if product and nv and product not in chosen:  # first writer wins
            chosen[product] = nv

    version = obs.get("version")
    for p, v in _products_from_cpe(obs.get("cpes") or [], version):
        _add(p, v)
    for p, v in _detect_from_banner(obs.get("banner") or ""):
        _add(p, v)
    # nmap free-text product: map multi-word names ("Apache Tomcat") rather than
    # taking the first token, which would turn "Apache Tomcat" into Apache httpd.
    if "tomcat" in text_low:
        _add("tomcat", version)
    elif text_low.split():
        _add(normalize_cpe_product("", text_low.split()[0]), version)
    return list(chosen.items())


# --- catalog reader ---------------------------------------------------------

def _resolve(db_path: str | None) -> str:
    return db_path or os.environ.get("ICEPICK_NVD_DB") or _DEFAULT_DB


def signatures_for(product: str, db_path: str | None = None) -> list[dict]:
    """All catalog signatures for a product: {affected, cves, severity, title, cvss}."""
    path = _resolve(db_path)
    if not Path(path).exists():
        return []
    try:
        con = sqlite3.connect(path)
        rows = con.execute(
            "SELECT affected, cves, severity, title, cvss FROM signatures WHERE product=?",
            (product.lower(),)).fetchall()
        con.close()
    except sqlite3.Error:
        return []
    return [{"affected": r[0], "cves": json.loads(r[1] or "[]"),
             "severity": r[2], "title": r[3], "cvss": r[4]} for r in rows]


# High-signal built-in fallback for when no catalog db is present. Kept small and
# hand-authored (our own words); the shipped NVD db supersedes it when available.
_BUILTIN = [
    {"product": "openssh", "affected": "<7.7", "cves": ["CVE-2018-15473"],
     "severity": "medium", "cvss": 5.3, "title": "OpenSSH username enumeration"},
    {"product": "openssh", "affected": ">=8.5p1,<9.8p1", "cves": ["CVE-2024-6387"],
     "severity": "high", "cvss": 8.1, "title": "OpenSSH regreSSHion remote code execution"},
    {"product": "apache", "affected": "==2.4.49", "cves": ["CVE-2021-41773"],
     "severity": "critical", "cvss": 9.8, "title": "Apache httpd path traversal / RCE"},
    {"product": "vsftpd", "affected": "==2.3.4", "cves": ["CVE-2011-2523"],
     "severity": "critical", "cvss": 10.0, "title": "vsftpd 2.3.4 backdoor"},
]


def signatures_for_version(product: str, version: str, db_path: str | None = None) -> list[dict]:
    """Catalog (or built-in fallback) signatures whose range covers *version*."""
    catalog = signatures_for(product, db_path)
    source = catalog or [s for s in _BUILTIN if s["product"] == product]
    return [s for s in source
            if _has_upper_bound(s["affected"]) and _satisfies(version, s["affected"])
            and _branch_ok(version, s["affected"], s.get("title") or "")]


def cve_report(product: str, version: str, banner: str = "",
               db_path: str | None = None) -> dict | None:
    """Consolidate every CVE matching one product+version into one finding's worth
    of fields, or None if nothing survives the distro-backport filter."""
    matched = signatures_for_version(product, version, db_path)
    entries: list[dict] = []
    seen: set[str] = set()
    for sig in matched:
        for cve in sig.get("cves") or []:
            if not str(cve).startswith("CVE-") or cve in seen:
                continue
            if _backport_status([cve], version, banner) == "patched":
                continue
            seen.add(cve)
            entries.append({"cve": cve, "severity": _norm_severity(sig.get("severity")),
                            "cvss": sig.get("cvss")})
    if not entries:
        return None
    entries.sort(key=lambda e: (_SEV_ORDER.get(e["severity"], 4), -(e["cvss"] or 0)))
    top = entries[0]
    disp, dv = _display(product), _clean_version(version)
    fixed = _highest_fixed(matched)
    n = len(entries)
    if n == 1:
        title = f"{disp} {dv} - {top['cve']}"
    else:
        title = (f"{disp} {dv} < {fixed} - {n} known vulnerabilities" if fixed
                 else f"{disp} {dv} - {n} known vulnerabilities")
    rec = (f"Upgrade {disp} to {fixed} or later." if fixed
           else f"Upgrade {disp} past the affected version range(s).")
    rec += (" Distributions often backport fixes without changing the banner, so "
            "confirm the installed package version before relying on this.")
    worst = f"worst {top['cve']}" + (f" (CVSS {top['cvss']})" if top["cvss"] else "")
    return {
        "signature": f"{product} {dv}", "severity": top["severity"], "title": title,
        "recommendation": rec, "references": [e["cve"] for e in entries],
        "detail": f"{n} CVE{'s' if n != 1 else ''}; {worst}", "fixed": fixed,
    }


def observation_cves(obs: dict, db_path: str | None = None) -> list[dict]:
    """CVE reports for every distinct product+version an observation advertises."""
    out, seen = [], set()
    banner = obs.get("banner") or ""
    for product, version in products_from_obs(obs):
        if not product or not version or (product, version) in seen:
            continue
        seen.add((product, version))
        rep = cve_report(product, version, banner, db_path)
        if rep:
            out.append(rep)
    return out


# --- catalog builder (`icepick import nvd`) ---------------------------------

def _connect(db_path: str) -> sqlite3.Connection:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db_path)
    con.execute("CREATE TABLE IF NOT EXISTS signatures("
                "product TEXT, affected TEXT, cves TEXT, severity TEXT, cvss REAL, title TEXT)")
    con.execute("CREATE INDEX IF NOT EXISTS idx_sig_product ON signatures(product)")
    return con


def _sev_from_score(score: float | None) -> str:
    if not score:
        return "informational"
    return ("critical" if score >= 9 else "high" if score >= 7
            else "medium" if score >= 4 else "low")


def _cvss(cve: dict) -> tuple[str, float | None]:
    metrics = cve.get("metrics", {}) or {}
    for key in ("cvssMetricV31", "cvssMetricV30"):
        if metrics.get(key):
            d = metrics[key][0].get("cvssData", {})
            score = d.get("baseScore")
            return (_norm_severity(d.get("baseSeverity")) or _sev_from_score(score), score)
    if metrics.get("cvssMetricV2"):
        score = metrics["cvssMetricV2"][0].get("cvssData", {}).get("baseScore")
        return (_sev_from_score(score), score)
    return ("informational", None)


def _criteria_version(criteria: str) -> str | None:
    f = criteria.split(":")
    return f[5] if len(f) >= 6 and f[5] not in ("*", "-", "") else None


def cpe_match_to_affected(match: dict) -> str | None:
    """One NVD cpeMatch -> an `affected` constraint string, or None if unusable."""
    if not match.get("vulnerable", True):
        return None
    parts: list[str] = []
    si, se = match.get("versionStartIncluding"), match.get("versionStartExcluding")
    ei, ee = match.get("versionEndIncluding"), match.get("versionEndExcluding")
    if si:
        parts.append(f">={si}")
    elif se:
        parts.append(f">{se}")
    if ee:
        parts.append(f"<{ee}")
    elif ei:
        parts.append(f"<={ei}")
    if not parts:
        ver = _criteria_version(match.get("criteria", ""))
        return f"=={ver}" if ver else None
    if not any(p[0] == "<" or p.startswith("==") for p in parts):
        return None  # no upper bound -> unusable
    if not any(p[0] == ">" for p in parts):
        parts.insert(0, ">=0")
    return ",".join(parts)


def cve_to_signatures(entry: dict) -> list[dict]:
    """NVD 2.0 vulnerability entry -> version-range signatures (one per product range)."""
    cve = entry.get("cve", entry)
    cid = cve.get("id")
    if not cid:
        return []
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    severity, score = _cvss(cve)
    out: dict[tuple[str, str], dict] = {}
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for match in node.get("cpeMatch", []):
                f = match.get("criteria", "").split(":")
                if len(f) < 5 or f[0] != "cpe" or f[2] != "a":  # applications only
                    continue
                affected = cpe_match_to_affected(match)
                if not affected:
                    continue
                product = normalize_cpe_product(f[3], f[4])
                out.setdefault((product, affected), {
                    "product": product, "affected": affected, "cves": [cid],
                    "severity": severity, "cvss": score, "title": (desc[:160] or cid)})
    return list(out.values())


def build(cves, db_path: str | None = None, replace: bool = True) -> int:
    """Write signatures distilled from NVD entries into the catalog db."""
    con = _connect(_resolve(db_path))
    if replace:
        con.execute("DELETE FROM signatures")
    n = 0
    for entry in cves:
        for sig in cve_to_signatures(entry):
            con.execute("INSERT INTO signatures VALUES (?,?,?,?,?,?)",
                        (sig["product"], sig["affected"], json.dumps(sig["cves"]),
                         sig["severity"], sig["cvss"], sig["title"]))
            n += 1
    con.commit()
    con.close()
    return n


def fetch_nvd(keyword: str | None = None, api_key: str | None = None,
              max_results: int | None = None):
    """Yield NVD 2.0 vulnerability entries for a keyword (paginated, rate-limited)."""
    import time

    import httpx  # lazy: only `import nvd` needs it, not the match path
    headers = {"apiKey": api_key} if api_key else {}
    delay = 0.6 if api_key else 6.0  # NVD: 50 req/30s with a key, 5 without
    start, got = 0, 0
    with httpx.Client(timeout=60.0, headers=headers) as client:
        while True:
            params = {"resultsPerPage": 2000, "startIndex": start}
            if keyword:
                params["keywordSearch"] = keyword
            resp = client.get(NVD_API, params=params)
            if resp.status_code in (403, 429):
                time.sleep(delay * 3)
                continue
            resp.raise_for_status()
            data = resp.json()
            batch = data.get("vulnerabilities", [])
            if not batch:
                break
            for entry in batch:
                yield entry
                got += 1
                if max_results and got >= max_results:
                    return
            start += len(batch)
            if start >= data.get("totalResults", 0):
                break
            time.sleep(delay)
