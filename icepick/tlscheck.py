"""Native TLS/certificate inspection (stdlib ``ssl`` only).

Baseline TLS hygiene with no external tool: certificate trust / expiry / self-signed
and which TLS protocol versions the service negotiates. Exhaustive cipher-suite and
legacy-protocol enumeration is left to sslscan (its own adapter, when installed),
because a pure-stdlib client can only speak what the host's OpenSSL permits — so a
version we cannot even offer is reported as unknown (None), never as "absent".
"""
from __future__ import annotations

import datetime
import socket
import ssl

_PROTOCOLS = [
    ("SSLv3", getattr(ssl.TLSVersion, "SSLv3", None)),
    ("TLSv1.0", ssl.TLSVersion.TLSv1),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
]
_DEPRECATED = {"SSLv3", "TLSv1.0", "TLSv1.1"}


def inspect(host: str, port: int, timeout: float = 6.0) -> dict:
    data: dict = {"host": host, "port": port, "reachable": False,
                  "cert": None, "protocols": {}, "negotiated": None}
    neg = _negotiate(host, port, timeout)
    if neg is None:
        return data
    data["reachable"] = True
    data["negotiated"] = {"protocol": neg[0], "cipher": neg[1]}
    data["cert"] = _cert(host, port, timeout)
    data["protocols"] = _protocols(host, port, timeout)
    return data


def _permissive() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _negotiate(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout) as s:
            with _permissive().wrap_socket(s, server_hostname=str(host)) as ss:
                c = ss.cipher()
                return (ss.version(), c[0] if c else None)
    except (OSError, ssl.SSLError):
        return None


def _cert(host, port, timeout) -> dict:
    """Trust + expiry via a verifying handshake; the verify error names the problem
    (self-signed / expired) when it fails, so we never need to parse the cert."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout) as s:
            with ctx.wrap_socket(s, server_hostname=str(host)) as ss:
                cert = ss.getpeercert() or {}
        return {"trusted": True, "not_after": cert.get("notAfter"),
                "days_left": _days_left(cert.get("notAfter")),
                "issuer": _common_name(cert.get("issuer"))}
    except ssl.SSLCertVerificationError as e:
        return {"trusted": False, "verify_error": (e.verify_message or str(e)).lower()}
    except (OSError, ssl.SSLError) as e:
        return {"trusted": None, "error": str(e)}


def _protocols(host, port, timeout) -> dict:
    out: dict = {}
    for label, ver in _PROTOCOLS:
        if ver is None:
            out[label] = None
            continue
        ctx = _permissive()
        try:
            ctx.minimum_version = ver
            ctx.maximum_version = ver
        except (ValueError, OSError):
            out[label] = None                 # client OpenSSL won't offer it -> unknown
            continue
        try:
            with socket.create_connection((host, port), timeout) as s:
                with ctx.wrap_socket(s, server_hostname=str(host)):
                    out[label] = True
        except (OSError, ssl.SSLError):
            out[label] = False
    return out


def _days_left(not_after) -> int | None:
    if not not_after:
        return None
    try:
        exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
    except ValueError:
        return None
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    return (exp - now).days


def _common_name(rdn_seq) -> str | None:
    for rdn in rdn_seq or []:
        for k, v in rdn:
            if k == "commonName":
                return v
    return None


def issues(data: dict) -> list[tuple[str, str]]:
    """(severity, text) for each TLS problem in an inspect() result."""
    out: list[tuple[str, str]] = []
    cert = data.get("cert") or {}
    if cert.get("trusted") is False:
        ve = cert.get("verify_error", "")
        if "expired" in ve:
            out.append(("high", "certificate expired"))
        elif "self" in ve and "signed" in ve:
            out.append(("low", "self-signed certificate"))
        elif "local issuer" in ve or "unable to get" in ve:
            out.append(("low", "untrusted certificate (unknown issuer)"))
        # hostname/IP mismatch intentionally ignored (IcePick scans by IP)
    elif cert.get("trusted") is True:
        d = cert.get("days_left")
        if d is not None and d < 0:
            out.append(("high", "certificate expired"))
        elif d is not None and d <= 30:
            out.append(("low", f"certificate expires in {d} day(s)"))
    for label, ok in (data.get("protocols") or {}).items():
        if ok and label in _DEPRECATED:
            out.append(("high" if label == "SSLv3" else "medium",
                        f"deprecated protocol enabled: {label}"))
    return out
