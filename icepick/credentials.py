"""Operator-supplied credentials for authenticated enumeration (v0.7 epic 1).

Credentials are loaded from a gitignored secret file and/or CLI flags, with the
secret resolvable from an environment variable so it need never sit in the file or
the shell history. The secret is **redacted everywhere it could leak** — repr, str,
``to_dict()`` (which is what lands in evidence/exports) and any log line — and is
reachable only through ``.secret`` for the single place that legitimately uses it:
handing it to the authenticated tool or connection. Nothing here writes the secret
to disk or to a log.

Boundary: credentials are operator-supplied for systems they are authorised to
access. No spraying, no guessing — a credential is used, not discovered.
"""
from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field

_REDACTED = "***"


def run_tool(argv: list[str], secret: str, *, env_var: str = "PASSWD",
             timeout: int = 25, input_text: str | None = None):
    """Run an external auth tool with the *secret* passed through the environment
    (default PASSWD, honoured by Samba's smbclient/rpcclient), never on argv. The
    caller must keep the secret out of argv so it never reaches stored evidence;
    this only handles the environment side. Returns a CompletedProcess."""
    env = dict(os.environ)
    if secret:
        env[env_var] = secret
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                          env=env, input=input_text)


def _split_principal(user: str) -> tuple[str, str]:
    r"""(domain, username) from DOMAIN\user, user@domain, or a bare user."""
    if "\\" in user:
        domain, _, name = user.partition("\\")
        return domain, name
    if "@" in user:
        name, _, domain = user.partition("@")
        return domain, name
    return "", user


@dataclass
class Credential:
    service: str                                  # smb/ldap/mssql/ssh/http/winrm/…, or "*"
    username: str
    secret: str = field(default="", repr=False)   # never shown by the dataclass repr
    domain: str = ""
    source: str = "file"                          # file / cli (provenance)

    @property
    def principal(self) -> str:
        return f"{self.domain}\\{self.username}" if self.domain else self.username

    def __repr__(self) -> str:
        return (f"Credential(service={self.service!r}, principal={self.principal!r}, "
                f"secret={_REDACTED!r}, source={self.source!r})")

    __str__ = __repr__

    def to_dict(self) -> dict:
        """Safe for evidence/exports: the secret value is NEVER included."""
        return {"service": self.service, "username": self.username,
                "domain": self.domain or None,
                "secret": _REDACTED if self.secret else None,
                "has_secret": bool(self.secret), "source": self.source}


@dataclass
class Credentials:
    items: list[Credential] = field(default_factory=list)

    def __bool__(self) -> bool:
        return bool(self.items)

    def for_service(self, service: str, domain: str | None = None) -> list[Credential]:
        """Credentials that apply to *service* (exact match or the "*" wildcard),
        optionally narrowed to a domain. A credential with no domain matches any."""
        s = (service or "").lower()
        out = []
        for c in self.items:
            if c.service not in (s, "*"):
                continue
            if domain and c.domain and c.domain.lower() != domain.lower():
                continue
            out.append(c)
        return out

    def to_dict(self) -> list[dict]:
        return [c.to_dict() for c in self.items]


def _load_file(path: str, env) -> list[Credential]:
    import yaml
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    out: list[Credential] = []
    for e in data.get("credentials", []) or []:
        if not isinstance(e, dict):
            continue
        secret = str(e.get("secret") or "")
        if not secret and e.get("secret_env"):     # resolve from the environment
            secret = env.get(str(e["secret_env"]), "")
        domain = str(e.get("domain") or "")
        username = str(e.get("username") or "")
        if not domain and ("\\" in username or "@" in username):
            domain, username = _split_principal(username)
        out.append(Credential(str(e.get("service") or "*").lower(), username,
                              secret, domain, "file"))
    return out


def _parse_cli_cred(spec: str) -> Credential:
    r"""Parse ``SERVICE:USER:SECRET`` (USER may be DOMAIN\user or user@domain; the
    secret keeps any ':' it contains)."""
    service, sep1, rest = spec.partition(":")
    user_part, sep2, secret = rest.partition(":")
    if not (service and sep1 and user_part and sep2):
        raise ValueError(f"bad --cred {spec!r}; expected SERVICE:USER:SECRET")
    domain, username = _split_principal(user_part)
    return Credential(service.lower(), username, secret, domain, "cli")


# "proto user:pass" (optionally trailed by "(admin)") from a discovered-cred check.
_DISCOVER_RE = re.compile(r"^\S+\s+([^:\s]+):(.*?)(?:\s*\([^)]*\))?\s*$")


def _creds_from_check(cid: str, check: dict) -> list[Credential]:
    """Credentials a confirmed check revealed about the *target* (e.g. a default-
    credentials sweep). Service "*" so they are reuse-tested against every service."""
    found: list[Credential] = []
    if cid == "default_creds":
        for d in check.get("detail") or []:
            m = _DISCOVER_RE.match(str(d).strip())
            if m:
                pw = "" if m.group(2) == "<blank>" else m.group(2)
                found.append(Credential("*", m.group(1), pw,
                                        source=f"discovered:{cid}"))
    elif cid == "mysql_empty_password":
        found.append(Credential("*", "root", "", source=f"discovered:{cid}"))
    return found


def harvest_from_view(view: dict) -> list[Credential]:
    """Credentials discovered by an (unauthenticated) run — from confirmed default/
    weak-credential checks — so the engine can escalate to authenticated enumeration
    and reuse them against other services. De-duplicated on (username, secret)."""
    out: list[Credential] = []
    seen: set[tuple[str, str]] = set()
    for o in view.get("observations", []):
        if o.get("state") != "open":
            continue
        for c in o.get("checks", []):
            if c.get("verdict") != "confirmed":
                continue
            for cr in _creds_from_check(c.get("check_id", ""), c):
                key = (cr.username.lower(), cr.secret)
                if key not in seen:
                    seen.add(key)
                    out.append(cr)
    return out


def load_credentials(creds_file: str | None = None,
                     cli_specs: list[str] | None = None,
                     env: dict | None = None) -> tuple[Credentials, list[str]]:
    """Assemble credentials from a secret file then CLI flags (CLI wins on a clash
    of service+domain+username). Returns the collection and any warnings (e.g. a
    secret passed on the command line, which is visible in shell history / ps)."""
    env = os.environ if env is None else env
    items: list[Credential] = []
    warnings: list[str] = []
    if creds_file:
        items += _load_file(creds_file, env)
    for spec in cli_specs or []:
        items.append(_parse_cli_cred(spec))
    if cli_specs:
        warnings.append("a credential secret passed on the command line is visible in "
                        "shell history and `ps`; prefer --creds-file with secret_env")
    # De-duplicate on (service, domain, username) keeping the LAST occurrence, so a
    # CLI credential overrides the same identity from the file.
    merged: dict[tuple, Credential] = {}
    for c in items:
        merged[(c.service, c.domain.lower(), c.username.lower())] = c
    return Credentials(list(merged.values())), warnings
