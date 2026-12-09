# Changelog

All notable changes to IcePick are documented here. Versions follow semver;
the CLI is semver-stable from v0.6 onward.

## [0.7.1] — 2026-12-09

### Added
- **Scan profiles**: `safe` (default, balanced), `thorough` (maximum version
  detection), and `gentle` (polite `-T2` timing — including a slowed discovery
  phase — for fragile or rate-limited hosts). All non-intrusive: no NSE attack
  scripts, no evasion, no OS detection.
- **Friendlier wizard**: a numbered **Ports** menu (`top-100` / `top-1000` / `all`
  / custom) and a **Profile** menu listing each profile's description (skipped when
  only one exists).
- **New `top-1000` port keyword** (matches `nmap --top-ports 1000`), accepted by the
  wizard and `--ports`.

## [0.7.0] — "Breadth" — 2026-12-09

**Theme: Breadth.** Wider unauthenticated reach — an Active Directory identity
model and native service enumerators — plus the groundwork for authenticated
enumeration and a frictionless install. All read-only enumerators validated live
against GOAD-Light and Metasploitable. No-gos locked: no C2/implants/persistence,
no detection evasion, no exploitation/weaponization.

### Added
- **Active Directory identity model** (`identity.py`): consolidates domain,
  forest/functional level, DCs, naming contexts, discovered accounts (with
  `disabled` / `asrep_roastable` flags) and a Windows-host inventory into an
  "Identity (Active Directory)" section in `report.html` / `summary.md`.
- **Native Kerberos pre-auth enumeration** (`kerberos.py`, no external tools): a
  hand-rolled AS-REQ probes principals to enumerate valid users and *detect*
  AS-REP-roastable accounts — no password sent, no lockout. Realm taken from the
  identity model; ships a service-general `ad-users.lst`. SecLists username
  shortlists are used automatically when present.
- **NTLM identity disclosure** (`rdp-ntlm-info`, `ms-sql-ntlm-info`): recovers the
  AD/DNS domain, forest, computer FQDN and OS build from the NTLM challenge —
  works even against NLA-hardened hosts.
- **RPC service enumeration** (`rpcinfo`): full RPC program inventory.
- **Credential foundation** (`credentials.py`, `icepick creds`): operator
  credentials from a gitignored secret file (`secret_env` env resolution) and/or
  `--cred` CLI flags; the secret is redacted everywhere it could leak and never
  written to evidence or logs. (Authenticated enumerators land in a later 0.7.x.)

### Changed
- **Distribution renamed to `icepick-scanner`** on PyPI (the CLI command stays
  `icepick`). Install with `pipx install icepick-scanner`.
- **Token-free releases**: a GitHub Actions workflow publishes to PyPI via Trusted
  Publishing (OIDC) on a version tag.
- `icepick doctor` now reports SecLists availability.

## [0.6.0] — "Ground Truth" — 2026-12-09

**Theme: Depth — Confirm.** Fewer unverified hints: every finding is either
confirmed by a non-destructive check or explicitly flagged for manual
verification, with evidence. All checks are service-general and validated live
against a GOAD-Light Active Directory lab.

### Added
- **SMB-signing check** (`smb2-security-mode` / `smb-security-mode`): surfaces
  "signing not required" — the NTLM-relay enabler — and stays inconclusive on
  hosts that enforce signing (no false positive).
- **Anonymous-LDAP enumeration** (`ldap-rootdse` + `ldap-search`): captures the
  AD identity (domain, forest/domain functional level, DC name, naming contexts)
  as evidence, and confirms a finding only when anonymous bind returns directory
  objects. Bounded search size.
- **Elasticsearch unauthenticated-access check**: native read-only `GET /` that
  confirms on the unauthenticated REST banner (closes the confirmation-coverage
  audit's one open gap).
- **Default-credentials sweep** (via `netexec`), MSSQL first, gated behind
  `--confirm`; non-destructive auth-only, limited to lockout-safe services.
- **CVE-hint correlation**: a version→CVE hint is cross-linked to the
  independent confirmed check(s) that corroborate it, or explicitly flagged
  "needs manual verification" when nothing does. Findings gained a `notes` field,
  rendered in `report.html` and `summary.md`.

### Fixed
- **Finding severity roll-up**: a finding now inherits the maximum severity of
  its hits, so a `high` can no longer hide inside a `medium`.
- **Quiet-mode output**: bracket labels (`[phase]`, `[svc]`, …) are no longer
  eaten by markup, and deep enumeration now streams progress in `--quiet`, so
  unattended/redirected runs are legible instead of appearing frozen.

### Changed
- Live dashboard reworked into a cyberpunk mission-control view with a real
  progress bar, per-stage tracker and activity feed.
- Every run now also writes a self-contained `report.html` deliverable.

## [0.5.0] — "Live Wire"

Baseline for this changelog: scope-first enumeration, NSE-backed verification
checks, tool adapters, offline NVD version→CVE catalog, adaptive deep
enumeration, and evidence provenance.
