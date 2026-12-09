# Changelog

All notable changes to IcePick are documented here. Versions follow semver;
the CLI is semver-stable from v0.6 onward.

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
