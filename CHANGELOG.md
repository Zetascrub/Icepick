# Changelog

All notable changes to IcePick are documented here. Versions follow semver;
the CLI is semver-stable from v0.6 onward.

## [0.10.0] - "Floodlight" - 2026-12-11

**Theme: Floodlight.** Surface the engagement payoff - enumerated accounts, captured
hashes and cracked or guessed logins - and make it safe to hand on. Credentialed depth,
a redacted shareable bundle, and a report rebuilt around three reading depths. Validated
against GOAD and Metasploitable 2.

### Added
- Credentialed LDAP secret sweep: passwords stashed in AD attributes
  (description/info/userPassword) and LAPS, looted to `loot/credentials.txt` and never
  written to argv or logs.
- `share/` bundle on every run: a redacted, platform-agnostic `report.json` (per finding:
  title, severity, host/port/service/version, confirming command, output, remediation,
  references, and per-account credentials) plus the redacted `report.html`, `summary.md`
  and `NEXT_STEPS.md` - one safe folder to feed a downstream reporting tool.
- Credentials view: an Overview panel and terminal tally of confirmed credential
  exposure, with a per-account table under each entry (account to partial password, hash
  fingerprint, or reused hosts). Kerberoastable accounts are flagged in the identity
  model.
- Confirming command and tool-output excerpt shown on every finding.
- `report` verb to combine several assessments into one report.
- `doctor --fix`: prints copy-paste install commands for missing tools (prints only,
  never runs them).
- netexec (nxc) SMB null-session enumeration: shares, users, signing, SMBv1, null auth.
- Large-range discovery pre-pass (ping sweep) that narrows to live hosts before the full
  scan.
- Database loot: enumerate exposed MySQL/PostgreSQL databases and capture their password
  hashes for offline cracking; captured credentials get a documented loot file.

### Changed
- Report rebuilt around three reading depths (overview / findings / evidence).
- Cracked and guessed passwords are redacted in the shareable report and summary; the
  full values stay in `assessment.json` for the operator. Em dashes removed throughout.
- AD accounts are labelled with the target DC's own domain (via `lsaquery`), and
  discovered domains are reconciled NetBIOS to DNS, so accounts no longer split or
  collide across domain labels.
- searchsploit results are filtered to the relevant product to cut false positives.

### Fixed
- AD account domain mislabelling and RID collisions under parent/child trusts.

## [0.9.0] - "Daylight" - 2026-12-10

**Theme: Daylight.** Native, tool-free checks that work on a bare host (IcePick as the
first tool you run), plus an audit trail of every run. Validated against Juice Shop and
GOAD.

### Added
- **Native high-value exposure checks** (no external scanner): OpenAPI/Swagger specs,
  Spring Boot actuator (`/env`, heapdump = high), `/.git/config`, and server-generated
  directory listings (incl. Express `serve-index`).
- **Framework-aware probing**: when the stack is detected (WordPress, Drupal, Joomla,
  Tomcat, ASP.NET, PHP, SPAs), probe its specific high-value paths - WordPress REST
  user-enum and config backups, ASP.NET elmah/web.config, Tomcat host-manager, JS
  source maps - firing only when that framework is seen.
- **Native TLS/certificate check**: cert trust/expiry/self-signed and TLS-version
  support (SSLv3 high, TLS1.0/1.1 medium) with no dependency, complementing sslscan's
  deeper cipher sweep. Widened the TLS port set (LDAPS/SMTPS/IMAPS/POP3S/FTPS/WinRM).
- **Audit trail**: every scan writes `<output_dir>/icepick.log` - invocation, resolved
  choices, and the phase/check/result stream (secrets never written).
- **`--json`** prints the machine-readable assessment view to stdout for pipelines
  (human output goes to stderr).

### Changed
- Deep runs no longer print empty second-wave phases for stages with nothing to do.

## [0.8.3] - "Credentials" - 2026-12-10

### Added
- **Startup tool check.** Before a `--deep`/`--web` run, IcePick lists any enumeration
  tools that aren't installed (nuclei, ffuf, sqlmap, …) so you know their checks will be
  skipped - interactively it prompts "Continue anyway?"; a quiet run only notes it.

### Changed
- **Wizard profile selection is a numbered menu** (like ports), so there's nothing to
  mistype.
- **Wizard full enumeration now enables active checks** (`--confirm`), so content
  discovery / nuclei / etc. actually run where the tools are present.

## [0.8.2] - "Credentials" - 2026-12-10

### Fixed
- **Interactive wizard now offers full enumeration.** It previously ran nmap + inline
  checks only - the web tools (content discovery, nuclei, tech fingerprint) and other
  second-wave enumeration never ran. The wizard now asks "Run full enumeration?",
  defaulting to yes for the `thorough` profile and scan-only for lighter profiles.
  (CLI users already had `--deep`/`--web`.)

## [0.8.1] - "Credentials" - 2026-12-09

### Added
- **Credential auto-escalation**: an unauthenticated `--deep` run that *discovers* a
  valid credential (e.g. the `default_creds` sweep confirming `mssql sa:…`, or an empty
  MySQL root password) now harvests it and runs the authenticated AD/SMB/kerberoast wave
  with it, reusing it against every service found - no operator `--creds-file` required.

## [0.8.0] - "Credentials" - 2026-12-09

**Theme: Credentials.** Operator-supplied credentials drive authenticated, read-only
enumeration - never logged, never written to evidence (passed via environment or
stdin, never argv). One known credential is used, not guessed: **no password
spraying**. Validated live against GOAD and Metasploitable.

### Added
- **Credential input**: `--creds-file` (gitignored YAML, `secret_env` support) and
  `--cred SERVICE:USER:SECRET` on `scan` / `enumerate`; `icepick creds` lists the
  configured credentials with secrets redacted.
- **Authenticated AD enumeration** (`rpcclient` SAMR): domain users, groups, and
  privileged-group membership → an **`admin` flag** in the identity model.
- **Authenticated SMB enumeration** (`smbclient`): shares and readable-share contents,
  flagging notable files; **credential-reuse detection** when one credential
  authenticates to more than one host.
- **Hash loot for hashcat**: captured hashes are organised into
  `loot/hashes/<kind>_<mode>.txt` with a README of ready-to-run `hashcat` commands.
  Native **AS-REP** (`$krb5asrep$`, mode 18200) extraction.
- **Exegol/Kali tool wrappers** (optional, used when present; `icepick doctor` lists
  them): **kerberoast** via impacket `GetUserSPNs` (`$krb5tgs$`, mode 13100).
  `secretsdump`/`evil-winrm` are surfaced but never auto-run.

## [0.7.1] - 2026-12-09

### Added
- **Scan profiles**: `safe` (default, balanced), `thorough` (maximum version
  detection), and `gentle` (polite `-T2` timing - including a slowed discovery
  phase - for fragile or rate-limited hosts). All non-intrusive: no NSE attack
  scripts, no evasion, no OS detection.
- **Friendlier wizard**: a numbered **Ports** menu (`top-100` / `top-1000` / `all`
  / custom) and a **Profile** menu listing each profile's description (skipped when
  only one exists).
- **New `top-1000` port keyword** (matches `nmap --top-ports 1000`), accepted by the
  wizard and `--ports`.

## [0.7.0] - "Breadth" - 2026-12-09

**Theme: Breadth.** Wider unauthenticated reach - an Active Directory identity
model and native service enumerators - plus the groundwork for authenticated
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
  AS-REP-roastable accounts - no password sent, no lockout. Realm taken from the
  identity model; ships a service-general `ad-users.lst`. SecLists username
  shortlists are used automatically when present.
- **NTLM identity disclosure** (`rdp-ntlm-info`, `ms-sql-ntlm-info`): recovers the
  AD/DNS domain, forest, computer FQDN and OS build from the NTLM challenge -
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

## [0.6.0] - "Ground Truth" - 2026-12-09

**Theme: Depth - Confirm.** Fewer unverified hints: every finding is either
confirmed by a non-destructive check or explicitly flagged for manual
verification, with evidence. All checks are service-general and validated live
against a GOAD-Light Active Directory lab.

### Added
- **SMB-signing check** (`smb2-security-mode` / `smb-security-mode`): surfaces
  "signing not required" - the NTLM-relay enabler - and stays inconclusive on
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

## [0.5.0] - "Live Wire"

Baseline for this changelog: scope-first enumeration, NSE-backed verification
checks, tool adapters, offline NVD version→CVE catalog, adaptive deep
enumeration, and evidence provenance.
