# Changelog

All notable changes to IcePick are documented here. Versions follow semver;
the CLI is semver-stable from v0.6 onward.

## [0.15.0] - "Lumen" - 2026-12-15

**Theme: Lumen.** Make a run easy to drive and easy to read - the interactive
wizard, the plan it will follow, its live progress, and what to do when it
finishes.

### Added
- The interactive wizard (`icepick` with no arguments) now leads with the
  quick / standard / complete depth presets - the same `--level` the CLI uses -
  with an "advanced" option for the old per-setting prompts. One choice sets
  profile, ports, UDP, enumeration and active checks together, and the review
  line flags `+udp` / `+active-checks` so "complete" is not a silent escalation.
- Every `scan` / `enumerate` prints a one-line plan of what it will do (targets,
  ports, profile, depth, active checks, credentials), naming the level so a
  preset is never a mystery.
- `--dry-run` prints that plan and exits without scanning.
- A post-run footer: the top findings (highest severity first), the `report.html`
  and shareable `share/` paths, and copy-pasteable `icepick findings` /
  `icepick report` commands carrying the real assessment path.

### Fixed
- The live stage counter (`[n/N]`) now tracks the full pipeline. Its stage list
  had gone stale and several entries no longer matched the actual emitted phase
  names, so the counter was wrong mid-run and disappeared entirely during the
  crack / authenticated-enumeration tail - the slowest part, where a run most
  looks stalled.

## [0.14.0] - "Lantern" - 2026-12-15

**Theme: Lantern.** Carry recovered access deeper on its own - a single
unauthenticated, point-and-click run now cracks the hashes it captures and
reuses the recovered credentials to enumerate further, with no operator step in
between.

### Added
- Offline crack -> credential reuse: when hashcat and a wordlist are present, a
  run cracks captured loot into live credentials and feeds them into the
  existing authenticated-enumeration wave automatically (`--no-crack` to opt
  out; `--crack-wordlist` / `--crack-timeout` to tune). Recovered accounts are
  reported as a `cracked_credential` finding; the plaintext is never written to
  `assessment.json` or the shareable `share/` bundle, only to operator-only
  `loot/`.
- Kerberos crack-and-reuse to convergence: AS-REP / Kerberoast hashes captured
  during a run are cracked and the recovered accounts reused, iterating
  crack -> authenticated enum -> kerberoast until a pass recovers nothing new
  (bounded), so service-ticket hashes captured mid-run are cracked in the same
  run rather than left in loot.
- Discovered-username feedback: accounts found by SMB / LDAP / RPC enumeration
  are fed into the AS-REP probe, surfacing roastable accounts the static list
  missed.
- Database credential recovery: captured MySQL and PostgreSQL hashes are cracked
  into reusable credentials too (MySQL via hashcat `--username`).

### Fixed
- PostgreSQL hashes are now stored in hashcat's `-m 12` format (`<hash>:user`,
  no `md5` prefix), so the documented crack command actually loads them.
- Database loot now runs whenever a MySQL / PostgreSQL service is present - the
  direct default-credential login is the test - instead of depending on an NSE
  default-credential check that does not confirm against older PostgreSQL.
- A recovered database credential surfaces as a finding even when no Active
  Directory service is in scope (the finding no longer requires an AD port).

## [0.13.0] - "Beacon" - 2026-12-14

**Theme: Beacon.** Turn a pile of per-target findings into a ranked "look here
first" list across the whole estate.

### Added
- Campaign-level estate correlation: a campaign run (and `--recheck`) now ends
  by pooling every target's open observations and running the existing finding
  engine over the union, so an issue that spans hosts across several targets
  consolidates into one estate finding instead of sitting in per-target silos.
  CVE and credential-reuse correlation see the whole estate at once.
- Triage ranking: each estate finding gets a 0-100 priority and a tier
  (`act-now` / `investigate` / `note`) from its severity, whether it was
  actually confirmed, and how many hosts it reaches - with the reasons stated
  (the score is a triage aid, not a CVSS replacement). Written to
  `estate.json` in the campaign directory and summarised at the end of a run.
- Estate-wide identity: the AD identity model (domains, accounts, computers) is
  consolidated across every target in the campaign, not siloed per assessment,
  and included in `estate.json`.

## [0.12.0] - "Lighthouse" - 2026-12-13

**Theme: Lighthouse.** Autonomy and campaigns - run repeat, multi-target
engagements unattended and resume where an interrupted run stopped.

### Added
- `icepick campaign <file.yaml>`: run the normal assessment pipeline against
  several targets in turn, each producing its own assessment under the campaign
  directory. Targets may be a bare address or a mapping with per-target
  overrides; a `defaults` block applies to all. Campaign-wide `deep`/`confirm`/
  `web`/`gentle` flags and a `creds_file` are honoured.
- Resumable campaigns: progress is persisted to `campaign.json` after each
  target, so re-running the command skips targets already finished and retries
  failed ones. `--restart` forces a full re-run; `--status` shows progress and
  runs nothing. A single target failing is recorded and does not stop the rest.
- Campaign monitoring (`icepick campaign <file> --recheck`): re-scan every
  target that has already run, diff each against its last scan, and report the
  new, removed and changed services across the campaign (an unchanged campaign
  says so). Reuses the existing single-assessment recheck/diff machinery.
- Campaign scheduling (`icepick campaign <file> --every 6h [--max-runs N]`):
  run a baseline pass, then a recheck every interval, unattended until Ctrl-C.
  Intended to run under nohup/systemd/screen (quiet output lands clean in logs).

## [0.11.1] - "Searchlight" - 2026-12-12

### Fixed
- Package metadata: the PyPI project-page Homepage and Repository links now point
  at the public Zetascrub/Icepick repo. The 0.11.0 artifact shipped with links to
  the private development repo; the installed package was unaffected.

## [0.11.0] - "Searchlight" - 2026-12-11

**Theme: Searchlight.** Light up the Active Directory attack surface, read-only, and
harden the signal against false positives. A domain-focused enumeration epic -
delegation, certificate services, DCSync rights, Kerberoasting and domain hygiene -
plus a pass over the engagement findings to cut noise and surface what was being
missed. Validated against GOAD-Light.

### Added
- AD delegation attack-surface (read-only): unconstrained, constrained
  (msDS-AllowedToDelegateTo) and resource-based constrained delegation, plus risky
  accounts (PASSWD_NOTREQD, adminCount residue, SID history, shadow-credential key
  links).
- AD Certificate Services enumeration: native CA / certificate-template inventory,
  with certipy used for accurate ESC confirmation. ESC-suspected templates are
  filtered by who can actually enroll and by what a CA actually publishes, so the
  finding reflects a real path, not a theoretical template.
- DCSync-rights detection on the domain head (principals outside the built-in admin
  tiers granted DS-Replication-Get-Changes[-All]).
- gMSA password-reader enumeration (who can retrieve each managed account's password).
- Native Kerberoastable detection (user SPNs via LDAP; krbtgt and disabled accounts
  excluded).
- Domain-wide hygiene: machine-account quota, krbtgt password age, duplicate SPNs,
  and weak domain password policy.
- Native security-descriptor (DACL) parser backing the delegation/DCSync/gMSA checks.
- Authenticating-account identification and privilege classification (whoami), and a
  wizard step to collect credentials for authenticated enumeration.
- `--level quick|standard|complete` depth presets (scope + depth + intrusiveness in
  one flag); `complete` == `--profile thorough --ports all --udp --confirm`.
- `ICEPICK_MAX_WORKERS` and `ICEPICK_NO_SCREENSHOTS` environment knobs for
  memory-constrained runs.
- DNS recon: open-recursion detection (confirmed by actually resolving an external
  name) and server-id disclosure, folded into `dns_recon`.
- AD CS web enrollment (`/certsrv`, `/certenroll`) and other known content-discovery
  paths are surfaced as their own findings.

### Changed
- nuclei findings are split per template at each hit's own severity, instead of one
  rolled-up finding at the single worst severity.
- Redundant `exposed.*` findings are suppressed when a confirmed check already proves
  the service; a surviving exposure on a domain controller is annotated as role-expected.
- The native TLS check yields to sslscan when it is present (one TLS finding per
  endpoint, not two).
- A `Legacy/EOL software` finding is suppressed when a CVE finding already covers the
  same service.
- WinRM / WS-Management (Microsoft HTTPAPI on 5985/5986/47001) is no longer treated as
  a web app: no cleartext-HTTP finding and no dirbusting/SQLi/screenshot against it.
- sqlmap is skipped on web services with no injectable surface (no form or
  query-parameter path), so static sites no longer trigger a no-op crawl.

### Fixed
- Evidence filenames include the host, so the same check across hosts no longer
  overwrites raw artefacts.
- 401/403 and empty-200 responses are no longer reported as web exposures.
- Operator-supplied credentials are no longer flagged as credential reuse.
- CVE matcher no longer misfires on the Tomcat Coyote connector version or on
  major-only version ranges.
- searchsploit leads filter by version relevance, take severity from the exploit type,
  and skip NTP protocol-version matches.
- A thrown NSE script reports an `error` verdict, distinct from a clean negative.
- Open DNS recursion requires actual resolution, not just the RA header flag.
- A non-numeric `ICEPICK_MAX_WORKERS` falls back to the default instead of crashing the
  CLI at import.
- `--level` presets yield to a loaded config file (explicit flags still win).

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
