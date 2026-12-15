# IcePick

> **v0.15.0 - _Lumen_**

A lightweight, modular, auditable security-testing orchestrator. IcePick
coordinates established tools, enforces authorised scope, captures reproducible
evidence, and turns observations into structured, report-ready assessment data.
It is built to be the **first tool you run** on an engagement: aim it at a host
or range and watch it enumerate services, match known vulnerabilities, run
unauthenticated and (with your credentials) authenticated checks, locate accounts,
capture password hashes, and organise all the evidence for you.

See [`Icepick_Design_v0.2.md`](Icepick_Design_v0.2.md) for the design.

## Demo

A full example run against a lab of known-vulnerable systems (GOAD-Light +
Metasploitable 2) lives in [`examples/engagement/`](examples/engagement/): the
redacted `share/` bundle IcePick writes on every run, including the HTML report,
the structured `report.json`, and the Markdown summary. That run found 87 findings
across 4 hosts and enumerated 66 accounts, with Kerberoastable SPNs, captured
database hashes, and a reused domain credential.

## Example run

One unauthenticated command, no credentials supplied, pointed at a lab domain
(the GOAD-Light Active Directory lab here):

```bash
icepick enumerate --name goad --level standard --web \
  --target 192.168.56.10 --target 192.168.56.11 --target 192.168.56.22
```

IcePick drives the whole engagement itself: it enumerates, captures hashes,
cracks what it can offline, and feeds every recovered credential straight back
into authenticated enumeration, with no operator step between the stages.

```text
[phase] Enumerating services on 3 target(s)
[phase] web recon
[phase] service checks
[phase] SMB share spider
[phase] kerberos AS-REQ probe (69 principals)
[phase] crack (1 credential(s) recovered)          # an AS-REP hash -> password
[warn]  escalating: 1 credential(s) discovered this run will be reused
[phase] AD authed enum (3 host(s))
[phase] SMB authed enum (3 host(s))
[phase] kerberoast (GetUserSPNs)                    # captures service-account TGS
[phase] crack (2 credential(s) recovered)          # a Kerberoast TGS also cracked
[phase] re-enumerating with newly cracked credentials
[phase] AD authed enum (3 host(s))
[phase] SMB authed enum (3 host(s))
[phase] kerberoast (GetUserSPNs)
[phase] crack (2 credential(s) recovered)          # nothing new -> converged
```

The run starts with zero credentials. The Kerberos probe is seeded with the
usernames found during enumeration, so AS-REP-roastable accounts surface on
their own; one AS-REP hash cracks against the wordlist and becomes a live
credential. That credential unlocks authenticated AD / SMB enumeration and
Kerberoasting, which captures service-account tickets - and because those
tickets are fresh loot, the crack-and-reuse wave repeats until a pass recovers
nothing new.

The result, from a standing start of no credentials: 30 findings across 3 hosts
and 34 accounts enumerated, including a cracked domain credential, Kerberoastable
SPNs, AD delegation exposure and ADCS ESC-prone certificate templates.

```text
[CRITICAL] Credential(s) recovered by offline cracking: north\brandon.stark, north\jon.snow
[HIGH]     AD delegation exposure: 3 account(s)
[HIGH]     AS-REP-roastable account(s): brandon.stark
[HIGH]     Kerberoastable SPN account(s): sansa.stark, jon.snow, sql_svc
[HIGH]     Credential reuse: north\brandon.stark authenticates to 3 SMB hosts
[HIGH]     Certificate template(s) with ESC-prone configuration: 2
...
```

Cracking uses hashcat and a wordlist when both are present, and degrades to hash
capture only when they are not; pass `--no-crack` to turn it off. Recovered
passwords live in `loot/`, are masked in the shareable `share/` bundle, and are
never printed to the console or written to `assessment.json`.

## What it does

**Discover**
- Nmap service enumeration with version detection over a target set.
- Port coverage: `top-100` (default), an explicit spec (`22,80,8000-8100`),
  `all` for a full 1-65535 sweep, and an opt-in `--udp` top-ports sweep.
- Scope validated and resolved **before** anything runs; invalid or out-of-scope
  targets are rejected (fails closed). Bounded nmap argv, no shell interpolation.

**Assess**
- **Offline version→CVE matching** against a bundled, public-domain NVD catalog
  (102k+ signatures) - no licence, no live API at match time. Distro-backport
  aware; matches are hints (`suspected`), not confirmations.
- Hand-authored **exposure/hygiene rules** (cleartext services, exposed DBs,
  dangerous services, EOL software) - consolidated one finding per issue across
  all affected hosts.

**Verify (checks)** - unauthenticated vulnerability checks that gather real evidence:
- Anonymous FTP, SMB/NFS share enumeration (NSE + `enum4linux-ng` / `netexec`),
  MySQL/PostgreSQL empty or default credentials (with hash capture), SMTP user
  enumeration, DNS version/zone-transfer, TLS config, and more. Safe tier by
  default; `--confirm` enables active checks that trigger a backdoor/exploit to
  confirm it (vsftpd 2.3.4, UnrealIRCd, distcc, RMI, …).

**Identify (accounts, credentials, hashes)** - map who and what, then capture secrets:
- An **Active Directory identity model** built from LDAP, NTLM, RPC and Kerberos:
  domains / forest / DCs, and accounts with flags (disabled, AS-REP-roastable,
  Kerberoastable, admin), much of it without any credentials.
- Native (dependency-free) **Kerberos user-enumeration and AS-REP roasting**. With
  operator-supplied credentials (`--creds-file` / `--cred`, never written to argv
  or logs): **Kerberoasting**, authenticated SMB / RPC / LDAP enumeration, an **LDAP
  secret sweep** (passwords in AD attributes + LAPS), and **credential-reuse**
  detection across hosts (single known cred, never spraying).
- Captured hashes (Kerberos, NetNTLM, MySQL/PostgreSQL) are organised into
  `loot/` with ready-to-run **hashcat** commands. When hashcat and a wordlist are
  available IcePick also **cracks them offline and reuses any recovered credential
  automatically** for deeper authenticated enumeration (see [Example run](#example-run));
  `--no-crack` disables it, leaving capture-only.

**Web recon** - HTTP fingerprinting, security headers, dangerous methods, and a
**deep directory search** (curated high-signal paths merged with a SecLists
wordlist) via nuclei / feroxbuster / ffuf / sqlmap / sslscan when installed.

**Evidence & reporting**
- Every tool run preserves raw output, exact argv, tool version, timestamps,
  exit code, SHA-256 hashes and the config snapshot.
- Findings separate **observation / confidence / verification**; a confirmed
  check upgrades the finding's verification and carries the command that proved
  it plus its output.
- Exports the full `assessment.json` (operator data), a readable `summary.md`, a
  self-contained `report.html` (overview / findings / evidence) and a
  `NEXT_STEPS.md` advisor; re-runs diff and preserve history.
- A redacted, platform-agnostic `share/` bundle (a structured `report.json` plus
  redacted docs) is one safe folder to hand to a third-party reporting tool:
  captured passwords are masked, full values stay in `assessment.json`.

Tools that aren't installed are reported and skipped - never fatal (graceful
degradation for a Pi cyberdeck, Kali or Exegol).

## Install

The CLI command is always `icepick`; the PyPI distribution is `icepick-scanner`
(the name `icepick` was taken).

```bash
# Recommended - isolated, one-command install and update:
pipx install icepick-scanner
pipx upgrade icepick-scanner

# Or with uv:
uv tool install icepick-scanner

# Or plain pip (ideally in a venv):
pip install icepick-scanner

# From source (development):
pip install -e ".[dev]"
```

Requires **nmap**. The other tools are optional - a missing one only skips its
own check (`icepick doctor` shows what's available). For the full battery run
inside **Exegol** or **Kali** (nuclei, feroxbuster/ffuf, sqlmap, sslscan,
enum4linux-ng, netexec, smbclient, dig). Larger wordlists from **SecLists**
(`/usr/share/seclists`, `apt install seclists`) are used automatically when
present. A redistributable NVD catalog ships inside the package
(`icepick/data/nvd_catalog.db`).

## Use

**Start here.** Run `icepick` with no arguments for an interactive wizard, or pick
a depth preset with `--level`:

```bash
icepick                              # interactive wizard (asks "how thorough?" + targets)

# One word sets ports + profile + how deep to go (explicit flags still override):
icepick enumerate --target 192.168.56.104 --level quick       # top-1000 ports, scan + safe checks
icepick enumerate --target 192.168.56.104 --level standard    # all TCP ports, full enumeration (safe)
icepick enumerate --target 192.168.56.104 --level complete    # + UDP + active --confirm checks (lab only)

icepick enumerate --target 192.168.56.104 --level standard --dry-run   # print the plan, don't scan
```

Every run prints a one-line **plan** of what it will do and ends with the top
findings plus the path to the HTML report and the exact follow-up commands.

```bash
icepick doctor                       # report tool availability
icepick doctor --fix                 # print install commands for missing tools

# Aim-and-enumerate without a preset: scan, then auto-launch per-service deep
# enumeration (web recon + service checks) in one go
icepick enumerate --target 192.168.56.104 --name lab
icepick enumerate --target 192.168.56.104 --name lab --confirm   # + active checks
icepick scan --target 192.168.56.104 --name lab --deep           # equivalent

# Credentialed enumeration (secrets read from a file/env, never logged)
icepick scan --target 192.168.56.10 --name dc --deep --creds-file creds.yaml
icepick creds                        # list configured credentials (redacted)

# Full control
icepick scan --scope scope.txt --name lab --ports all --udp
icepick scan --config assessment.yaml

# Follow-ups on a saved assessment
icepick web <id>                     # web recon only
icepick check <id> --confirm         # service checks only
icepick verify <id>                  # corroborate observations
icepick recheck <id>                 # re-run and diff
icepick campaign engagement.yaml     # run many targets (resumable); --status, --restart
icepick findings <id>                # list consolidated findings
icepick report <id> [<id> ...]       # (re)build the report, or combine assessments
icepick import nvd                   # (re)build the offline CVE catalog
```

`scope.txt` is one target per line (IPs, hostnames or CIDR; `#` comments):

```
# isolated lab
192.168.56.104
```

### Config file

```yaml
name: metasploitable-lab
scope:
  targets: [192.168.56.104]
  exclusions: []
profile: safe
ports: top-100          # or "22,80,443", "1-1000", or "all"
udp: false              # true adds a top UDP-ports sweep (needs root)
output_dir: runs
limits:
  host_timeout: 900
  max_targets: 4096
```

### Campaigns (multi-target, resumable)

A campaign runs the normal pipeline against several targets in turn, each
producing its own assessment, and records progress so an interrupted run
resumes where it stopped (re-run the same command; `--restart` forces a
re-run, `--status` just shows progress). Targets may be a bare address or a
mapping with per-target overrides; `defaults` apply to all.

```yaml
name: q4-external
output_dir: runs/q4-external
deep: true                 # run web recon + service checks per target
defaults:
  profile: safe
  ports: top-1000
targets:
  - 192.168.56.10
  - target: 192.168.56.22
    name: sql-member
    ports: all
    profile: thorough
```

```bash
icepick campaign q4-external.yaml            # run (or resume) the campaign
icepick campaign q4-external.yaml --status   # show saved progress, run nothing
icepick campaign q4-external.yaml --recheck  # re-scan + report what changed
```

Each target's output lands under the campaign `output_dir`; a `campaign.json`
there tracks per-target status. A single target failing is recorded and does
not stop the rest.

At the end of every pass the campaign writes an estate report (`estate.json`
in the campaign directory) and prints a summary. Rather than leaving findings
siloed per target, it pools every target's results and correlates across the
whole estate: an issue that spans hosts in several targets becomes one finding,
and the AD identity model (domains, accounts, computers) is consolidated across
all targets. Each finding is ranked for triage with a 0-100 priority and a tier
(act-now / investigate / note) from its severity, whether it was actually
confirmed, and how many hosts it reaches - with the reasons stated. The score
is a triage aid, not a CVSS replacement.

`--recheck` is monitoring mode: it re-scans every target that has already run,
diffs each against its last scan, and reports new, removed and changed services
across the campaign (nothing changed is stated plainly). `--restart` instead
wipes progress and scans everything fresh.

For unattended monitoring, `--every` runs on a schedule: a baseline pass, then
a recheck every interval, until Ctrl-C. Run it under `nohup`, `systemd` or
`screen`:

```bash
nohup icepick campaign q4-external.yaml --every 6h > campaign.log 2>&1 &
icepick campaign q4-external.yaml --every 30m --max-runs 48   # bounded run
```

Output lands in `runs/<assessment_id>/`: `config.yaml`, `assessment.json`,
`summary.md`, `report.html`, `NEXT_STEPS.md`, `evidence/`, `loot/` (captured
hashes and credentials) and a redacted `share/` bundle.

> **Authorised use only.** IcePick is for systems you own or are explicitly
> authorised to test. Active checks (`--confirm`) trigger real exploits/backdoors
> and belong on lab targets.

## Test

```bash
pytest
```

Unit/fixture tests cover parsing, scope rejection, config, CVE matching, checks,
tool adapters and export. The Metasploitable integration test is skipped unless
`ICEPICK_LAB_TARGET` is set and nmap is installed.

## Licence

MIT - see [`LICENSE`](LICENSE). The bundled NVD data is US-government public
domain. Third-party tools are invoked, not redistributed.
