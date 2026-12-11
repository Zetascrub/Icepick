# ICEPICK - Technical Design & Initial Build Plan
**Status:** Working design baseline · **Version:** 0.2 draft · **Date:** 4 December 2026  
**First planned release:** v0.1.0 - *First Contact*

> **Implementation note (updated 5 December 2026).** The codebase has advanced
> past this draft through **v0.5 - _Live Wire_**. Delivered beyond First
> Contact: explicit verification + rechecks (Ghost Protocol), observation
> correlation and consolidated findings (Signal Noise), web reconnaissance
> (Neon Mirage), and a service-check/tool-adapter layer plus offline version→CVE
> matching from a bundled public-domain NVD catalog (Live Wire). The principles
> in §2 and the evidence/scope model (§4) still govern; the roadmap table in §8
> and the "deferred" list in §9 are retained as the historical plan - see the
> per-milestone notes added there.

## 1. Purpose
Icepick is a lightweight, modular, auditable security-testing orchestrator. It coordinates established tools, enforces authorised scope, captures reproducible evidence, and turns observations into structured assessment data. It is designed to be enjoyable to operate on a small cyberdeck while remaining useful in Kali Linux and Exegol.

**Primary objective:** Make authorised reconnaissance repeatable, understandable and evidence-rich without forcing an operator to manually coordinate every tool.

**Non-goals:** Replacing every mature scanner; automatically writing full client reports; depending on an LLM; guaranteeing identical live scan results; exploiting targets without explicit policy and authorisation.

## 2. Design principles
1. **Scope and safety first.** Validate targets and allowed operations before execution. Fail closed on ambiguity.
2. **One engine, multiple interfaces.** Interactive setup and noninteractive CLI share configuration, validation and orchestration.
3. **Capability-based modules.** Request a capability (e.g. `enumerate_services`, `capture_web_screenshots`) rather than hard-code a tool name.
4. **Use mature tools first.** Wrap Nmap, Nuclei, WhatWeb, EyeWitness, etc. when relevant; write native checks only where justified.
5. **Deterministic processing.** Given identical raw evidence, parser version and configuration, normalized output should be reproducible. Live scans can vary.
6. **Evidence provenance.** Keep raw output, commands, tool versions, timestamps, exit codes, hashes and references to affected assets.
7. **Separate observations, issues and reportable findings.** Correlate without suppressing distinct problems.
8. **Verification is explicit.** Version-based hints are not confirmed vulnerabilities; consider backported fixes and environmental factors.
9. **Low overhead and graceful degradation.** Support a Raspberry Pi 4B cyberdeck, Exegol and Kali; detect optional dependencies.
10. **Incremental delivery.** Finish and test one useful vertical slice before expanding.

## 3. Intended environments
- **Development host:** Nobara Linux desktop, with source controlled in Git.
- **Primary initial runtime:** Exegol container; source directory bind-mounted from Nobara.
- **Additional runtimes:** Kali Linux and Raspberry Pi 4B PocketTerm cyberdeck.
- **Lab targets:** Metasploitable 2 VM (infrastructure) and OWASP Juice Shop Docker container (future web module).
- **Networking:** Deliberately isolated lab network(s), no direct exposure of vulnerable targets to home LAN or internet. Exegol-to-libvirt/Docker connectivity must be explicitly configured and tested; never assume automatic cross-network routing.
- **Testing approach:** Unit tests with stored tool output; integration tests against isolated lab targets.

## 4. Functional architecture
```text
Interactive TUI / CLI flags
          |
   Configuration loader
          |
  Scope & policy validator
          |
    Assessment engine
          |
   Capability scheduler
          |
   Module / adapter registry
       |           |
   External       Native
   adapters       checks
       |           |
   Raw evidence + events
          |
  Normalisation & correlation
          |
  Assessment store / exports
          |
 JSON / Markdown / future downstream integrations
```

### 4.1 Configuration
A versioned assessment configuration should specify:
- Assessment ID and human-readable name
- Authorised targets and explicit exclusions
- Profile (`safe`, later `standard` or custom) and permitted check classes
- Requested capabilities
- Rate/concurrency limits and timeouts
- Evidence/output directory
- Optional adapter preferences

All interfaces use the same schema and validation. Scope validation must apply to generated commands and redirects/discovered hosts, not just the initial user input. No automatic expansion into out-of-scope assets.

### 4.2 Module contract - initial proposal
Every module declares:
- `module_id`, `module_version`, supported `capabilities`
- required executables/packages and compatible versions
- supported target types, operating systems, resource needs
- intrusiveness level, permission requirements, and expected artifacts

At execution time it receives a validated context: assessment ID, authorised target set, policy/profile, workspace paths, cancellation signal and resource limits.

It emits structured progress/events, normalized observations, references to raw evidence, and an explicit completion status. The orchestrator owns scheduling, policy checks, lifecycle and persistent state; adapters own invocation and parsing of their particular tools.

**Initial capability:** `enumerate_services` via Nmap. Other capabilities are future candidates, not v0.1 commitments.

### 4.3 Data model
- **Assessment:** ID, config snapshot, policy, timestamps, state and history.
- **Asset:** host, IP, hostname, URL or other stable target identity.
- **Execution:** module, exact argv/command, environment metadata (redacted), tool version, start/end times, exit status, stdout/stderr locations and hashes.
- **Observation:** atomic assertion, source execution, affected asset/service, raw evidence reference, confidence and timestamp.
- **Issue:** correlated pattern across one or more observations.
- **Finding:** reportable conclusion, severity, verification status, affected assets, evidence references and remediation context.
- **Recheck:** later verification execution linked to the original issue/finding, preserving previous states.

Use severity `informational`, `low`, `medium`, `high`, `critical` where applicable. Keep confidence separate from verification (`confirmed`, `suspected`, `inconclusive`, `not_verified`).

Example: 50 affected hosts with the same supported issue may become one finding listing 50 assets, but distinct root causes/remediations must remain distinct.

### 4.4 Evidence
Each run should preserve:
- Assessment config and scope/policy snapshot
- Tool name/version, exact argument vector and execution timestamps
- Exit code and redacted stdout/stderr
- Raw tool outputs (e.g. Nmap XML), SHA-256 hashes and parser version
- Normalized JSON observations and human-readable Markdown summary
- Stable links from observations/findings to source executions and raw files

Sensitive content must be redacted deliberately; never commit live client evidence or secrets to a public repository. Rechecks append history rather than overwrite it.

### 4.5 Dependency handling
At startup detect required tools and versions, show available/unavailable capabilities and explain missing dependencies. No silent installations. Exegol installations may be ephemeral. v0.1 needs only Nmap detection and useful missing-tool guidance.

## 5. User experience
**Two entry paths, one engine:**
- `icepick` - interactive assessment wizard: name → scope → profile → review → run.
- `icepick scan --config assessment.yaml` - scripted execution.
- Future: `icepick resume <id>`, `icepick findings <id>`, targeted rechecks.

**Display philosophy:** Cyberpunk-inspired but readable. On PocketTerm, a compact single-screen dashboard showing current operation, progress, assets, services, issues and errors. On larger terminals, optional three-pane tmux arrangement:
1. Mission control/status
2. Commands and execution logs
3. Findings/verification overview

The scan engine must not depend on the UI lifecycle; support reconnecting to persisted run state/events. Consider Rich/Textual for UI and tmux for optional layout. Keep animations and decorative effects optional and low-cost.

## 6. AI and downstream reporting
No LLM or AI dependency in Icepick. Exports are structured for optional external analysis and manual verification. A separately maintained Claude Business skill may consume permitted evidence and help draft Markdown findings or import to an employer reporting system, subject to contractual controls, client approval and data handling rules. Employer-specific integration is not part of the public core.

## 7. Test strategy
**Unit/fixture tests:** Parse saved Nmap XML; check normalization, correlation rules, stable export, invalid input, failures and scope validation. Identical fixture/config/parser versions should produce equivalent normalized content (excluding intentionally variable run metadata).

**Integration tests:** Scan a known Metasploitable 2 VM in an isolated network; confirm discovery, service enumeration, events, evidence, and exports. Maintain a baseline of expected observations with tolerances for live variability.

**Later web tests:** OWASP Juice Shop container for HTTP fingerprinting, headers, screenshots and more advanced web capabilities, with verification standards appropriate to each check.

**Safety tests:** Reject out-of-scope addresses, unsupported targets, disallowed check types and unsafe automatic target expansion.

## 8. Release identity and narrative
Working theme: cyberpunk / sci-fi black-ops system coming online. Each milestone gets a codename, short fictional mission briefing and plain-language technical changelog. Codenames are flexible; avoid promising a fixed release calendar.

| Version | Provisional codename | Theme / technical scope | Status |
|---|---|---|---|
| v0.1.0 | **First Contact** | Nmap discovery/enumeration, scope validation, basic dashboard, evidence export | ✅ delivered |
| v0.2.x | **Ghost Protocol** | Explicit verification and targeted rechecks | ✅ delivered |
| v0.3.x | **Signal Noise** | Observation correlation, deduplication and finding consolidation | ✅ delivered |
| v0.4.x | **Neon Mirage** | Initial web reconnaissance / Juice Shop | ✅ delivered |
| v0.5.x | **Live Wire** | Service checks + external tool adapters (NSE, nuclei, feroxbuster/ffuf, sqlmap, sslscan, enum4linux-ng, dig); unauthenticated vuln checks; offline version→CVE via bundled NVD catalog; `scan --deep` aim-and-enumerate; full-port and opt-in UDP sweeps | ✅ delivered |
| Later | To be decided | More capabilities, orchestration, integrations and refinement | - |

Only *First Contact* is committed as the first target. Later codenames and ordering are illustrative. Startup may show an optional one-time mission briefing per release.

## 9. First Contact - v0.1 acceptance criteria
A release is done when:
1. Icepick starts inside Exegol and reports whether Nmap is installed.
2. An operator can supply an explicit authorised Metasploitable lab target and scan profile.
3. Out-of-scope and invalid targets are rejected before execution.
4. The engine runs a bounded Nmap service-enumeration command without shell interpolation.
5. A basic terminal dashboard displays meaningful progress and final status.
6. The run preserves Nmap XML, exact argv, version, timestamps, exit code, stdout/stderr, hashes and configuration.
7. Nmap XML is parsed into structured host/port/service observations.
8. JSON and concise Markdown summaries are exported with evidence references.
9. Unit tests pass for parsing, export and scope rejection.
10. The integration test succeeds in the isolated lab and can be rerun.

**Explicitly deferred (at v0.1):** Vulnerability confirmation, exploit modules, full web scanning, AI, automated client reports, advanced correlation, distributed scanning and polished multi-pane UI.

> **Update (v0.5):** verification, active exploit-confirming checks, web recon/
> directory search, correlation and consolidated findings are now delivered.
> Still deferred: AI, automated client reports, distributed scanning, and a
> polished multi-pane UI.

## 10. Initial implementation steps
**Step 1 - Review the previous Icepick baseline.** Link the old repository or upload its code/design. Inventory reusable components, dependencies, data models and known limitations. Do not rewrite blindly.

**Step 2 - Freeze the first vertical slice.** Confirm v0.1 acceptance criteria, scope model, directory structure and minimal dependencies. Decide what to retain from the baseline.

**Step 3 - Create fixtures and tests.** Save representative Nmap XML (no client data). Implement parser tests, scope tests and evidence export tests.

**Step 4 - Implement the core engine.** Versioned config, target validation, assessment IDs, execution records, cancellation, event stream and file-backed workspace.

**Step 5 - Implement Nmap adapter.** Detect binary/version, build safe argv, invoke with bounded runtime, capture XML/logs, parse observations and handle partial failures.

**Step 6 - Implement first interface.** CLI path plus a simple readable terminal dashboard. Add interactive wizard only as much as necessary to satisfy the agreed release scope.

**Step 7 - Test in Exegol.** Bind-mount source, validate connectivity to isolated Metasploitable, run end-to-end assessment, inspect outputs and fix defects.

**Step 8 - Tag First Contact.** Publish a short mission briefing, release notes, known limitations and setup instructions; never include private evidence.

## 11. Decisions to revisit after baseline review
- Python package layout and dependency choices; reuse existing code where sound
- Config schema and persistent store (files first vs SQLite)
- Precise scope representation, hostname resolution and discovered target policy
- Minimal dashboard implementation (Rich vs Textual)
- Supported Nmap flags and safe scan profile
- Whether tmux integration belongs in v0.1 or later
- Repository licensing, contribution guidance and public/private separation

## 12. Working philosophy
Build for personal usefulness and enjoyment, not adoption metrics. Ship a small, demonstrably working milestone; then decide what is fun and valuable next. The roadmap is a direction, not a debt.
