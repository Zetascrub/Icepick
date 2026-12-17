"""Command-line entry points (design §5).

    icepick                      interactive assessment wizard
    icepick scan --config a.yaml scripted run from a config file
    icepick scan --scope scope.txt --name lab   scripted run from flags
    icepick doctor [--fix]       report tool availability (--fix: print install commands)
    icepick import nvd [kw...]   (re)build the offline NVD CVE catalog
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import sys
import threading
from pathlib import Path

from rich.console import Console
from rich.prompt import Confirm, Prompt

from icepick import __codename__, __version__, tools
from icepick.audit import AuditLog
from icepick.config import PROFILES, AssessmentConfig, ConfigError, Limits, Scope, _parse_port_spec
from icepick.dashboard import Dashboard
from icepick.engine import (
    EngineError,
    check_dependencies,
    load_view,
    run_assessment,
    run_checks,
    run_deep,
    run_recheck,
    run_verify,
    run_web_recon,
)
from icepick.scope import ScopeError, read_scope_file

console = Console()


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "enumerate":
        return _cmd_scan(args, enumerate_all=True)
    if args.command == "doctor":
        return _cmd_doctor(fix=getattr(args, "fix", False))
    if args.command == "campaign":
        return _cmd_campaign(args)
    if args.command == "recheck":
        return _cmd_recheck(args)
    if args.command == "verify":
        return _cmd_verify(args)
    if args.command == "show":
        return _cmd_show(args)
    if args.command == "findings":
        return _cmd_findings(args)
    if args.command == "web":
        return _cmd_web(args)
    if args.command == "check":
        return _cmd_check(args)
    if args.command == "report":
        return _cmd_report(args)
    if args.command == "import":
        return _cmd_import(args)
    if args.command == "creds":
        return _cmd_creds(args)
    return _cmd_wizard()


# Depth presets spanning scope + intrusiveness, so one word replaces the
# flag soup (--ports all --udp --confirm ...). Explicit flags still win.
_LEVELS = {
    "quick": {"ports": "top-1000", "profile": "safe", "udp": False,
              "deep": False, "confirm": False},
    "standard": {"ports": "all", "profile": "safe", "udp": False,
                 "deep": True, "confirm": False},
    "complete": {"ports": "all", "profile": "thorough", "udp": True,
                 "deep": True, "confirm": True},
}


def _add_scan_args(s: argparse.ArgumentParser) -> None:
    """Target/port/output args shared by `scan` and `enumerate`."""
    s.add_argument("--config", help="assessment config YAML")
    s.add_argument("--scope", help="scope file (one target per line)")
    s.add_argument("--target", action="append", default=[], help="target (repeatable)")
    s.add_argument("--exclude", action="append", default=[], help="exclusion (repeatable)")
    s.add_argument("--name", help="assessment name")
    s.add_argument("--profile", default=None, choices=sorted(PROFILES))
    s.add_argument("--level", default=None, choices=sorted(_LEVELS),
                   help="depth preset: quick (top-1000, no deep), standard (all "
                        "TCP + deep), complete (all TCP+UDP, deep, active). "
                        "Explicit --ports/--profile/--udp/--deep/--confirm override it.")
    s.add_argument("--ports", default=None,
                   help="port spec, 'top-100', 'top-1000', or 'all' (full 1-65535 sweep)")
    s.add_argument("--udp", action="store_true",
                   help="also sweep common UDP ports (needs root for nmap -sU)")
    s.add_argument("--output", default=None, help="output directory")
    s.add_argument("--host-timeout", type=int, default=None, help="per-host seconds")
    s.add_argument("--quiet", action="store_true", help="plain output, no live dashboard")
    s.add_argument("--dry-run", action="store_true",
                   help="print the resolved plan (what a --level expands to) and exit")
    s.add_argument("--web", action="store_true",
                   help="run web recon on discovered HTTP services after the scan")
    s.add_argument("--deep", action="store_true",
                   help="after the scan auto-run web recon and service checks "
                        "(safe tier); implied by `enumerate`")
    s.add_argument("--confirm", action="store_true",
                   help="also run active checks that trigger backdoors/exploits to "
                        "confirm (lab targets only)")
    s.add_argument("--gentle", action="store_true",
                   help="throttle web tools against fragile targets")
    s.add_argument("--json", action="store_true",
                   help="print the machine-readable assessment view as JSON to stdout "
                        "(use with --quiet for a clean pipe)")
    s.add_argument("--creds-file", default=None,
                   help="YAML credential file for authenticated enumeration "
                        "(gitignored; entries may use secret_env)")
    s.add_argument("--cred", action="append", default=[], metavar="SERVICE:USER:SECRET",
                   help="inline credential (repeatable); secret is visible in shell "
                        "history/ps - prefer --creds-file")
    s.add_argument("--no-crack", dest="crack", action="store_false", default=True,
                   help="do not offline-crack captured hashes into reusable creds "
                        "(cracking runs by default when hashcat + a wordlist are present)")
    s.add_argument("--crack-wordlist", default=None,
                   help="wordlist for offline cracking (default: rockyou if found)")
    s.add_argument("--crack-timeout", type=int, default=300,
                   help="per-hash-type cracking wall-clock cap in seconds (default 300)")
    s.add_argument("--userlist", default=None,
                   help="candidate usernames for the Kerberos AS-REQ probe (one per "
                        "line); use it to feed OSINT-harvested names - permute real "
                        "names into first.last/flast with icepick.kerberos.permute_usernames. "
                        "Overrides the built-in list for that probe")


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="icepick",
                                description=f"IcePick v{__version__} ({__codename__})")
    p.add_argument("--version", action="version",
                   version=f"icepick {__version__} ({__codename__})")
    sub = p.add_subparsers(dest="command")

    _add_scan_args(sub.add_parser("scan", help="scan only (add --deep to enumerate)"))
    _add_scan_args(sub.add_parser(
        "enumerate", help="aim-and-enumerate: scan, then auto-launch per-service "
        "deep enumeration (web recon + service checks)"))

    doctor_p = sub.add_parser("doctor", help="report external tool availability")
    doctor_p.add_argument("--fix", action="store_true",
                          help="also print copy-paste install commands for missing tools "
                               "(prints only - never runs them)")

    c = sub.add_parser("creds", help="load and list configured credentials "
                       "(secrets redacted) - verifies your credential config")
    c.add_argument("--creds-file", default=None,
                   help="YAML secret file (gitignored); entries may use secret_env")
    c.add_argument("--cred", action="append", default=[], metavar="SERVICE:USER:SECRET",
                   help="inline credential (repeatable); secret is visible in shell "
                        "history/ps - prefer --creds-file")

    cp = sub.add_parser("campaign",
                        help="run a multi-target campaign (resumable) from a YAML file")
    cp.add_argument("file", help="campaign YAML file")
    cp.add_argument("--restart", action="store_true",
                    help="ignore saved progress and re-run every target")
    cp.add_argument("--recheck", action="store_true",
                    help="re-scan already-run targets and report what changed "
                         "since the last run (monitoring mode)")
    cp.add_argument("--every", default=None, metavar="INTERVAL",
                    help="run on a schedule: baseline pass, then recheck every "
                         "INTERVAL (e.g. 30m, 6h, 1d). Runs until Ctrl-C; meant "
                         "to run unattended under nohup/systemd.")
    cp.add_argument("--max-runs", type=int, default=0,
                    help="with --every, stop after this many passes (0 = forever)")
    cp.add_argument("--status", action="store_true",
                    help="show saved progress and exit without running")

    r = sub.add_parser("recheck", help="re-run a saved assessment and diff it")
    r.add_argument("assessment", help="assessment id or directory")
    r.add_argument("--runs-dir", default="runs", help="where assessments live")
    r.add_argument("--target", action="append", default=[],
                   help="limit recheck to this target (repeatable, must be in scope)")
    r.add_argument("--ports", default=None, help="limit recheck to these ports")
    r.add_argument("--verify", action="store_true",
                   help="auto-verify results after the recheck")
    r.add_argument("--quiet", action="store_true")

    v = sub.add_parser("verify", help="verify observations (auto-probe or set status)")
    v.add_argument("assessment", help="assessment id or directory")
    v.add_argument("--runs-dir", default="runs")
    v.add_argument("--target", action="append", default=[], help="limit to target")
    v.add_argument("--ports", default=None, help="limit to these ports")
    v.add_argument("--set", dest="set_status", default=None,
                   help="operator override: set status "
                        "(not_verified|suspected|confirmed|inconclusive)")
    v.add_argument("--note", default=None, help="note to record with --set")
    v.add_argument("--quiet", action="store_true")

    sh = sub.add_parser("show", help="show current state of a saved assessment")
    sh.add_argument("assessment", help="assessment id or directory")
    sh.add_argument("--runs-dir", default="runs")

    fi = sub.add_parser("findings", help="list consolidated findings for an assessment")
    fi.add_argument("assessment", help="assessment id or directory")
    fi.add_argument("--runs-dir", default="runs")

    w = sub.add_parser("web", help="probe discovered web services (HTTP recon)")
    w.add_argument("assessment", help="assessment id or directory")
    w.add_argument("--runs-dir", default="runs")
    w.add_argument("--target", action="append", default=[], help="limit to target")
    w.add_argument("--ports", default=None, help="limit to these ports")
    w.add_argument("--timeout", type=float, default=5.0, help="per-request seconds")
    w.add_argument("--quiet", action="store_true")

    ck = sub.add_parser("check", help="NSE-backed verification of discovered services")
    ck.add_argument("assessment", help="assessment id or directory")
    ck.add_argument("--runs-dir", default="runs")
    ck.add_argument("--confirm", action="store_true",
                    help="enable active checks that trigger a backdoor/exploit to "
                         "confirm (lab targets only)")
    ck.add_argument("--gentle", action="store_true",
                    help="throttle web tools (fewer threads, lower rate) so a scan "
                         "won't knock over a fragile app")
    ck.add_argument("--target", action="append", default=[], help="limit to target")
    ck.add_argument("--ports", default=None, help="limit to these ports")
    ck.add_argument("--timeout", type=float, default=120, help="per-check seconds")
    ck.add_argument("--quiet", action="store_true")

    rp = sub.add_parser("report",
                        help="combine saved assessments into one engagement report")
    rp.add_argument("assessments", nargs="+", help="assessment ids or directories")
    rp.add_argument("--runs-dir", default="runs")
    rp.add_argument("--output", default="icepick-report", help="output directory")
    rp.add_argument("--name", default="Engagement - combined", help="report title")

    im = sub.add_parser("import", help="(re)build an offline catalog from a public feed")
    im.add_argument("catalog", choices=["nvd"], help="which catalog to build")
    im.add_argument("keywords", nargs="*",
                    help="products to fetch (default: a built-in common-service set)")
    im.add_argument("--api-key", default=None,
                    help="NVD API key (far higher rate limit; strongly recommended)")
    im.add_argument("--max", type=int, default=None,
                    help="cap entries fetched per keyword (for a quick refresh)")
    im.add_argument("--db", default=None, help="catalog db path (default: bundled)")
    im.add_argument("--append", action="store_true",
                    help="add to the existing catalog instead of rebuilding it")
    return p


def _config_from_args(args) -> AssessmentConfig:
    if args.config:
        cfg = AssessmentConfig.from_yaml(args.config)
    else:
        targets = list(args.target)
        if args.scope:
            targets += read_scope_file(args.scope)
        if not targets:
            raise ConfigError("Provide --config, --scope or at least one --target")
        cfg = AssessmentConfig(
            name=args.name or "assessment",
            scope=Scope(targets=targets, exclusions=list(args.exclude)),
        )
    # Flag overrides (apply on top of a loaded config too). A --level preset is
    # for the config-less CLI path: a loaded config is authoritative for scan
    # scope, so level fills profile/ports/udp only when no config was given.
    # Explicit flags still win either way.
    lvl = _LEVELS.get(getattr(args, "level", None) or "", {})
    use_level = bool(lvl) and not args.config
    if args.name:
        cfg.name = args.name
    if args.profile:
        cfg.profile = args.profile
    elif use_level and lvl.get("profile"):
        cfg.profile = lvl["profile"]
    if args.ports:
        cfg.ports = args.ports
    elif use_level and lvl.get("ports"):
        cfg.ports = lvl["ports"]
    if getattr(args, "udp", False) or (use_level and lvl.get("udp")):
        cfg.udp = True
    if args.output:
        cfg.output_dir = args.output
    if args.host_timeout:
        cfg.limits = Limits(host_timeout=args.host_timeout,
                            max_targets=cfg.limits.max_targets)
    if args.scope and args.config:
        cfg.scope.targets += read_scope_file(args.scope)
    if args.exclude and args.config:
        cfg.scope.exclusions += list(args.exclude)
    return cfg


def _plan_summary(cfg, *, deep: bool, confirm: bool, web: bool,
                  credentials=None, level: str | None = None) -> str:
    """One human line of what a run will actually do - so a --level is never a mystery."""
    depth = "full enumeration" if deep else ("web recon" if web else "scan only")
    bits = [f"{len(cfg.resolved_targets())} target(s)",
            f"ports {cfg.ports}" + (" +udp" if cfg.udp else ""),
            f"profile {cfg.profile}", depth]
    if confirm:
        bits.append("active --confirm checks")
    if credentials and credentials.items:
        bits.append(f"{len(credentials.items)} credential(s)")
    return (f"level {level}: " if level else "") + ", ".join(bits)


def _cmd_scan(args, enumerate_all: bool = False) -> int:
    try:
        cfg = _config_from_args(args)
    except (ConfigError, ScopeError) as exc:
        console.print(f"[red]Config error:[/red] {exc}")
        return 2
    from icepick.credentials import load_credentials
    try:
        creds, warnings = load_credentials(getattr(args, "creds_file", None),
                                           getattr(args, "cred", None))
    except (OSError, ValueError) as exc:
        console.print(f"[red]Credential error:[/red] {exc}")
        return 2
    for w in dict.fromkeys(warnings):
        console.print(f"[yellow]warn[/yellow] {w}")
    level = getattr(args, "level", None)
    lvl = _LEVELS.get(level or "", {})
    deep = args.deep or enumerate_all or lvl.get("deep", False)
    confirm = args.confirm or lvl.get("confirm", False)
    plan = _plan_summary(cfg, deep=deep, confirm=confirm, web=args.web,
                         credentials=creds, level=level)
    if getattr(args, "dry_run", False):
        console.print(f"[bold]Plan[/bold]: {plan}")
        console.print("[dim]Dry run - nothing was scanned.[/dim]")
        return 0
    if not (args.quiet or getattr(args, "json", False)):
        console.print(f"[dim]Plan: {plan}[/dim]")
    return _run(cfg, quiet=args.quiet, web=args.web,
                deep=deep, confirm=confirm,
                gentle=args.gentle, credentials=creds,
                do_crack=getattr(args, "crack", True),
                crack_wordlist=getattr(args, "crack_wordlist", None),
                crack_timeout=getattr(args, "crack_timeout", 300),
                userlist=getattr(args, "userlist", None),
                json_out=getattr(args, "json", False))


def _deep_tool_status() -> dict[str, bool]:
    """Presence of the tools the deep-enumeration checks invoke directly."""
    extra = {a.tool: a.available() for a in tools.ADAPTERS if a.tool != "icepick"}
    extra["searchsploit"] = tools.searchsploit_available()
    extra["smbclient"] = tools.smb_spider_available()
    return extra


def _warn_missing_tools(quiet: bool, out: Console | None = None) -> bool:
    """Before a deep/web run, warn about enumeration tools that aren't installed
    (their checks are silently skipped otherwise). Returns False if the operator
    chose to abort; never blocks a non-interactive (quiet) run."""
    out = out or console
    missing = sorted(n for n, ok in _deep_tool_status().items() if not ok)
    if not missing:
        return True
    out.print(f"[yellow]Note:[/yellow] {len(missing)} enumeration tool(s) not found - "
              "their checks will be skipped:")
    out.print(f"  [dim]{', '.join(missing)}[/dim]")
    out.print("[dim]Kali/Exegol ship these; `icepick doctor` lists everything.[/dim]")
    if quiet:
        return True
    return Confirm.ask("Continue anyway?", default=True)


# install command per tool/label as `doctor` names it; apt entries (clean, no inline
# comment) are grouped into one line by _install_plan, the rest printed as-is.
_INSTALL: dict[str, str] = {
    "nmap": "apt install nmap", "sqlmap": "apt install sqlmap",
    "sslscan": "apt install sslscan", "chromium": "apt install chromium",
    "dig": "apt install dnsutils", "searchsploit": "apt install exploitdb",
    "smbclient": "apt install smbclient", "feroxbuster": "apt install feroxbuster",
    "ffuf": "apt install ffuf", "ldapsearch": "apt install ldap-utils",
    "enum4linux-ng": "pipx install enum4linux-ng", "nxc": "pipx install netexec",
    "smbmap": "pipx install smbmap",
    "nuclei": "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
    "kerbrute": "go install github.com/ropnop/kerbrute@latest",
    "evil-winrm": "gem install evil-winrm", "SecLists": "apt install seclists",
    "kerberoast (GetUserSPNs)": "pipx install impacket",
    "asrep-roast (GetNPUsers)": "pipx install impacket",
    "secretsdump": "pipx install impacket", "netexec (nxc)": "pipx install netexec",
}


def _install_plan(missing: list[str]) -> list[str]:
    """Collapse the missing tools' install commands into a copy-paste plan: one
    grouped `sudo apt install ...` line plus each non-apt command, de-duplicated."""
    cmds = [_INSTALL.get(m, f"# install {m} manually") for m in missing]
    apt_pkgs, other = [], []
    for c in dict.fromkeys(cmds):                      # dedup, keep order
        (apt_pkgs if c.startswith("apt install ") else other).append(c)
    plan = []
    if apt_pkgs:
        plan.append("sudo apt install "
                    + " ".join(c[len("apt install "):] for c in apt_pkgs))
    plan.extend(other)
    return plan


def _cmd_doctor(fix: bool = False) -> int:
    console.print(f"[bold cyan]IcePick[/bold cyan] v{__version__} ({__codename__})")
    missing: list[str] = []
    probe = AssessmentConfig(name="_doctor", scope=Scope(targets=["127.0.0.1"]))
    for dep in check_dependencies(probe):
        if dep.present:
            console.print(f"  [green]OK[/green]   {dep.name} v{dep.version}")
        else:
            console.print(f"  [red]MISS[/red] {dep.name} - {dep.hint or 'not found'}")
            missing.append(dep.name)
    # Deep-enumeration tools are invoked directly (not as capability modules),
    # so check_dependencies can't see them; report them so an operator knows
    # what `enumerate`/`check` will actually be able to run. Each is optional -
    # a missing one only skips its own check.
    extra = _deep_tool_status()
    console.print("[dim]deep enumeration (enumerate / check):[/dim]")
    for name in sorted(extra):
        if extra[name]:
            console.print(f"  [green]OK[/green]   {name}")
        else:
            console.print(f"  [yellow]opt[/yellow]  {name} - not found (that check is skipped)")
            missing.append(name)
    # Optional credentialed AD tools (Exegol/Kali): used only with --creds-file/--cred;
    # a missing one just skips its enumeration.
    from icepick import kali_tools
    console.print("[dim]credentialed AD tools (Exegol/Kali, used with --creds-file):[/dim]")
    for label, present in kali_tools.toolset_status():
        if present:
            console.print(f"  [green]OK[/green]   {label}")
        else:
            console.print(f"  [yellow]opt[/yellow]  {label} - not found")
            missing.append(label)
    # Offline cracking: turns captured hash loot into reusable creds in the deep flow.
    from icepick import crack as _crack
    console.print("[dim]offline cracking (auto crack -> credential reuse):[/dim]")
    if _crack.available():
        wl = _crack.default_wordlist()
        tail = f" (+ wordlist {wl})" if wl else " - no default wordlist; pass --crack-wordlist"
        console.print("  [green]OK[/green]   hashcat" + tail)
    else:
        console.print("  [yellow]opt[/yellow]  hashcat - not found (captured hashes are "
                      "saved to loot/ but not auto-cracked)")
        missing.append("hashcat")
    # Optional wordlists: SecLists widens username / content-discovery lists when
    # present; its absence only means the smaller bundled lists are used.
    from icepick import kerberos
    sl = kerberos.seclists_userlist() or tools._discovery_wordlist_file()
    console.print("[dim]wordlists:[/dim]")
    if sl:
        console.print(f"  [green]OK[/green]   SecLists detected ({sl})")
    else:
        console.print("  [yellow]opt[/yellow]  SecLists not found - `apt install seclists` "
                      "(or git clone) for larger username / content lists")
        missing.append("SecLists")
    if fix:
        plan = _install_plan(missing)
        if not plan:
            console.print("\n[green]Nothing missing - fully equipped.[/green]")
        else:
            console.print("\n[bold]To install what's missing[/bold] "
                          "(review before running; IcePick does not run these):")
            for line in plan:
                console.print(f"  {line}")
    return 0


def _cmd_creds(args) -> int:
    from icepick.credentials import load_credentials
    try:
        creds, warnings = load_credentials(args.creds_file, args.cred)
    except (OSError, ValueError) as exc:
        console.print(f"[red]Credential error:[/red] {exc}")
        return 2
    for w in dict.fromkeys(warnings):                # de-dup, keep order
        console.print(f"[yellow]warn[/yellow] {w}")
    if not creds:
        console.print("No credentials configured. Use --creds-file or --cred.")
        return 0
    console.print("[bold]Configured credentials[/bold] [dim](secrets redacted)[/dim]:")
    for c in creds.items:
        state = "[green]secret set[/green]" if c.secret else "[red]secret MISSING[/red]"
        console.print(f"  [cyan]{c.service}[/cyan]  {c.principal}  {state}  "
                      f"[dim]({c.source})[/dim]")
    return 0


def _ask_profile() -> str:
    names = sorted(PROFILES)
    if len(names) == 1:                 # don't ask a one-option question
        console.print(f"Profile: [cyan]{names[0]}[/cyan] "
                      f"[dim]- {PROFILES[names[0]]['description']}[/dim]")
        return names[0]
    default_name = "safe" if "safe" in names else names[0]
    console.print("[bold]Profile[/bold]:")
    for i, n in enumerate(names, 1):
        console.print(f"  [cyan]{i}[/cyan]) {n:<9}[dim]{PROFILES[n]['description']}[/dim]")
    choice = Prompt.ask("Choose profile",
                        choices=[str(i) for i in range(1, len(names) + 1)],
                        default=str(names.index(default_name) + 1))
    return names[int(choice) - 1]


_PORT_PRESETS = [
    ("top-100", "100 most common ports - fast (default)"),
    ("top-1000", "1000 most common ports - broader, nmap's default set"),
    ("all", "all 65535 ports - thorough but slow"),
    ("custom", "enter your own, e.g. 22,80,443,8000-8100"),
]


def _ask_ports() -> str:
    console.print("[bold]Ports[/bold]:")
    for i, (val, desc) in enumerate(_PORT_PRESETS, 1):
        console.print(f"  [cyan]{i}[/cyan]) {val:<9}[dim]{desc}[/dim]")
    choice = Prompt.ask("Choose ports",
                        choices=[str(i) for i in range(1, len(_PORT_PRESETS) + 1)],
                        default="1")
    val = _PORT_PRESETS[int(choice) - 1][0]
    if val == "custom":
        return Prompt.ask("  Enter port spec", default="top-100")
    return val


_LEVEL_MENU = [
    ("quick", "fast look - top 1000 TCP ports, scan + safe checks"),
    ("standard", "recommended - all TCP ports, full enumeration, safe"),
    ("complete", "thorough - all TCP + UDP, full enum, active --confirm checks (lab only)"),
]


def _ask_level() -> str | None:
    """The wizard's primary question: pick a depth preset. Returns a _LEVELS key, or
    None for 'advanced' (fall through to the per-setting profile/ports/enum prompts)."""
    console.print("[bold]How thorough?[/bold]")
    for i, (name, desc) in enumerate(_LEVEL_MENU, 1):
        console.print(f"  [cyan]{i}[/cyan]) {name:<9}[dim]{desc}[/dim]")
    console.print(f"  [cyan]{len(_LEVEL_MENU) + 1}[/cyan]) advanced  "
                  f"[dim]set profile / ports / enumeration yourself[/dim]")
    choice = Prompt.ask("Choose", default="2",
                        choices=[str(i) for i in range(1, len(_LEVEL_MENU) + 2)])
    idx = int(choice) - 1
    return _LEVEL_MENU[idx][0] if idx < len(_LEVEL_MENU) else None


def _ask_credentials():
    """Optionally collect credentials for authenticated enumeration. Secrets are read
    hidden and never echoed or written to disk/logs. Returns a Credentials or None."""
    from icepick.credentials import Credential, Credentials, _split_principal
    if not Confirm.ask("Add credentials for authenticated enumeration (AD/SMB)?",
                       default=False):
        return None
    console.print("[dim]Username as DOMAIN\\user or user@domain. Blank username to finish. "
                  "Secrets are hidden and never written to disk or logs.[/dim]")
    items = []
    while True:
        user = Prompt.ask("  Username (blank to finish)", default="").strip()
        if not user:
            break
        secret = Prompt.ask("  Password", password=True)
        domain, username = _split_principal(user)
        cred = Credential("*", username, secret, domain, "wizard")
        items.append(cred)
        console.print(f"  [green]added[/green] {cred.principal} [dim](secret set)[/dim]")
    return Credentials(items) if items else None


def _cmd_wizard() -> int:
    console.print(f"[bold cyan]IcePick[/bold cyan] v{__version__} - {__codename__}")
    console.print("[dim]Interactive assessment setup. Ctrl-C to abort.[/dim]\n")
    if not _warn_missing_tools(quiet=False):
        console.print("[yellow]Aborted.[/yellow]")
        return 0
    creds = None
    try:
        name = Prompt.ask("Assessment name", default="lab-assessment")
        scope_file = Prompt.ask("Scope file (blank to type targets)", default="")
        targets: list[str] = []
        if scope_file:
            targets = read_scope_file(scope_file)
        else:
            raw = Prompt.ask("Targets (comma or space separated)")
            targets = [t for t in raw.replace(",", " ").split() if t]
        level = _ask_level()
        if level:                                   # a preset fills every knob at once
            lvl = _LEVELS[level]
            profile, ports, udp = lvl["profile"], lvl["ports"], lvl["udp"]
            deep, confirm = lvl["deep"], lvl["confirm"]
        else:                                        # advanced: ask each the old way
            profile = _ask_profile()
            ports = _ask_ports()
            udp = False
            deep = Confirm.ask(
                "Run full enumeration? (web discovery, nuclei, service checks - "
                "slower, active)", default=(profile == "thorough"))
            confirm = deep
        creds = _ask_credentials()
        cfg = AssessmentConfig(name=name, scope=Scope(targets=targets),
                               profile=profile, ports=ports, udp=udp)
        cfg.validate()
    except (ConfigError, ScopeError) as exc:
        console.print(f"[red]Config error:[/red] {exc}")
        return 2
    except (KeyboardInterrupt, EOFError):
        console.print("\n[yellow]Aborted.[/yellow]")
        return 130

    # Authenticated checks run only in full enumeration; credentials imply you want them.
    if creds and not deep:
        console.print("[dim]Credentials supplied - enabling full enumeration so they are "
                      "used for authenticated checks.[/dim]")
        deep = True
    cred_note = f", {len(creds.items)} credential(s)" if creds else ""
    extras = ("".join([" +udp" if cfg.udp else "",
                       " +active-checks" if confirm else ""]))
    console.print(f"\n[bold]Review[/bold]: {len(cfg.resolved_targets())} target(s), "
                  f"profile [cyan]{cfg.profile}[/cyan], ports {cfg.ports}, "
                  f"enumeration [cyan]{'full' if deep else 'scan-only'}[/cyan]"
                  f"{extras}{cred_note}")
    if not Confirm.ask("Run this assessment?", default=True):
        console.print("[yellow]Cancelled.[/yellow]")
        return 0
    # Tools were already checked at wizard start; don't ask again.
    return _run(cfg, quiet=False, deep=deep, confirm=confirm, check_tools=False,
                credentials=creds)


def _run(cfg: AssessmentConfig, quiet: bool, web: bool = False, deep: bool = False,
         confirm: bool = False, gentle: bool = False, credentials=None,
         do_crack: bool = True, crack_wordlist=None, crack_timeout: int = 300,
         userlist=None, check_tools: bool = True, json_out: bool = False) -> int:
    try:
        cfg.validate()
    except (ConfigError, ScopeError) as exc:
        console.print(f"[red]Config error:[/red] {exc}")
        return 2

    # With --json, stdout must be pure JSON, so send every human line to stderr.
    out = Console(stderr=True) if json_out else console

    if check_tools and (web or deep) and not _warn_missing_tools(quiet or json_out, out):
        out.print("[yellow]Cancelled.[/yellow]")
        return 0

    audit = AuditLog()
    audit.line(f"icepick v{__version__} - assessment '{cfg.name}'")
    audit.choice("targets", ", ".join(cfg.scope.targets))
    audit.choice("profile", cfg.profile)
    audit.choice("ports", cfg.ports)
    audit.choice("enumeration", "full" if deep else ("web" if web else "scan-only"))
    audit.choice("active checks (--confirm)", confirm)
    if credentials:
        audit.choice("credentials", f"{len(credentials.items)} supplied")

    cancel = threading.Event()
    dash = Dashboard(quiet=quiet or json_out, console=out)
    box: dict = {}

    def emit(ev: dict) -> None:
        audit.event(ev)
        dash.handle(ev)

    def worker() -> None:
        try:
            box["assessment"] = run_assessment(cfg, emit=emit, cancel=cancel)
        except EngineError as exc:
            box["error"] = exc

    with dash:
        t = threading.Thread(target=worker)
        t.start()
        try:
            while t.is_alive():
                t.join(timeout=0.2)
        except KeyboardInterrupt:
            out.print("\n[yellow]Cancelling… (Ctrl-C)[/yellow]")
            cancel.set()
            t.join()

    if "error" in box:
        out.print(f"[red]Error:[/red] {box['error']}")
        return 1
    assessment = box.get("assessment")
    if assessment is None:
        out.print("[yellow]No assessment produced (cancelled).[/yellow]")
        return 130
    dash.final_summary(assessment)
    ok = assessment.status in ("completed", "partial")
    if (web or deep) and ok:
        base_emit = dash.handle if (quiet or json_out) else _deep_emit

        def deep_emit(ev: dict) -> None:
            audit.event(ev)
            base_emit(ev)
        run_deep(assessment.output_dir, web=(web or deep), do_checks=deep,
                 confirm=confirm, gentle=gentle, credentials=credentials,
                 userlist=userlist,
                 do_crack=do_crack, crack_wordlist=crack_wordlist,
                 crack_timeout=crack_timeout,
                 # quiet still streams phase/check/warn lines (via the dashboard's
                 # plain printer) so an unattended deep run isn't silent for its
                 # longest phase; the live dashboard owns it when not quiet.
                 emit=deep_emit)
    view = load_view(assessment.output_dir)
    audit.line(f"result: status={assessment.status}, "
               f"{len(view.get('findings', []))} finding(s)")
    audit.write(Path(assessment.output_dir) / "icepick.log")
    if json_out:
        print(json.dumps(view, indent=2, default=str))
    else:
        line = _findings_summary_line(view.get("findings", []))
        if line:
            console.print(line)
            cred = _credential_summary_line(view)
            if cred:
                console.print(cred)
        _next_steps_footer(view, assessment.output_dir)
    return 0 if assessment.status in ("completed", "partial") else 1


def _cmd_recheck(args) -> int:
    ports = _parse_port_spec(args.ports) if args.ports else None
    cancel = threading.Event()
    dash = Dashboard(quiet=args.quiet, console=console)
    box: dict = {}

    def worker() -> None:
        try:
            box["view"] = run_recheck(
                args.assessment, runs_dir=args.runs_dir,
                targets=list(args.target) or None, ports=ports,
                do_verify=args.verify, emit=dash.handle, cancel=cancel)
        except (EngineError, ConfigError, ScopeError, FileNotFoundError) as exc:
            box["error"] = exc

    with dash:
        t = threading.Thread(target=worker)
        t.start()
        try:
            while t.is_alive():
                t.join(timeout=0.2)
        except KeyboardInterrupt:
            cancel.set()
            t.join()
    if "error" in box:
        console.print(f"[red]Error:[/red] {box['error']}")
        return 1
    _render_show(box["view"])
    return 0


def _campaign_emit(ev: dict) -> None:
    t = ev.get("type")
    tag = f"[dim][{ev.get('index')}/{ev.get('total')}][/dim]"
    if t == "campaign_target_start":
        console.print(f"{tag} scanning [bold]{ev['key']}[/bold] ...")
    elif t == "campaign_skip":
        console.print(f"{tag} [dim]skip {ev['key']} ({ev['status']})[/dim]")
    elif t == "campaign_target_done":
        colour = "green" if ev["status"] in ("completed", "partial") else "yellow"
        console.print(f"    [{colour}]{ev['key']} -> {ev['status']}[/{colour}]")
    elif t == "campaign_target_error":
        console.print(f"    [red]{ev['key']}: {ev['error']}[/red]")
    elif t == "campaign_cancelled":
        console.print(f"[yellow]Campaign cancelled ({ev['done']}/{ev['total']} done).[/yellow]")


def _render_campaign_summary(summary: dict) -> None:
    counts = ", ".join(f"{k} {v}" for k, v in sorted(summary["counts"].items()))
    console.print(f"\n[bold]Campaign '{summary['name']}'[/bold]: "
                  f"{summary['total']} target(s) - {counts or 'nothing run'}")
    for key, st in summary["targets"].items():
        aid = st.get("assessment_id") or "-"
        console.print(f"  [dim]{st.get('status','pending'):<10}[/dim] {key}  [dim]{aid}[/dim]")
    console.print(f"[dim]Reports under {summary['output_dir']}/ - "
                  f"`icepick findings <id>` for detail.[/dim]")


def _render_campaign_changes(diff: dict) -> None:
    from icepick.campaign import campaign_alerts
    t = diff["totals"]
    if not (t["added"] or t["removed"] or t["changed"]):
        console.print("[green]No changes since the last run.[/green]")
        return
    console.print(f"\n[bold yellow]Changes since last run[/bold yellow]: "
                  f"+{t['added']} new, -{t['removed']} gone, ~{t['changed']} changed")
    for line in campaign_alerts(diff):
        console.print(f"  [yellow]![/yellow] {line}")


_TIER_STYLE = {"act_now": ("red", "ACT NOW"), "investigate": ("yellow", "INVESTIGATE"),
               "note": ("dim", "note")}


def _render_estate(estate: dict) -> None:
    t = estate["tiers"]
    console.print(f"\n[bold]Estate '{estate['name']}'[/bold]: {estate['finding_count']} "
                  f"finding(s) over {estate['host_count']} host(s) in "
                  f"{estate['target_count']} target(s) - "
                  f"[red]{t['act_now']} act-now[/red], "
                  f"[yellow]{t['investigate']} investigate[/yellow], {t['note']} note")
    for f in estate["findings"][:10]:
        colour, label = _TIER_STYLE.get(f["tier"], ("dim", f["tier"]))
        hosts = f.get("affected_count", 0)
        console.print(f"  [{colour}]{label:<11}[/{colour}] [bold]{f['priority']:>3}[/bold] "
                      f"{f['title']} [dim]({hosts} host(s): "
                      f"{'; '.join(f['priority_reasons'])})[/dim]")
    if estate["finding_count"] > 10:
        console.print(f"  [dim]... and {estate['finding_count'] - 10} more in estate.json[/dim]")
    ident = estate.get("identity") or {}
    if ident.get("domains") or ident.get("accounts"):
        console.print(f"  [dim]identity: {len(ident.get('domains', []))} domain(s), "
                      f"{len(ident.get('accounts', []))} account(s), "
                      f"{len(ident.get('computers', []))} computer(s) across the estate[/dim]")


def _cmd_campaign(args) -> int:
    from icepick.campaign import (
        Campaign,
        campaign_diff,
        load_state,
        run_campaign,
        summarize,
    )
    from icepick.estate import build_estate, load_target_views, write_estate
    try:
        campaign = Campaign.from_yaml(args.file)
    except (ConfigError, ScopeError) as exc:
        console.print(f"[red]Campaign error:[/red] {exc}")
        return 2

    if args.restart and args.recheck:
        console.print("[red]Choose one of --restart or --recheck, not both.[/red]")
        return 2
    if args.every and args.recheck:
        console.print("[red]--every already rechecks after the first pass; drop --recheck.[/red]")
        return 2
    mode = "restart" if args.restart else ("recheck" if args.recheck else "resume")

    interval = None
    if args.every:
        from icepick.campaign import parse_duration
        try:
            interval = parse_duration(args.every)
        except ConfigError as exc:
            console.print(f"[red]{exc}[/red]")
            return 2

    if args.status:
        _render_campaign_summary(summarize(campaign, load_state(campaign.output_dir)))
        return 0

    # Fail closed: every target's scope/policy is validated before anything runs.
    try:
        for t in campaign.targets:
            t.config.validate()
    except (ConfigError, ScopeError) as exc:
        console.print(f"[red]Campaign error ({exc}).[/red]")
        return 2

    from icepick.credentials import load_credentials
    try:
        creds, warnings = load_credentials(campaign.creds_file, None)
    except (OSError, ValueError) as exc:
        console.print(f"[red]Credential error:[/red] {exc}")
        return 2
    for w in dict.fromkeys(warnings):
        console.print(f"[yellow]warn[/yellow] {w}")

    cancel = threading.Event()

    def runner(target, prev) -> dict:
        # Monitoring: re-scan the target's existing assessment and diff it.
        if mode == "recheck" and prev and prev.get("assessment_id"):
            view = run_recheck(prev["assessment_id"], runs_dir=campaign.output_dir,
                               cancel=cancel)
            return {"assessment_id": prev["assessment_id"],
                    "status": view.get("status", "completed"),
                    "diff": view.get("latest_diff")}
        assessment = run_assessment(target.config, cancel=cancel)
        if (campaign.deep or campaign.web) and assessment.status in ("completed", "partial"):
            run_deep(assessment.output_dir, web=(campaign.web or campaign.deep),
                     do_checks=campaign.deep, confirm=campaign.confirm,
                     gentle=campaign.gentle, do_crack=campaign.crack,
                     crack_wordlist=campaign.crack_wordlist,
                     crack_timeout=campaign.crack_timeout,
                     credentials=creds, cancel=cancel)
        return {"assessment_id": assessment.id, "status": assessment.status}

    def one_pass() -> dict:
        summary = run_campaign(campaign, runner, mode=mode,
                               emit=_campaign_emit, cancel=cancel)
        _render_campaign_summary(summary)
        if mode == "recheck":
            _render_campaign_changes(campaign_diff(campaign, summary["targets"]))
        views = load_target_views(campaign.output_dir, {"targets": summary["targets"]})
        if views:
            estate = build_estate(campaign.name, views)
            write_estate(campaign.output_dir, estate)
            _render_estate(estate)
        return summary

    if interval is None:
        try:
            summary = one_pass()
        except KeyboardInterrupt:
            cancel.set()
            console.print("\n[yellow]Campaign interrupted; progress saved - "
                          "re-run to resume.[/yellow]")
            return 130
        return 1 if summary["counts"].get("failed") else 0

    # Scheduled: first pass establishes the baseline, then recheck every interval.
    # Meant to run unattended (nohup/systemd/screen); Ctrl-C stops cleanly.
    run_no = 0
    try:
        while True:
            run_no += 1
            if run_no > 1:
                mode = "recheck"
            stamp = _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            console.print(f"\n[bold]== campaign run #{run_no} ({mode}) {stamp} ==[/bold]")
            one_pass()
            if args.max_runs and run_no >= args.max_runs:
                break
            console.print(f"[dim]next run in {args.every} (Ctrl-C to stop)[/dim]")
            if cancel.wait(interval):
                break
    except KeyboardInterrupt:
        cancel.set()
        console.print("\n[yellow]Scheduler stopped; progress saved.[/yellow]")
    return 0


def _cmd_verify(args) -> int:
    ports = _parse_port_spec(args.ports) if args.ports else None
    try:
        view = run_verify(args.assessment, runs_dir=args.runs_dir,
                          targets=list(args.target) or None, ports=ports,
                          set_status=args.set_status, note=args.note,
                          emit=(lambda ev: None) if args.quiet else _plain_emit)
    except (EngineError, ConfigError, ScopeError, FileNotFoundError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        return 1
    _render_show(view)
    return 0


def _cmd_show(args) -> int:
    try:
        view = load_view(args.assessment, runs_dir=args.runs_dir)
    except (EngineError, FileNotFoundError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        return 1
    _render_show(view)
    return 0


def _cmd_findings(args) -> int:
    try:
        view = load_view(args.assessment, runs_dir=args.runs_dir)
    except (EngineError, FileNotFoundError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        return 1
    _render_findings(view)
    return 0


def _cmd_report(args) -> int:
    from collections import Counter
    from pathlib import Path

    from icepick.engine import merge_views
    from icepick.export import render_html, render_markdown
    try:
        view = merge_views(args.assessments, runs_dir=args.runs_dir, name=args.name)
    except (EngineError, FileNotFoundError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        return 1
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.html").write_text(render_html(view), encoding="utf-8")
    (out / "summary.md").write_text(render_markdown(view), encoding="utf-8")
    (out / "assessment.json").write_text(
        json.dumps(view, indent=2, default=str), encoding="utf-8")
    c = Counter(f.get("severity") for f in view["findings"])
    console.print(f"[green]Combined report[/green] ({len(args.assessments)} assessment(s), "
                  f"{len(view['assets'])} host(s), {len(view['findings'])} finding(s)) "
                  f"-> {out / 'report.html'}")
    sev = "  ".join(f"{c[s]} {s}" for s in ("critical", "high", "medium", "low") if c[s])
    if sev:
        console.print(f"  findings: {sev}")
    return 0


def _cmd_import(args) -> int:
    from icepick import cve

    keywords = args.keywords or cve.DEFAULT_KEYWORDS
    dest = cve._resolve(args.db)
    console.print(f"[cyan]Building NVD catalog[/cyan] ({len(keywords)} keyword(s)) -> {dest}")
    if not args.api_key:
        console.print("[dim]No --api-key: NVD throttles anonymous clients to ~5 req/30s; "
                      "this will be slow. Get a free key at nvd.nist.gov.[/dim]")
    total, first = 0, True
    try:
        for kw in keywords:
            entries = cve.fetch_nvd(kw, api_key=args.api_key, max_results=args.max)
            n = cve.build(entries, db_path=args.db, replace=(first and not args.append))
            first = False
            total += n
            console.print(f"  {kw}: +{n} signatures")
    except ImportError:
        console.print("[red]httpx is required for `import`:[/red] pip install httpx")
        return 1
    except Exception as exc:  # network / API errors - report, don't traceback
        console.print(f"[red]NVD fetch failed:[/red] {exc}")
        return 1
    console.print(f"[green]Done:[/green] {total} signatures in {dest}")
    return 0


def _plain_emit(ev: dict) -> None:
    if ev.get("type") == "verify":
        console.print(f"[dim]verify[/dim] {ev['asset']}:{ev['port']} -> {ev['status']}")


def _check_emit(ev: dict) -> None:
    t = ev.get("type")
    if t == "check":
        tier = "active" if ev.get("active") else "safe"
        console.print(f"[dim]check[/dim] {ev['asset']}:{ev['port']} {ev['check']} "
                      f"[{tier}] -> {ev['verdict']}")
    elif t == "warn":
        console.print(f"[yellow]![/yellow] {ev['message']}")


def _web_emit(ev: dict) -> None:
    if ev.get("type") == "web":
        state = f"HTTP {ev['status']}" if ev.get("reachable") else "unreachable"
        console.print(f"[dim]web[/dim] {ev['asset']}:{ev['port']} {state} "
                      f"({ev.get('findings', 0)} notable)")


def _deep_emit(ev: dict) -> None:
    """Route the engine's deep-enumeration events to the staged CLI printers."""
    t = ev.get("type")
    if t == "web":
        _web_emit(ev)
    elif t == "phase":
        console.print(f"[cyan]»[/cyan] {ev.get('phase', '')}…")
    elif t in ("check", "warn"):
        _check_emit(ev)


def _cmd_web(args) -> int:
    ports = _parse_port_spec(args.ports) if args.ports else None
    try:
        view = run_web_recon(args.assessment, runs_dir=args.runs_dir,
                             targets=list(args.target) or None, ports=ports,
                             timeout=args.timeout,
                             emit=(lambda ev: None) if args.quiet else _web_emit)
    except (EngineError, FileNotFoundError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        return 1
    _render_findings(view)
    return 0


def _check_emit(ev: dict) -> None:
    if ev.get("type") == "warn":
        console.print(f"[yellow]![/yellow] {ev['message']}")
    elif ev.get("type") == "check":
        v = ev["verdict"]
        style = _VERIF_STYLE.get(v, "white")
        tag = " [red](active)[/red]" if ev.get("active") else ""
        console.print(f"[dim]check[/dim] {ev['asset']}:{ev['port']} {ev['check']} "
                      f"-> [{style}]{v}[/]{tag}")


def _cmd_check(args) -> int:
    ports = _parse_port_spec(args.ports) if args.ports else None
    if args.confirm:
        console.print("[yellow]--confirm: active checks may trigger "
                      "backdoors/exploits. Lab targets only.[/yellow]")
    try:
        view = run_checks(args.assessment, runs_dir=args.runs_dir,
                          confirm=args.confirm, targets=list(args.target) or None,
                          ports=ports, timeout=args.timeout, gentle=args.gentle,
                          emit=(lambda ev: None) if args.quiet else _check_emit)
    except (EngineError, FileNotFoundError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        return 1
    _render_show(view)
    return 0


_VERIF_STYLE = {"confirmed": "green", "inconclusive": "yellow",
                "not_verified": "dim", "suspected": "cyan", "error": "red"}
_SEV_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow",
              "low": "cyan", "informational": "dim"}


def _findings_summary_line(findings: list[dict]) -> str:
    if not findings:
        return ""
    counts: dict[str, int] = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    parts = [f"[{_SEV_STYLE.get(s, 'white')}]{counts[s]} {s}[/]"
             for s in ("critical", "high", "medium", "low", "informational")
             if counts.get(s)]
    return f"[bold]Findings:[/bold] {'  '.join(parts)}  ({len(findings)} total)"


def _credential_summary_line(view: dict) -> str:
    """Closing engagement tally: accounts enumerated and confirmed credential exposure -
    the detail a client-style run is really after, beside the severity counts."""
    from icepick.export import credential_exposure
    exp = credential_exposure(view)
    accts = len((view.get("identity") or {}).get("accounts", []))
    if not exp and not accts:
        return ""
    by = {"weak login": 0, "hashes captured": 0, "credential reuse": 0}
    for kind, _, _ in exp:
        by[kind] = by.get(kind, 0) + 1
    bits = [f"{accts} account(s) enumerated"]
    if by["weak login"]:
        bits.append(f"[red]{by['weak login']} weak login(s)[/]")
    if by["hashes captured"]:
        bits.append(f"[yellow]{by['hashes captured']} hash set(s) captured[/]")
    if by["credential reuse"]:
        bits.append(f"[red]{by['credential reuse']} reused[/]")
    return "[bold]Credentials:[/bold] " + "  ·  ".join(bits)


_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def _next_steps_footer(view: dict, output_dir: str) -> None:
    """Close a run with what to do next: the highest findings, where the report is, and the
    exact copy-pasteable follow-up commands - with the real assessment path, not a <id>."""
    findings = view.get("findings", [])
    top = sorted(findings, key=lambda f: _SEV_ORDER.get(f.get("severity"), 9))[:3]
    if top:
        console.print("[bold]Top findings:[/bold]")
        for f in top:
            sev = f.get("severity", "informational")
            console.print(f"  [{_SEV_STYLE.get(sev, 'white')}]{sev.upper():<8}[/] "
                          f"{f.get('title', '')[:78]}")
    out = Path(output_dir)
    console.print(f"[bold]Report:[/bold] {out / 'report.html'}  "
                  f"[dim](shareable bundle: {out / 'share'}/)[/dim]")
    console.print(f"[bold]Next:[/bold]   icepick findings {output_dir}"
                  f"   ·   icepick report {output_dir}")
    console.print(f"[dim]Audit log: {out / 'icepick.log'}[/dim]")


def _render_findings(view: dict) -> None:
    findings = view.get("findings", [])
    console.print(f"[bold cyan]{view['name']}[/bold cyan] "
                  f"[dim]{view['assessment_id']}[/dim]  ·  "
                  f"{len(findings)} finding(s)")
    if not findings:
        console.print("[dim]No rule-based findings.[/dim]")
        return
    for f in findings:
        sev = f["severity"]
        style = _SEV_STYLE.get(sev, "white")
        console.print(f"\n[{style}][{sev.upper()}][/] [bold]{f['title']}[/bold] "
                      f"[dim]({f['category']} · {f['rule_id']} · "
                      f"{f['verification']} · {f['affected_count']} asset(s))[/dim]")
        for a in f["affected"]:
            pv = " ".join(x for x in (a.get("product"), a.get("version")) if x)
            det = f" [dim]- {a['detail']}[/dim]" if a.get("detail") else ""
            console.print(f"    {a['asset']}:{a['port']}/{a['protocol']} "
                          f"[green]{a['service']}[/green]"
                          f"{' [dim]' + pv + '[/dim]' if pv else ''}{det}")
        console.print(f"    [dim]→ {f['remediation']}[/dim]")


def _render_show(view: dict) -> None:
    from rich.table import Table

    console.print(f"[bold cyan]{view['name']}[/bold cyan] "
                  f"[dim]{view['assessment_id']}[/dim]  ·  status {view['status']}  ·  "
                  f"{len(view.get('runs', []))} run(s)")
    diff = view.get("latest_diff")
    if diff and (diff.get("added") or diff.get("removed") or diff.get("changed")):
        console.print(f"[bold]Last change:[/bold] "
                      f"+{len(diff['added'])} new  -{len(diff['removed'])} gone  "
                      f"~{len(diff['changed'])} changed")
    table = Table(border_style="cyan")
    table.add_column("Host", style="cyan")
    table.add_column("Port")
    table.add_column("Service", style="green")
    table.add_column("Product / version", style="dim")
    table.add_column("Verification")
    for asset in view.get("assets", []):
        for s in asset["services"]:
            pv = " ".join(x for x in (s.get("product"), s.get("version")) if x)
            vstate = s.get("verification", "not_verified")
            table.add_row(asset["address"], f"{s['port']}/{s['protocol']}",
                          s["name"], pv,
                          f"[{_VERIF_STYLE.get(vstate, 'white')}]{vstate}[/]")
    if view.get("assets"):
        console.print(table)
    else:
        console.print("[dim]No open services.[/dim]")
    line = _findings_summary_line(view.get("findings", []))
    if line:
        console.print(line)


if __name__ == "__main__":
    sys.exit(main())
