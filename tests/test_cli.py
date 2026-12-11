from icepick import cli


def test_warn_missing_tools_all_present_no_prompt(monkeypatch):
    monkeypatch.setattr(cli, "_deep_tool_status", lambda: {"nuclei": True})
    # no prompt reached; would raise if Confirm.ask were called with no stdin
    assert cli._warn_missing_tools(quiet=True) is True


def test_warn_missing_tools_quiet_never_blocks(monkeypatch):
    monkeypatch.setattr(cli, "_deep_tool_status",
                        lambda: {"nuclei": False, "ffuf": False})
    assert cli._warn_missing_tools(quiet=True) is True


def test_warn_missing_tools_interactive_respects_decline(monkeypatch):
    monkeypatch.setattr(cli, "_deep_tool_status", lambda: {"nuclei": False})
    monkeypatch.setattr(cli.Confirm, "ask", lambda *a, **k: False)
    assert cli._warn_missing_tools(quiet=False) is False


def test_install_plan_groups_apt_and_dedupes():
    from icepick.cli import _install_plan
    plan = _install_plan(["nmap", "sslscan", "nxc", "netexec (nxc)", "nuclei", "weirdtool"])
    # apt tools collapse into one sudo apt line
    apt = [p for p in plan if p.startswith("sudo apt install ")]
    assert len(apt) == 1 and "nmap" in apt[0] and "sslscan" in apt[0]
    # pipx netexec appears once despite nxc + "netexec (nxc)" both mapping to it
    assert sum("pipx install netexec" == p for p in plan) == 1
    assert "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest" in plan
    assert "# install weirdtool manually" in plan


def test_install_plan_empty():
    from icepick.cli import _install_plan
    assert _install_plan([]) == []


def test_wizard_ask_credentials_collects(monkeypatch):
    monkeypatch.setattr(cli.Confirm, "ask", lambda *a, **k: True)
    answers = iter(["north\\robb.stark", "pw-placeholder", ""])  # user, hidden pass, done
    monkeypatch.setattr(cli.Prompt, "ask", lambda *a, **k: next(answers))
    creds = cli._ask_credentials()
    assert creds is not None and len(creds.items) == 1
    c = creds.items[0]
    assert (c.username, c.domain, c.secret) == ("robb.stark", "north", "pw-placeholder")
    assert c.service == "*" and c.source == "wizard"


def test_wizard_ask_credentials_decline(monkeypatch):
    monkeypatch.setattr(cli.Confirm, "ask", lambda *a, **k: False)
    assert cli._ask_credentials() is None


def test_level_complete_expands_scope_and_depth():
    p = cli._build_parser()
    args = p.parse_args(["enumerate", "--target", "10.0.0.1", "--level", "complete"])
    cfg = cli._config_from_args(args)
    assert cfg.ports == "all" and cfg.profile == "thorough" and cfg.udp is True
    lvl = cli._LEVELS[args.level]
    assert lvl["deep"] and lvl["confirm"]


def test_explicit_flags_override_level():
    p = cli._build_parser()
    args = p.parse_args(["scan", "--target", "10.0.0.1", "--level", "complete",
                         "--ports", "80,443", "--profile", "gentle"])
    cfg = cli._config_from_args(args)
    assert cfg.ports == "80,443" and cfg.profile == "gentle"


def test_level_yields_to_loaded_config(tmp_path):
    cfgfile = tmp_path / "scan.yaml"
    cfgfile.write_text("name: lab\nprofile: thorough\nports: all\n"
                       "scope:\n  targets: [10.0.0.1]\n")
    p = cli._build_parser()
    # --level quick would set profile=safe/ports=top-1000, but a loaded config
    # is authoritative for scan scope, so it must not be clobbered.
    args = p.parse_args(["scan", "--config", str(cfgfile), "--level", "quick"])
    cfg = cli._config_from_args(args)
    assert cfg.profile == "thorough" and cfg.ports == "all"
    # an explicit flag still overrides even with a config loaded
    args = p.parse_args(["scan", "--config", str(cfgfile), "--level", "quick",
                         "--profile", "gentle"])
    assert cli._config_from_args(args).profile == "gentle"
