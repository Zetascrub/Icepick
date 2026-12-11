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
