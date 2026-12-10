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
