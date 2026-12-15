"""Dashboard state/rendering (UI only — drive the event sink, no Live/TTY)."""
import io

from rich.console import Console

from icepick.dashboard import Dashboard


def _dash():
    # quiet=True keeps _live None, so handle() only mutates state (no ticker thread).
    return Dashboard(quiet=True, console=Console(file=io.StringIO()))


def test_phase_maps_to_deep_stage_by_prefix():
    d = _dash()
    d.handle({"type": "phase", "phase": "follow-up (deeper web enumeration)"})
    assert d.stage_idx == 2                       # 3rd deep stage
    d.handle({"type": "phase", "phase": "scan"})  # not a deep stage
    assert d.stage_idx is None


def test_every_real_engine_phase_maps_to_a_stage():
    """Guard against _DEEP_STAGES drifting from the actual strings run_deep emits (incl.
    the self-announcing crack/authed tail) - a mismatch makes the [n/N] counter vanish."""
    d = _dash()
    emitted = [
        "web recon", "service checks", "follow-up (deeper web enumeration)",
        "research (public-exploit lookup)", "SMB share spider",
        "DB loot (enumerate exposed databases)", "kerberos AS-REQ probe (69 principals)",
        "crack (1 credential(s) recovered)", "AD authed enum (3 host(s))",
        "SMB authed enum (3 host(s))", "kerberoast (GetUserSPNs)",
    ]
    for phase in emitted:
        d.handle({"type": "phase", "phase": phase})
        assert d.stage_idx is not None, phase   # every real stage shows a counter


def test_check_events_advance_completion_and_bar():
    d = _dash()
    d.handle({"type": "start", "name": "x", "targets": 1, "ports": 4})
    assert d.total == 4 and d.completed == 0
    for v in ("confirmed", "inconclusive"):
        d.handle({"type": "check", "asset": "h", "port": 80, "check": "nuclei",
                  "verdict": v, "active": False})
    assert d.completed == 2
    bar = d._bar().plain
    assert "50%" in bar and "2/4" in bar          # determinate from completion


def test_bar_is_indeterminate_without_totals():
    d = _dash()
    assert "SCANNING" in d._bar().plain           # animated sweep, no dead bar


def test_feed_keeps_last_eight_and_renders():
    d = _dash()
    for i in range(12):
        d.handle({"type": "service", "asset": "h", "port": 1000 + i, "name": "http"})
    assert len(d.activity) == 8
    Console(file=io.StringIO(), width=80).print(d._render())  # must not raise


def test_quiet_output_keeps_bracket_labels_and_prints_checks():
    # Regression: rich treats "[phase]" as a style tag and eats the label, so
    # quiet lines came out as " scan". They must print literally, and deep-enum
    # check events must be visible in quiet mode (longest phase isn't silent).
    buf = io.StringIO()
    d = Dashboard(quiet=True, console=Console(file=buf, width=100))
    d.handle({"type": "phase", "phase": "service checks"})
    d.handle({"type": "check", "asset": "10.0.0.5", "port": 445,
              "check": "smb_signing", "verdict": "confirmed"})
    d.handle({"type": "done", "status": "completed", "output_dir": "runs/x"})  # deep stage
    d.handle({"type": "done", "status": "completed", "output_dir": "runs/x",
              "services": 6, "assets": 1})  # assessment summary
    out = buf.getvalue()
    assert "[phase] service checks" in out
    assert "[check] 10.0.0.5:445 smb_signing -> confirmed" in out
    assert "[done] completed: 6 service(s) on 1 host(s)" in out
    assert "? service(s)" not in out  # bare deep-stage done is suppressed
