from icepick.audit import AuditLog


def test_audit_records_choices_and_events():
    a = AuditLog()
    a.choice("profile", "thorough")
    a.event({"type": "phase", "phase": "web recon"})
    a.event({"type": "check", "asset": "10.0.0.1", "port": 445,
             "check": "smb_authed", "verdict": "confirmed"})
    a.event({"type": "warn", "message": "skipped X"})
    a.event({"type": "done", "status": "completed"})
    a.event({"type": "noise"})                       # unknown types ignored
    text = a.text()
    assert "choice: profile = thorough" in text
    assert "phase: web recon" in text
    assert "check: 10.0.0.1:445 smb_authed -> confirmed" in text
    assert "warn: skipped X" in text
    assert "done: completed" in text
    assert "noise" not in text
    assert text.count("\n") == 5                     # one line per recorded entry


def test_audit_write(tmp_path):
    a = AuditLog()
    a.line("hello")
    p = tmp_path / "icepick.log"
    a.write(p)
    assert "hello" in p.read_text()
