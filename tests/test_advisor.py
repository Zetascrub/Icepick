"""Next-steps advisor (offline playbook)."""
from icepick.advisor import render_next_steps, service_rule


def test_service_rule_aliases():
    assert service_rule("https").title == "Web enumeration"       # alias -> http
    assert service_rule("netbios-ssn").title == "SMB enumeration"
    assert service_rule("postgres").title == "PostgreSQL enumeration"
    assert service_rule("nonexistent-svc") is None


def test_render_next_steps_quick_wins_and_per_service():
    view = {
        "assets": [{"address": "10.0.0.5", "hostname": None, "services": [
            {"port": 445, "protocol": "tcp", "name": "netbios-ssn"},
            {"port": 80, "protocol": "tcp", "name": "http"}]}],
        "findings": [
            {"title": "Verified: vsftpd 2.3.4 backdoor", "severity": "critical",
             "verification": "confirmed", "remediation": "Rebuild the host.",
             "references": ["CVE-2011-2523"], "affected": [{"asset": "10.0.0.5"}]},
        ],
    }
    md = render_next_steps(view)
    assert "## Quick wins" in md
    assert "CONFIRMED" in md and "vsftpd 2.3.4 backdoor" in md
    assert "SMB enumeration" in md and "enum4linux-ng -A 10.0.0.5" in md
    # URL/port substitution for web
    assert "http://10.0.0.5:80" in md
