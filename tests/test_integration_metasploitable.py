"""End-to-end run against an isolated lab host (design §7, §9.10).

Skipped unless ICEPICK_LAB_TARGET names a reachable, authorised lab host and
nmap is installed. Intended for Exegol against Metasploitable 2 — never run
against anything you are not explicitly authorised to scan.

    ICEPICK_LAB_TARGET=192.168.56.101 pytest tests/test_integration_metasploitable.py
"""
import os
import shutil

import pytest

from icepick.config import AssessmentConfig, Scope
from icepick.engine import run_assessment

LAB = os.environ.get("ICEPICK_LAB_TARGET")

pytestmark = pytest.mark.skipif(
    not LAB or not shutil.which("nmap"),
    reason="set ICEPICK_LAB_TARGET and install nmap to run the lab integration test",
)


def test_scan_lab_host(tmp_path):
    cfg = AssessmentConfig(
        name="integration",
        scope=Scope(targets=[LAB]),
        ports="21,22,80,139,445,3306",
        output_dir=str(tmp_path),
    )
    assessment = run_assessment(cfg)
    assert assessment.status in ("completed", "partial")
    ex = assessment.executions[0]
    assert ex.tool == "nmap"
    assert ex.raw_outputs and ex.raw_outputs[0]["sha256"]
    data = assessment.to_dict()
    # Metasploitable 2 should expose several services; at minimum the run is
    # reproducible evidence even if the host is quiet.
    assert "observations" in data
    assert (tmp_path / assessment.id / "summary.md").is_file()
