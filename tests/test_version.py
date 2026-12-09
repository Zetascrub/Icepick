import pathlib
import re

import pytest

import icepick


def test_version_matches_pyproject():
    """The build uses pyproject's version; the CLI reports __version__. If they
    drift, a release tag ships the wrong version (as v0.7.0 nearly did)."""
    pp = pathlib.Path(__file__).resolve().parents[1] / "pyproject.toml"
    if not pp.exists():
        pytest.skip("pyproject.toml not present (installed, not source)")
    m = re.search(r'^version = "([^"]+)"', pp.read_text(encoding="utf-8"), re.M)
    assert m, "no version in pyproject.toml"
    assert m.group(1) == icepick.__version__
