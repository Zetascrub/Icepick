"""Scope validation and resolution — reject before execution (design §9.3)."""
import pytest

from icepick.scope import (
    ScopeError,
    expand_targets,
    resolve_scope,
    validate_target,
)


@pytest.mark.parametrize("t", ["192.168.56.101", "example.com", "a.b.c.d",
                               "::1", "2001:db8::1"])
def test_valid_targets(t):
    assert validate_target(t)


@pytest.mark.parametrize("t", ["", "999.999.999.999", "1.2.3", "has space", "a" * 300])
def test_invalid_targets(t):
    assert not validate_target(t)


def test_cidr_expands_to_hosts():
    assert expand_targets(["192.168.1.0/30"]) == ["192.168.1.1", "192.168.1.2"]


def test_single_host_cidr():
    assert expand_targets(["10.0.0.5/32"]) == ["10.0.0.5"]


def test_comments_and_blanks_skipped():
    assert expand_targets(["# note", "", "10.0.0.1"]) == ["10.0.0.1"]


def test_invalid_target_rejected():
    with pytest.raises(ScopeError):
        expand_targets(["999.1.1.1"])


def test_limit_enforced():
    with pytest.raises(ScopeError):
        expand_targets(["10.0.0.0/8"], limit=1000)


def test_exclusions_removed():
    resolved = resolve_scope(["192.168.1.0/29"], exclusions=["192.168.1.1"])
    assert "192.168.1.1" not in resolved
    assert "192.168.1.2" in resolved


def test_empty_after_exclusion_raises():
    with pytest.raises(ScopeError):
        resolve_scope(["10.0.0.1"], exclusions=["10.0.0.1"])
