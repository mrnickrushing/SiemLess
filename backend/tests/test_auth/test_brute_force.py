"""Tests for the login brute-force limiter in the auth router."""
import time

import pytest
from fastapi import HTTPException

from app.routers.auth import (
    _LOGIN_FAILURE_WINDOW,
    _LOGIN_LOCKOUT_DURATION,
    _LOGIN_MAX_FAILURES,
    _check_rate_limit,
    _clear_rate_limit,
    _failed_attempts,
    _lockout_until,
    _record_failure,
)


@pytest.fixture(autouse=True)
def _reset_state():
    _failed_attempts.clear()
    _lockout_until.clear()
    yield
    _failed_attempts.clear()
    _lockout_until.clear()


def test_first_attempt_allowed():
    _check_rate_limit("alice", "10.0.0.1")  # should not raise


def test_below_threshold_allowed():
    for _ in range(_LOGIN_MAX_FAILURES - 1):
        _record_failure("bob")
    _check_rate_limit("bob", "10.0.0.1")


def test_threshold_triggers_lockout_with_retry_after():
    for _ in range(_LOGIN_MAX_FAILURES):
        _record_failure("carol")
    with pytest.raises(HTTPException) as exc:
        _check_rate_limit("carol", "10.0.0.1")
    assert exc.value.status_code == 429
    assert exc.value.headers["Retry-After"] == str(_LOGIN_LOCKOUT_DURATION)
    # the hard lockout persists even though the window was reset
    with pytest.raises(HTTPException):
        _check_rate_limit("carol", "10.0.0.1")


def test_old_failures_are_evicted():
    old = time.monotonic() - _LOGIN_FAILURE_WINDOW - 1
    _failed_attempts["eve"] = [old] * (_LOGIN_MAX_FAILURES + 5)
    _check_rate_limit("eve", "10.0.0.1")
    _record_failure("eve")
    assert len(_failed_attempts["eve"]) == 1


def test_users_are_independent():
    for _ in range(_LOGIN_MAX_FAILURES):
        _record_failure("frank")
    _check_rate_limit("grace", "10.0.0.1")


def test_successful_login_clears_state():
    for _ in range(_LOGIN_MAX_FAILURES):
        _record_failure("henry")
    _clear_rate_limit("henry")
    _check_rate_limit("henry", "10.0.0.1")
