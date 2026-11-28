"""
Detection-as-code contract: every rule in detections/rules has positive and
negative test cases, and every case passes. Each case is its own pytest test
so a CI failure names the rule and the case.
"""
import pytest

from app.services.detection.harness import run_case, run_library
from app.services.detection.library import load_library, load_test_suites

SPECS = {s.id: s for s in load_library()}
SUITES = load_test_suites()
CASES = [
    pytest.param(uid, case, id=f"{uid}::{case.get('name')}")
    for uid, suite in sorted(SUITES.items())
    for case in suite.get("cases") or []
]


def test_library_contract():
    report = run_library()
    assert report.problems == []


@pytest.mark.parametrize("uid,case", CASES)
def test_detection_case(uid, case):
    assert uid in SPECS, f"suite for unknown rule {uid}"
    result = run_case(SPECS[uid], case, rule_name=uid)
    assert result.error is None, result.error
    assert result.passed, (
        f"expected {result.expect}, got {result.alerts} alert(s); "
        f"{result.matched_events}/{result.total_events} events matched the condition"
    )


def test_every_rule_kwargs_fit_the_model():
    from app.models.rule import CorrelationRule

    columns = {c.name for c in CorrelationRule.__table__.columns}
    for spec in SPECS.values():
        assert set(spec.to_rule_kwargs()) <= columns


def test_rule_ids_and_names_are_unique():
    names = [s.name for s in SPECS.values()]
    assert len(names) == len(set(names))
