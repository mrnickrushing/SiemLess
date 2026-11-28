"""
Attack-emulation validation: logs captured while Stratus Red Team attacked a
real AWS account must trigger the rules listed in
detections/validation/*.yml, and the clean-up / benign records from the same
exercise must not. One pytest test per attack so CI names the one that broke.
"""
import json

import pytest

from app.services.detection.harness import select_record
from app.services.detection.validation import run_validation

REPORT = run_validation()


def test_manifests_are_consistent():
    assert REPORT.problems == []
    assert len(REPORT.attacks) >= 20


@pytest.mark.parametrize("attack", REPORT.attacks, ids=[a.id for a in REPORT.attacks])
def test_emulated_attack_is_detected(attack):
    if not attack.expected:
        assert attack.gap, "an attack with no expected rule must document the gap"
        pytest.skip(f"documented gap: {' '.join(attack.gap.split())[:120]}")
    assert attack.records > 0
    assert attack.missing == [], (
        f"{attack.id}: expected {attack.expected} to fire, got {sorted(attack.fired) or 'nothing'}"
    )


@pytest.mark.parametrize("benign", REPORT.benign, ids=[b.id for b in REPORT.benign])
def test_benign_replay_stays_quiet(benign):
    assert benign.records > 0
    assert benign.violations == [], f"{benign.id} alerted: {benign.fired}"


def test_detection_rate_does_not_regress():
    # 25 of 26 when this suite was written; raise this number, never lower it.
    assert REPORT.detected >= 25


def test_select_record_by_index_and_fields():
    doc = {"Records": [{"eventName": "A"}, {"eventName": "B", "x": 1}]}
    assert select_record(doc, 1) == {"eventName": "B", "x": 1}
    assert select_record(doc, {"eventName": "B"})["x"] == 1
    assert select_record({"eventName": "solo"}) == {"eventName": "solo"}
    with pytest.raises(ValueError):
        select_record(doc, {"eventName": "Z"})
    assert json.loads(json.dumps(select_record(doc))) == {"eventName": "A"}
