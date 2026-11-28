"""
Demo scenarios replay real-format logs; check offline (no DB) that each one
fires exactly the detections it claims, through the real parser and the same
correlation state the live engine uses.
"""
import random
from datetime import datetime, timezone

import pytest

from app.services.demo.scenarios import load_scenarios, plan, render, resolve_vars
from app.services.detection.evaluator import DetectionState, matches_condition
from app.services.detection.harness import DetectionEvent, EVENT_FIELDS
from app.services.detection.library import load_library
from app.services.normalizer import normalize_to_ecs
from app.services.parsers import LogParser

SCENARIOS = load_scenarios()
RULES = load_library()
parser = LogParser()


def to_event(ev) -> DetectionEvent:
    if isinstance(ev.record, dict):
        parsed = parser.parse_structured(ev.record, log_source=ev.log_source)
    else:
        parsed = parser.parse(ev.record, log_source=ev.log_source)
    data = parser.normalize(parsed).model_dump()
    data["timestamp"] = ev.timestamp
    event = DetectionEvent(**{k: data.get(k) for k in EVENT_FIELDS if data.get(k) is not None})
    event.normalized_fields = normalize_to_ecs(data, event.parsed_fields or {})
    return event


def fired_rules(scenario_id: str, seed: int) -> set[str]:
    sc = SCENARIOS[scenario_id]
    events = [to_event(e) for e in plan(sc, now=datetime(2026, 3, 2, 9, 0, tzinfo=timezone.utc),
                                         variables=resolve_vars(sc.vars, random.Random(seed)))]
    events.sort(key=lambda e: e.timestamp)  # the engine sees them in emission order
    state = DetectionState()
    fired = set()
    for ev in events:
        for spec in RULES:
            if matches_condition(ev, spec.condition):
                ns = type("R", (), {"id": spec.id, "condition": spec.condition,
                                    "threshold": spec.threshold, "time_window": spec.time_window})
                if state.observe(ns, ev, ev.timestamp.timestamp(), ev.id):
                    fired.add(spec.id)
    return fired


@pytest.mark.parametrize("seed", [0, 1, 2])
@pytest.mark.parametrize("scenario_id", sorted(SCENARIOS))
def test_scenario_fires_exactly_what_it_expects(scenario_id, seed):
    fired = fired_rules(scenario_id, seed)
    assert fired == set(SCENARIOS[scenario_id].expects)


def test_expected_rules_exist_and_hooks_reference_them():
    rule_ids = {r.id for r in RULES}
    for sc in SCENARIOS.values():
        assert set(sc.expects) <= rule_ids, sc.id
        for hook in sc.after:
            if "rule" in hook:
                assert hook["rule"] in sc.expects, (sc.id, hook)


def test_rendering_keeps_types_and_formats_timestamps():
    ts = datetime(2026, 3, 2, 9, 5, 7, tzinfo=timezone.utc)
    v = {"a": {"lat": 52.37, "ip": "192.0.2.1"}}
    assert render("{{a.lat}}", v, ts) == 52.37
    assert render("ip={{a.ip}} n={{i}}", v, ts, 3) == "ip=192.0.2.1 n=3"
    assert render("{{ts:syslog}}", v, ts) == "Mar  2 09:05:07"
    assert render("{{ts:clf}}", v, ts) == "02/Mar/2026:09:05:07 +0000"
    assert render("{{missing}}", v, ts) == "{{missing}}"


def test_planned_times_are_ordered_and_vendor_times_rewritten():
    sc = SCENARIOS["cloud-account-takeover"]
    now = datetime(2026, 3, 2, 9, 0, tzinfo=timezone.utc)
    events = plan(sc, now=now, variables=resolve_vars(sc.vars, random.Random(1)), pause=2.0)
    spray = [e for e in events if e.step == 1]
    assert len(spray) == 6 and spray[-1].timestamp > spray[0].timestamp
    first = events[0]
    assert (now - first.timestamp).total_seconds() == 1800  # backdated victim login
    assert first.record["published"].startswith("2026-03-02T08:30:00")
    assert sum(e.pause for e in events) == 2.0 * (len(sc.steps) - 1)
