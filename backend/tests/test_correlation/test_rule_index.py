"""The log_type rule index must never skip a rule that would have matched."""
from types import SimpleNamespace

import pytest

from app.services.correlation import CorrelationEngine
from app.services.detection.evaluator import matches_condition, required_log_types
from app.services.detection.harness import expand_events
from app.services.detection.library import load_library, load_test_suites


@pytest.mark.parametrize("condition,expected", [
    ({"field": "log_type", "op": "equals", "value": "SSH"}, {"ssh"}),
    ({"operator": "AND", "filters": [{"field": "log_type", "op": "in", "value": ["okta", "entra_id"]},
                                     {"field": "action", "op": "equals", "value": "success"}]},
     {"okta", "entra_id"}),
    ({"operator": "AND", "filters": [{"field": "log_type", "op": "in", "value": ["a", "b"]},
                                     {"field": "log_type", "op": "equals", "value": "b"}]}, {"b"}),
    ({"operator": "OR", "filters": [{"field": "log_type", "op": "equals", "value": "ssh"}]}, None),
    ({"operator": "AND", "negate": True, "filters": [{"field": "log_type", "op": "equals", "value": "ssh"}]}, None),
    ({"operator": "AND", "filters": [{"field": "log_type", "op": "equals", "value": "ssh", "negate": True}]}, None),
    ({"operator": "AND", "filters": [{"field": "log_type", "op": "not_equals", "value": "ssh"}]}, None),
    ({"operator": "AND", "filters": [{"field": "log_type", "op": "contains", "value": "ss"}]}, None),
    ({"operator": "AND", "filters": [{"operator": "OR", "filters": [
        {"field": "log_type", "op": "equals", "value": "ssh"}]}]}, None),
    ({}, None),
])
def test_required_log_types(condition, expected):
    got = required_log_types(condition)
    assert (set(got) if got is not None else None) == expected


def _library_engine() -> tuple[CorrelationEngine, list]:
    engine = CorrelationEngine()
    rules = [SimpleNamespace(id=s.id, condition=s.condition, threshold=s.threshold, time_window=s.time_window)
             for s in load_library()]
    # an un-indexable rule mixed in, to check ordering with "any log_type" rules
    rules.insert(3, SimpleNamespace(id="any", condition={"field": "severity", "op": "equals", "value": "high"},
                                    threshold=1, time_window=60))
    engine._rules = rules
    engine._index_rules()
    return engine, rules


def _all_library_events():
    events = []
    for suite in load_test_suites().values():
        for case in suite.get("cases") or []:
            events.extend(expand_events(case.get("events") or []))
    return events


def test_index_never_drops_a_matching_rule():
    engine, rules = _library_engine()
    events = _all_library_events()
    assert len(events) > 100
    skipped = 0
    for ev in events:
        candidates = engine.candidate_rules(ev)
        ids = [r.id for r in candidates]
        # load order preserved
        assert ids == [r.id for r in rules if r.id in set(ids)]
        for rule in rules:
            if matches_condition(ev, rule.condition):
                assert rule in candidates, f"{rule.id} matches {ev.log_type} event but was skipped"
        skipped += len(rules) - len(candidates)
    # and it actually prunes: most rules are irrelevant to most events
    assert skipped > len(events) * (len(rules) // 2)


def test_event_without_log_type_only_gets_unindexed_rules():
    engine, rules = _library_engine()
    unindexed = [r.id for r in rules if required_log_types(r.condition) is None]
    assert "any" in unindexed and "siemless-failed-logins-same-user" in unindexed
    assert [r.id for r in engine.candidate_rules(SimpleNamespace(log_type=None))] == unindexed


def test_merge_event_ids_dedupes_and_keeps_first_and_latest():
    from app.services.correlation import MAX_ALERT_EVENT_IDS, merge_event_ids

    assert merge_event_ids(["a", "b"], ["b", "c"]) == ["a", "b", "c"]
    merged = merge_event_ids([str(i) for i in range(400)], [str(i) for i in range(400, 900)])
    assert len(merged) == MAX_ALERT_EVENT_IDS
    assert merged[0] == "0" and merged[-1] == "899"
