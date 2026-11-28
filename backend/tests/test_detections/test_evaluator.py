"""Unit tests for the shared condition evaluator and stateful detectors."""
from types import SimpleNamespace

import pytest

from app.services.detection.evaluator import (
    DetectionState,
    get_field,
    haversine_km,
    matches_condition,
    render_template,
    resolve_field,
    suppression_matches,
)
from app.services.detection.harness import DetectionEvent


def ev(**kw):
    return DetectionEvent(**kw)


K8S = {
    "objectRef": {"resource": "pods"},
    "annotations": {"authorization.k8s.io/decision": "allow"},
    "requestObject": {"spec": {"containers": [
        {"name": "a", "securityContext": {"privileged": False}},
        {"name": "b", "securityContext": {"privileged": True}},
    ]}},
}


class TestFieldResolution:
    def test_nested_and_list_traversal(self):
        e = ev(parsed_fields=K8S)
        assert resolve_field(e, "parsed_fields.requestObject.spec.containers.securityContext.privileged") == [False, True]

    def test_keys_containing_dots(self):
        e = ev(parsed_fields=K8S)
        assert get_field(e, "parsed_fields.annotations.authorization.k8s.io/decision") == "allow"

    def test_case_insensitive_fallback(self):
        e = ev(parsed_fields={"eventType": "user.session.start"})
        assert get_field(e, "parsed_fields.eventtype") == "user.session.start"

    def test_flat_ecs_keys(self):
        e = ev(normalized_fields={"source.ip": "1.2.3.4"})
        assert get_field(e, "normalized_fields.source.ip") == "1.2.3.4"

    def test_text_pseudo_field(self):
        e = ev(raw_log="raw text", message="msg")
        assert resolve_field(e, "_text") == ["raw text", "msg"]

    def test_missing(self):
        assert get_field(ev(parsed_fields={}), "parsed_fields.nope.deeper") is None


class TestOperators:
    @pytest.mark.parametrize("op,value,expected", [
        ("equals", "SSH", True),
        ("in", ["apache", "ssh"], True),
        ("not_equals", "ssh", False),
        ("startswith", "ss", True),
        ("endswith", ["xx", "sh"], True),
        ("contains", "s", True),
        ("wildcard", "s?h", True),
        ("regex", "^s.h$", True),
    ])
    def test_string_ops(self, op, value, expected):
        assert matches_condition(ev(log_type="ssh"), {"field": "log_type", "op": op, "value": value}) is expected

    def test_any_value_in_list_field(self):
        e = ev(parsed_fields=K8S)
        cond = {"field": "parsed_fields.requestObject.spec.containers.securityContext.privileged",
                "op": "equals", "value": True}
        assert matches_condition(e, cond)

    def test_all_modifier(self):
        e = ev(message="powershell -enc AAAA -nop")
        assert matches_condition(e, {"field": "message", "op": "contains", "value": ["-enc", "-nop"], "all": True})
        assert not matches_condition(e, {"field": "message", "op": "contains", "value": ["-enc", "-w hidden"], "all": True})

    def test_cidr_and_numeric(self):
        e = ev(source_ip="10.1.2.3", destination_port=443)
        assert matches_condition(e, {"field": "source_ip", "op": "cidr", "value": ["10.0.0.0/8"]})
        assert not matches_condition(e, {"field": "source_ip", "op": "cidr", "value": "192.168.0.0/16"})
        assert matches_condition(e, {"field": "destination_port", "op": "gte", "value": 443})
        assert not matches_condition(e, {"field": "destination_port", "op": "lt", "value": "100"})

    def test_exists_false(self):
        e = ev(parsed_fields={"errorCode": None})
        assert matches_condition(e, {"field": "parsed_fields.errorCode", "op": "exists", "value": False})

    def test_fieldref(self):
        e = ev(parsed_fields={"actor": "alice", "target": "alice"})
        cond = {"field": "parsed_fields.actor", "op": "equals", "value_field": "parsed_fields.target"}
        assert matches_condition(e, cond)
        e.parsed_fields["target"] = "bob"
        assert not matches_condition(e, cond)

    def test_unknown_op_fails_closed(self):
        assert not matches_condition(ev(log_type="ssh"), {"field": "log_type", "op": "nope", "value": "ssh"})


class TestGroups:
    def test_nested_negated_group(self):
        cond = {"operator": "AND", "filters": [
            {"field": "log_type", "op": "equals", "value": "ssh"},
            {"operator": "OR", "negate": True, "filters": [
                {"field": "user", "op": "equals", "value": "root"},
                {"field": "user", "op": "equals", "value": "admin"},
            ]},
        ]}
        assert matches_condition(ev(log_type="ssh", user="alice"), cond)
        assert not matches_condition(ev(log_type="ssh", user="root"), cond)


def rule(**kw):
    base = dict(id="r1", condition={}, threshold=1, time_window=300)
    base.update(kw)
    return SimpleNamespace(**base)


class TestThreshold:
    def test_distinct_count(self):
        r = rule(threshold=3, condition={"group_by": "source_ip", "distinct": "destination_port"})
        s = DetectionState()
        assert s.observe(r, ev(source_ip="1.1.1.1", destination_port=22), 0, "a") is None
        assert s.observe(r, ev(source_ip="1.1.1.1", destination_port=22), 1, "b") is None
        assert s.observe(r, ev(source_ip="1.1.1.1", destination_port=80), 2, "c") is None
        trig = s.observe(r, ev(source_ip="1.1.1.1", destination_port=443), 3, "d")
        assert trig and trig.count == 3 and trig.group_value == "1.1.1.1"

    def test_window_expiry(self):
        r = rule(threshold=2, time_window=10, condition={"group_by": "user"})
        s = DetectionState()
        assert s.observe(r, ev(user="u"), 0, "a") is None
        assert s.observe(r, ev(user="u"), 20, "b") is None
        assert s.observe(r, ev(user="u"), 25, "c") is not None

    def test_reset_after_fire(self):
        r = rule(threshold=2, condition={"group_by": "user"})
        s = DetectionState()
        s.observe(r, ev(user="u"), 0, "a")
        assert s.observe(r, ev(user="u"), 1, "b") is not None
        assert s.observe(r, ev(user="u"), 2, "c") is None


class TestImpossibleTravel:
    COND = {"group_by": "user", "correlation": {"type": "impossible_travel", "max_speed_kmh": 900,
                                                 "min_distance_km": 500}}

    def login(self, lat, lon, user="u"):
        return ev(user=user, parsed_fields={"geo_lat": lat, "geo_lon": lon})

    def test_fast_long_trip_fires(self):
        r = rule(condition=self.COND, time_window=86400)
        s = DetectionState()
        assert s.observe(r, self.login(40.71, -74.0), 0, "a") is None
        trig = s.observe(r, self.login(52.37, 4.90), 1800, "b")
        assert trig and trig.event_ids == ["a", "b"] and trig.extra["distance_km"] > 5000

    def test_slow_trip_is_fine(self):
        r = rule(condition=self.COND, time_window=86400)
        s = DetectionState()
        s.observe(r, self.login(40.71, -74.0), 0, "a")
        assert s.observe(r, self.login(52.37, 4.90), 12 * 3600, "b") is None

    def test_haversine(self):
        assert 5800 < haversine_km(40.71, -74.0, 52.37, 4.90) < 5900


def test_suppression_leaf_and_condition():
    e = ev(source_ip="10.0.0.5", user="scanner")
    assert suppression_matches(e, {"field": "source_ip", "op": "cidr", "value": "10.0.0.0/24"})
    assert suppression_matches(e, {"condition": {"field": "user", "op": "equals", "value": "scanner"}})
    assert not suppression_matches(e, {"field": "user", "op": "equals", "value": "alice"})


def test_template_leaves_unknown_placeholders():
    assert render_template("{rule_name} {unknown}", rule_name="R") == "R {unknown}"
