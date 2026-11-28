"""Sigma import/export: unit cases plus a lossless round trip of the library."""
from types import SimpleNamespace

import pytest

from app.services.detection.harness import DetectionEvent, run_suite
from app.services.detection.evaluator import matches_condition
from app.services.detection.library import load_library, load_test_suites
from app.services.sigma import SigmaConversionError, rule_to_sigma, sigma_to_rules

SPECS = load_library()
SUITES = load_test_suites()


def convert(text, **kw):
    out = sigma_to_rules(text, **kw)
    assert len(out) == 1
    return out[0]


def ct(**pf):
    return DetectionEvent(log_type="cloudtrail", parsed_fields=pf)


BASE = """
title: Test rule
id: 7b2b1b8e-3f1e-4c9a-9a9e-1e2f3a4b5c6d
status: test
logsource: {product: aws, service: cloudtrail}
tags: [attack.defense_evasion, attack.t1562.008, cve.2024-0001]
level: high
detection:
%s
"""


class TestImport:
    def test_selection_filter_and_logsource(self):
        conv = convert(BASE % """
  selection:
    eventSource: cloudtrail.amazonaws.com
    eventName: [StopLogging, DeleteTrail]
  filter:
    userIdentity.arn|contains: automation
  condition: selection and not filter
""")
        r = conv.rule
        assert r["severity"] == "high" and r["enabled"] is True and r["source"] == "sigma"
        assert r["rule_uid"] == "sigma-7b2b1b8e-3f1e-4c9a-9a9e-1e2f3a4b5c6d"
        # ATT&CK v20 revoked T1562.008 in favour of T1685.002
        assert r["mitre_techniques"] == ["T1685.002"]
        assert "cve.2024-0001" in r["tags"]
        hit = ct(eventSource="cloudtrail.amazonaws.com", eventName="StopLogging", userIdentity={"arn": "x/human"})
        miss = ct(eventSource="cloudtrail.amazonaws.com", eventName="StopLogging", userIdentity={"arn": "x/automation-bot"})
        other_source = DetectionEvent(log_type="okta", parsed_fields=hit.parsed_fields)
        assert matches_condition(hit, r["condition"])
        assert not matches_condition(miss, r["condition"])
        assert not matches_condition(other_source, r["condition"])

    def test_wildcards_become_operators(self):
        r = convert(BASE % """
  selection:
    eventName: 'Delete*'
    userAgent: '*boto3*'
    requestParameters.bucketName: 'log?-bucket'
  condition: selection
""").rule
        from app.services.detection.evaluator import iter_leaves
        leaves = {f["field"]: f for f in iter_leaves(r["condition"])}
        assert leaves["parsed_fields.eventName"]["op"] == "startswith"
        assert leaves["parsed_fields.userAgent"]["op"] == "contains"
        assert leaves["parsed_fields.requestParameters.bucketName"]["op"] == "wildcard"
        assert matches_condition(ct(eventName="DeleteBucket", userAgent="Boto3/1.3",
                                    requestParameters={"bucketName": "logs-bucket"}), r["condition"])

    def test_escaped_wildcard_is_literal(self):
        r = convert(BASE % """
  selection:
    eventName: 'Star\\*'
  condition: selection
""").rule
        assert matches_condition(ct(eventName="Star*"), r["condition"])
        assert not matches_condition(ct(eventName="Starfish"), r["condition"])

    def test_one_of_and_all_of(self):
        r = convert(BASE % """
  sel_a: {eventName: A}
  sel_b: {eventName: B}
  extra: {awsRegion: us-east-1}
  condition: 1 of sel_* and all of extra
""").rule
        assert matches_condition(ct(eventName="B", awsRegion="us-east-1"), r["condition"])
        assert not matches_condition(ct(eventName="C", awsRegion="us-east-1"), r["condition"])

    def test_keywords_and_null(self):
        r = convert("""
title: kw
logsource: {product: linux, service: sshd}
detection:
  keywords: ['Did not receive identification string', 'Bad protocol version']
  nouser: {user: null}
  condition: keywords and nouser
""").rule
        e = DetectionEvent(log_type="ssh", message="Did not receive identification string from 1.2.3.4")
        assert matches_condition(e, r["condition"])

    def test_legacy_count_aggregation(self):
        r = convert("""
title: agg
logsource: {product: linux, service: sshd}
detection:
  selection: {action: failed}
  timeframe: 5m
  condition: selection | count() by source_ip > 4
""").rule
        assert r["threshold"] == 5 and r["time_window"] == 300 and r["condition"]["group_by"] == "source_ip"

    def test_value_count_correlation(self):
        out = sigma_to_rules("""
title: base
name: failed_okta
logsource: {product: okta, service: okta}
detection:
  selection: {eventType: user.session.start, outcome.result: FAILURE}
  condition: selection
---
title: Okta spray
correlation:
  type: value_count
  rules: [failed_okta]
  group-by: [client.ipAddress]
  timespan: 10m
  condition: {gte: 5, field: actor.alternateId}
level: high
""")
        assert len(out) == 1  # base rule is folded in (generate: false)
        r = out[0].rule
        assert r["name"] == "Okta spray" and r["threshold"] == 5 and r["time_window"] == 600
        assert r["condition"]["distinct"] == "parsed_fields.actor.alternateId"
        assert r["condition"]["group_by"] == "parsed_fields.client.ipAddress"

    def test_unmapped_logsource_imports_disabled(self):
        conv = convert("""
title: proc
logsource: {product: windows, category: process_creation}
detection:
  selection: {Image|endswith: '\\\\mimikatz.exe'}
  condition: selection
""")
        assert conv.rule["enabled"] is False and conv.warnings

    def test_deprecated_imports_disabled(self):
        conv = convert((BASE % "  selection: {eventName: X}\n  condition: selection\n").replace("status: test", "status: deprecated"))
        assert conv.rule["enabled"] is False

    @pytest.mark.parametrize("body,needle", [
        ("  selection: {a|base64offset|contains: x}\n  condition: selection\n", "base64offset"),
        ("  selection: {a: x}\n  condition: 2 of selection\n", "2 of"),
        ("  selection: {a: x}\n  condition: selection and missing\n", "missing"),
        ("  selection: {a: x}\n  condition: (selection\n", "end of condition"),
    ])
    def test_unsupported_features_raise(self, body, needle):
        with pytest.raises(SigmaConversionError, match=needle):
            sigma_to_rules(BASE % body)


@pytest.mark.parametrize("spec", SPECS, ids=[s.id for s in SPECS])
def test_library_round_trip(spec):
    """Export → (pySigma validates) → import → the rule's own tests still pass."""
    text, _warnings = rule_to_sigma(spec)
    try:
        from sigma.collection import SigmaCollection
    except ImportError:  # pySigma is a dev dependency
        SigmaCollection = None
    if SigmaCollection is not None:
        collection = SigmaCollection.from_yaml(text)
        assert all(not r.errors for r in collection.rules)

    conv = convert(text)
    r = conv.rule
    assert r["rule_uid"] == spec.id and r["name"] == spec.name
    assert (r["threshold"], r["time_window"], r["severity"]) == (spec.threshold, spec.time_window, spec.severity)
    assert r["mitre_techniques"] == spec.mitre.techniques
    ns = SimpleNamespace(id=spec.id, condition=r["condition"], threshold=r["threshold"], time_window=r["time_window"])
    failures = [c.name for c in run_suite(ns, SUITES[spec.id]) if not c.passed]
    assert failures == []


def test_windash_all_groups_variants_per_value():
    r = convert("""
title: wd
logsource: {product: siemless}
detection:
  selection: {message|windash|contains|all: [' -foo', ' -bar']}
  condition: selection
""").rule
    assert matches_condition(DetectionEvent(message="cmd -foo -bar"), r["condition"])
    assert matches_condition(DetectionEvent(message="cmd /foo -bar"), r["condition"])
    assert not matches_condition(DetectionEvent(message="cmd -foo"), r["condition"])


def test_correlation_without_group_by_counts_globally():
    from app.services.detection.evaluator import DetectionState

    out = sigma_to_rules("""
title: base
name: trail_change
logsource: {product: aws, service: cloudtrail}
detection:
  selection: {eventName: UpdateTrail}
  condition: selection
---
title: Two trail changes
correlation: {type: event_count, rules: [trail_change], timespan: 5m, condition: {gte: 2}}
""")
    r = out[0].rule
    assert r["condition"]["group_by"] is None
    ns = SimpleNamespace(id="x", condition=r["condition"], threshold=r["threshold"], time_window=r["time_window"])
    state = DetectionState()
    alice = DetectionEvent(log_type="cloudtrail", user="alice", parsed_fields={"eventName": "UpdateTrail"})
    bob = DetectionEvent(log_type="cloudtrail", user="bob", parsed_fields={"eventName": "UpdateTrail"})
    assert state.observe(ns, alice, 0, "a") is None
    assert state.observe(ns, bob, 10, "b") is not None
