"""
Detection test harness.

Every rule in ``detections/rules`` has a suite in ``detections/tests`` with
cases that MUST fire and cases that MUST stay quiet.  Each case replays sample
logs through the real ingestion path (LogParser.parse → normalize → ECS
normalisation) and the same DetectionState the live engine uses, so a passing
test means the rule works on the bytes a log source actually sends.

Suite format::

    rule: siemless-ssh-brute-force
    cases:
      - name: five failures from one IP within five minutes
        expect: alert            # alert | no_alert  (or expect_alerts: <n>)
        events:
          - raw: "May 25 10:00:01 web1 sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2"
            repeat: 5            # optional; "{i}" in strings is replaced with 0..n-1
            every: 10            # seconds between repeats (default 1)
            at: 0                # offset in seconds from case start (default: after previous)
          - json: {...}          # a structured record (CloudTrail, Okta, k8s audit...)
          - event: {...}         # already-normalised SecurityEvent fields
            set: {tags: [threat-match]}   # overrides applied after parsing
          - sample: aws/console_login.json   # file under detections/samples
            patch: {additionalEventData.MFAUsed: "Yes"}  # dotted-path edits before parsing
          - sample: attacks/stratus/aws.defense-evasion.cloudtrail-stop.json
            record: {eventName: StopLogging}  # pick one record from a log file (index or field match)
        suppressions:            # optional: exercise allowlists
          - {field: source_ip, op: equals, value: 203.0.113.9}
"""
from __future__ import annotations

import json
import uuid
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Iterable, Optional

from app.services.detection.evaluator import DetectionState, matches_condition, suppression_matches

BASE_TIME = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)

EVENT_FIELDS = (
    "timestamp", "source_ip", "destination_ip", "source_port", "destination_port",
    "hostname", "log_source", "log_type", "severity", "category", "message",
    "raw_log", "parsed_fields", "tags", "country", "user", "process", "action",
)


@dataclass
class DetectionEvent:
    """Minimal stand-in for SecurityEvent (no DB session needed)."""

    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = BASE_TIME
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    hostname: Optional[str] = None
    log_source: str = "test"
    log_type: str = "generic"
    severity: str = "low"
    category: str = "system"
    message: Optional[str] = None
    raw_log: Optional[str] = None
    parsed_fields: Optional[dict] = None
    tags: Optional[list] = None
    country: Optional[str] = None
    user: Optional[str] = None
    process: Optional[str] = None
    action: Optional[str] = None
    normalized_fields: Optional[dict] = None


@dataclass
class CaseResult:
    rule: str
    name: str
    expect: str
    alerts: int
    passed: bool
    matched_events: int
    total_events: int
    suppressed: int = 0
    error: Optional[str] = None
    triggers: list = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "rule": self.rule, "case": self.name, "expect": self.expect,
            "alerts": self.alerts, "passed": self.passed,
            "matched_events": self.matched_events, "total_events": self.total_events,
            "suppressed": self.suppressed, "error": self.error,
        }


_parser = None


def _get_parser():
    global _parser
    if _parser is None:
        from app.services.parsers import LogParser
        _parser = LogParser()
    return _parser


def _substitute(value: Any, i: int) -> Any:
    if isinstance(value, str):
        return value.replace("{i}", str(i))
    if isinstance(value, dict):
        return {k: _substitute(v, i) for k, v in value.items()}
    if isinstance(value, list):
        return [_substitute(v, i) for v in value]
    return value


def _apply_patch(record: Any, patch: dict) -> Any:
    record = json.loads(json.dumps(record))  # deep copy
    for path, value in (patch or {}).items():
        parts = path.split(".")
        node = record
        for part in parts[:-1]:
            if isinstance(node, list):
                node = node[int(part)]
                continue
            if not isinstance(node.get(part), (dict, list)):
                node[part] = {}
            node = node[part]
        if isinstance(node, list):
            node[int(parts[-1])] = value
        elif value is None:
            node.pop(parts[-1], None)
        else:
            node[parts[-1]] = value
    return record


_sample_cache: dict[tuple, Any] = {}
# Content packs run their tests against their own samples directory.
SAMPLE_ROOT: "ContextVar[Optional[Path]]" = ContextVar("siemless_sample_root", default=None)


def load_sample(name: str) -> Any:
    """Load a sample log from detections/samples (or the active pack's samples):
    .json/.yml → record, anything else → raw text."""
    from app.services.detection.library import detections_dir

    root = (SAMPLE_ROOT.get() or (detections_dir() / "samples")).resolve()
    key = (str(root), name)
    if key not in _sample_cache:
        path = (root / name).resolve()
        if root not in path.parents:
            raise ValueError(f"sample path escapes the samples dir: {name}")
        text = path.read_text(encoding="utf-8")
        if path.suffix == ".json":
            _sample_cache[key] = json.loads(text)
        elif path.suffix in (".yml", ".yaml"):
            import yaml
            _sample_cache[key] = yaml.safe_load(text)
        else:
            _sample_cache[key] = text.strip()
    return _sample_cache[key]


def select_record(sample: Any, selector: Any = None) -> Any:
    """
    Pick one record out of a container sample (a CloudTrail log file's
    ``Records`` or a Kubernetes ``EventList``). ``selector`` is an index or a
    mapping of top-level fields to match, e.g. ``{eventName: GetPasswordData}``.
    Non-container samples are returned unchanged.
    """
    if not isinstance(sample, dict):
        return sample
    records = sample.get("Records") if isinstance(sample.get("Records"), list) else (
        sample.get("items") if sample.get("kind") == "EventList" else None)
    if records is None:
        return sample
    if selector is None:
        selector = 0
    if isinstance(selector, int):
        return records[selector]
    for rec in records:
        if all(str(rec.get(k)) == str(v) for k, v in selector.items()):
            return rec
    raise ValueError(f"no record matches {selector}")


def build_event(spec: dict, ts: datetime) -> DetectionEvent:
    """Turn one event spec (raw / json / sample / event) into a DetectionEvent."""
    from app.services.normalizer import normalize_to_ecs

    parser = _get_parser()
    if "sample" in spec:
        sample = select_record(load_sample(spec["sample"]), spec.get("record"))
        spec = {k: v for k, v in spec.items() if k != "sample"}
        if isinstance(sample, str):
            spec["raw"] = sample
        else:
            spec["json"] = _apply_patch(sample, spec.get("patch") or {})
    log_source = spec.get("log_source", "test")
    if "raw" in spec:
        parsed = parser.parse(str(spec["raw"]), log_source=log_source)
        if spec.get("log_type") and parsed.get("log_type") in (None, "generic"):
            parsed["log_type"] = spec["log_type"]
        data = parser.normalize(parsed).model_dump()
    elif "json" in spec:
        parsed = parser.parse_structured(spec["json"], log_source=log_source)
        data = parser.normalize(parsed).model_dump()
    elif "event" in spec:
        data = dict(spec["event"])
    else:
        raise ValueError("event spec needs one of: raw, json, sample, event")

    data.update(spec.get("set") or {})
    data["timestamp"] = ts
    kwargs = {k: data.get(k) for k in EVENT_FIELDS if data.get(k) is not None}
    event = DetectionEvent(**kwargs)
    event.normalized_fields = normalize_to_ecs(data, event.parsed_fields or {})
    return event


def expand_events(specs: Iterable[dict]) -> list[DetectionEvent]:
    events: list[DetectionEvent] = []
    cursor = 0.0
    for spec in specs:
        repeat = int(spec.get("repeat", 1))
        every = float(spec.get("every", 1))
        start = float(spec["at"]) if "at" in spec else cursor
        for i in range(repeat):
            offset = start + i * every
            concrete = _substitute(spec, i)
            events.append(build_event(concrete, BASE_TIME + timedelta(seconds=offset)))
            cursor = offset + 1
    return events


def rule_namespace(rule: Any) -> SimpleNamespace:
    """Accept a DetectionSpec, a CorrelationRule or a plain dict."""
    if isinstance(rule, dict):
        return SimpleNamespace(
            id=rule.get("rule_uid") or rule.get("id") or rule.get("name"),
            condition=rule.get("condition") or {},
            threshold=rule.get("threshold", 1),
            time_window=rule.get("time_window", 300),
        )
    rid = getattr(rule, "rule_uid", None) or getattr(rule, "id", None) or getattr(rule, "name")
    return SimpleNamespace(
        id=str(rid),
        condition=getattr(rule, "condition", None) or {},
        threshold=getattr(rule, "threshold", 1),
        time_window=getattr(rule, "time_window", 300),
    )


def run_case(rule: Any, case: dict, rule_name: str = "") -> CaseResult:
    ns = rule_namespace(rule)
    name = case.get("name", "unnamed case")
    expect_count = case.get("expect_alerts")
    expect = case.get("expect", "alert" if expect_count else "no_alert")
    if expect not in ("alert", "no_alert"):
        return CaseResult(rule_name, name, str(expect), 0, False, 0, 0, error="expect must be alert or no_alert")
    try:
        events = expand_events(case.get("events") or [])
    except Exception as exc:  # malformed fixture → failing test, not a crash
        return CaseResult(rule_name, name, expect, 0, False, 0, 0, error=f"fixture error: {exc}")

    suppressions = case.get("suppressions") or []
    state = DetectionState()
    triggers = []
    matched = suppressed = 0
    for ev in events:
        if not matches_condition(ev, ns.condition):
            continue
        matched += 1
        if any(suppression_matches(ev, s) for s in suppressions):
            suppressed += 1
            continue
        trig = state.observe(ns, ev, ev.timestamp.timestamp(), ev.id)
        if trig:
            triggers.append(trig)

    alerts = len(triggers)
    if expect_count is not None:
        passed = alerts == int(expect_count)
    else:
        passed = (alerts > 0) if expect == "alert" else (alerts == 0)
    return CaseResult(
        rule=rule_name, name=name, expect=expect if expect_count is None else f"{expect_count} alert(s)",
        alerts=alerts, passed=passed, matched_events=matched, total_events=len(events),
        suppressed=suppressed, triggers=triggers,
    )


def run_suite(rule: Any, suite: dict) -> list[CaseResult]:
    name = getattr(rule, "id", None) or getattr(rule, "rule_uid", None) or str(rule)
    return [run_case(rule, case, rule_name=str(name)) for case in suite.get("cases") or []]


@dataclass
class LibraryReport:
    results: list[CaseResult]
    problems: list[str]  # structural problems (missing suites, no negative case...)

    @property
    def ok(self) -> bool:
        return not self.problems and all(r.passed for r in self.results)

    def failures(self) -> list[CaseResult]:
        return [r for r in self.results if not r.passed]


def run_library(base=None) -> LibraryReport:
    """Run every suite against every library rule and enforce the contract:
    each rule has ≥1 case that must fire and ≥1 case that must stay quiet."""
    from app.services.detection.library import load_library, load_test_suites

    from app.services.attack.coverage import technique_index

    specs = load_library(base)
    suites = load_test_suites(base)
    attack_index = technique_index()
    results: list[CaseResult] = []
    problems: list[str] = []
    known = {s.id for s in specs}
    for uid in sorted(set(suites) - known):
        problems.append(f"test suite {suites[uid]['_file']} references unknown rule {uid!r}")
    for spec in specs:
        suite = suites.get(spec.id)
        if suite is None:
            problems.append(f"rule {spec.id!r} has no test suite")
            continue
        cases = suite.get("cases") or []
        if not any(c.get("expect") == "alert" or c.get("expect_alerts") for c in cases):
            problems.append(f"rule {spec.id!r} has no positive (expect: alert) case")
        if not any(c.get("expect", "no_alert") == "no_alert" and not c.get("expect_alerts") for c in cases):
            problems.append(f"rule {spec.id!r} has no negative (expect: no_alert) case")
        if not spec.mitre.techniques:
            problems.append(f"rule {spec.id!r} has no ATT&CK technique")
        for tech in spec.mitre.techniques:
            if tech not in attack_index:
                problems.append(f"rule {spec.id!r} maps to {tech}, which is not a current ATT&CK technique")
        results.extend(run_suite(spec, suite))
    return LibraryReport(results=results, problems=problems)
