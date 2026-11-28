"""
Attack-emulation validation.

Replays log records captured while real attack tooling (Stratus Red Team,
Atomic Red Team, …) ran against a lab environment, and checks which
detections fire. Manifests live in ``detections/validation/*.yml``:

    dataset: {name, url, license, ...}
    attacks:
      - id: aws.defense-evasion.cloudtrail-stop       # tool's technique id
        technique: T1685.002                          # ATT&CK id
        name: Stop CloudTrail logging
        records: attacks/stratus/aws.defense-evasion.cloudtrail-stop.json   # under samples/
        expect: [aws-cloudtrail-tampering-attempt]    # rules that must fire
        gap: "why nothing is expected"                # optional, when expect is empty
    benign:
      - id: revert-cloudtrail-start-logging
        records: attacks/stratus/benign/revert-cloudtrail-start-logging.json
        quiet: all                                    # or a list of rule ids

Unlike the unit-test harness (which places events on a synthetic clock), the
records keep their real timestamps, so thresholds and windows are exercised
exactly as the attack happened.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Iterable, Optional

import yaml

from app.services.detection.evaluator import DetectionState, matches_condition
from app.services.detection.harness import EVENT_FIELDS, DetectionEvent
from app.services.detection.library import detections_dir, load_library


@dataclass
class AttackResult:
    manifest: str
    id: str
    name: str
    technique: str
    records: int
    expected: list[str]
    fired: dict[str, int]                     # rule uid -> alerts
    sigma_fired: list[str] = field(default_factory=list)
    gap: Optional[str] = None
    inferred: bool = False

    @property
    def detected(self) -> bool:
        return bool(self.fired)

    @property
    def missing(self) -> list[str]:
        return [r for r in self.expected if r not in self.fired]

    @property
    def passed(self) -> bool:
        return not self.missing

    def as_dict(self) -> dict:
        return {
            "manifest": self.manifest, "id": self.id, "name": self.name, "technique": self.technique,
            "records": self.records, "expected": self.expected, "fired": self.fired,
            "missing": self.missing, "detected": self.detected, "passed": self.passed,
            "sigma_fired": self.sigma_fired, "gap": self.gap, "inferred": self.inferred,
        }


@dataclass
class BenignResult:
    manifest: str
    id: str
    description: str
    records: int
    quiet: Any                     # "all" or list of rule ids
    fired: dict[str, int]

    @property
    def violations(self) -> list[str]:
        if self.quiet == "all":
            return sorted(self.fired)
        return [r for r in (self.quiet or []) if r in self.fired]

    @property
    def passed(self) -> bool:
        return not self.violations

    def as_dict(self) -> dict:
        return {"manifest": self.manifest, "id": self.id, "description": self.description,
                "records": self.records, "quiet": self.quiet, "fired": self.fired,
                "violations": self.violations, "passed": self.passed}


@dataclass
class ValidationReport:
    attacks: list[AttackResult]
    benign: list[BenignResult]
    problems: list[str]
    sigma_rules: int = 0

    @property
    def detected(self) -> int:
        return sum(1 for a in self.attacks if a.detected)

    @property
    def ok(self) -> bool:
        return not self.problems and all(a.passed for a in self.attacks) and all(b.passed for b in self.benign)


# ---------------------------------------------------------------------------
# Replay
# ---------------------------------------------------------------------------

def load_events(paths: Iterable[Path]) -> list[DetectionEvent]:
    """Parse record files through the real parser, keeping original timestamps."""
    from app.services.normalizer import normalize_to_ecs
    from app.services.parsers import LogParser

    parser = LogParser()
    events: list[DetectionEvent] = []
    for path in paths:
        text = path.read_text(encoding="utf-8")
        if path.suffix in (".json", ".yml", ".yaml"):
            data = json.loads(text) if path.suffix == ".json" else yaml.safe_load(text)
            parsed_records = parser.parse_records(data, log_source="validation")
        else:  # one raw log line per line
            parsed_records = [parser.parse(line, log_source="validation")
                              for line in text.splitlines() if line.strip()]
        for parsed in parsed_records:
            data = parser.normalize(parsed).model_dump()
            kwargs = {k: data.get(k) for k in EVENT_FIELDS if data.get(k) is not None}
            event = DetectionEvent(**kwargs)
            event.normalized_fields = normalize_to_ecs(data, event.parsed_fields or {})
            events.append(event)
    events.sort(key=lambda e: e.timestamp)
    return events


def _namespace(rule: Any) -> SimpleNamespace:
    get = (lambda k, d=None: rule.get(k, d)) if isinstance(rule, dict) else (lambda k, d=None: getattr(rule, k, d))
    uid = get("rule_uid") or get("id") or get("name")
    return SimpleNamespace(id=str(uid), condition=get("condition") or {},
                           threshold=get("threshold", 1), time_window=get("time_window", 300))


def run_rules(rules: list[Any], events: list[DetectionEvent]) -> dict[str, int]:
    """Alerts per rule id for one replay (fresh state, real timestamps)."""
    fired: dict[str, int] = {}
    namespaces = [_namespace(r) for r in rules]
    state = DetectionState()
    for ev in events:
        ts = ev.timestamp.timestamp()
        for ns in namespaces:
            if matches_condition(ev, ns.condition) and state.observe(ns, ev, ts, ev.id):
                fired[ns.id] = fired.get(ns.id, 0) + 1
    return fired


def load_sigma_rules(sigma_dir: Path, logsource_product: str = "aws") -> list[dict]:
    """Convert every Sigma rule for a product (CloudTrail by default)."""
    from app.services.sigma import SigmaConversionError, sigma_to_rules

    rules = []
    for path in sorted(sigma_dir.rglob("*.yml")):
        text = path.read_text(encoding="utf-8")
        if f"product: {logsource_product}" not in text:
            continue
        try:
            for i, conv in enumerate(sigma_to_rules(text, enable=True)):
                rule = dict(conv.rule)
                rule["rule_uid"] = path.stem if i == 0 else f"{path.stem}#{i}"  # readable in reports
                rules.append(rule)
        except SigmaConversionError:
            continue
    return rules


# ---------------------------------------------------------------------------
# Manifests
# ---------------------------------------------------------------------------

def load_manifests(base: Optional[Path] = None) -> list[tuple[str, dict]]:
    base = base or detections_dir()
    out = []
    for path in sorted((base / "validation").glob("*.y*ml")):
        out.append((path.name, yaml.safe_load(path.read_text(encoding="utf-8")) or {}))
    return out


def run_validation(base: Optional[Path] = None, sigma_dir: Optional[Path] = None,
                   rules: Optional[list[Any]] = None) -> ValidationReport:
    base = base or detections_dir()
    rules = rules if rules is not None else load_library(base)
    rule_ids = {_namespace(r).id for r in rules}
    sigma_rules = load_sigma_rules(sigma_dir) if sigma_dir else []
    samples = base / "samples"
    attacks: list[AttackResult] = []
    benign: list[BenignResult] = []
    problems: list[str] = []

    for manifest_name, manifest in load_manifests(base):
        for a in manifest.get("attacks") or []:
            paths = [samples / p for p in _as_list(a.get("records"))]
            missing_files = [str(p) for p in paths if not p.exists()]
            if missing_files:
                problems.append(f"{manifest_name}: {a.get('id')}: missing record file(s) {missing_files}")
                continue
            expected = _as_list(a.get("expect"))
            for uid in expected:
                if uid not in rule_ids:
                    problems.append(f"{manifest_name}: {a['id']} expects unknown rule {uid!r}")
            if not expected and not a.get("gap"):
                problems.append(f"{manifest_name}: {a['id']} expects no rule but gives no 'gap' reason")
            events = load_events(paths)
            sigma_fired = sorted(run_rules(sigma_rules, events)) if sigma_rules else []
            attacks.append(AttackResult(
                manifest=manifest_name, id=a["id"], name=a.get("name", a["id"]),
                technique=a.get("technique", ""), records=len(events), expected=expected,
                fired=run_rules(rules, events), sigma_fired=sigma_fired,
                gap=a.get("gap"), inferred=bool(a.get("inferred")),
            ))
        for b in manifest.get("benign") or []:
            paths = [samples / p for p in _as_list(b.get("records"))]
            if not all(p.exists() for p in paths):
                problems.append(f"{manifest_name}: benign {b.get('id')}: missing record file(s)")
                continue
            events = load_events(paths)
            benign.append(BenignResult(
                manifest=manifest_name, id=b["id"], description=b.get("description", ""),
                records=len(events), quiet=b.get("quiet", "all"), fired=run_rules(rules, events),
            ))
    return ValidationReport(attacks=attacks, benign=benign, problems=problems, sigma_rules=len(sigma_rules))


def _as_list(v: Any) -> list:
    if v is None:
        return []
    return list(v) if isinstance(v, (list, tuple)) else [v]
