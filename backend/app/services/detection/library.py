"""
Detection-as-code library.

Built-in detections live as one YAML file per rule in ``backend/detections/rules``
and their positive/negative test cases in ``backend/detections/tests``.  This
module validates those files and converts them into CorrelationRule kwargs.

Rule file format (SiemLess native)::

    id: siemless-ssh-brute-force          # stable UID, never reused
    name: SSH Brute Force Detection
    description: ...
    severity: high                        # low | medium | high | critical
    category: authentication
    enabled: true
    mitre:
      tactic: Credential Access
      techniques: [T1110.001]
    condition: { operator: AND, group_by: source_ip, filters: [...] }
    threshold: 5
    time_window: 300
    alert:
      title: "SSH Brute Force from {group}"
      description: "..."
    tags: [ssh, brute-force]
    references: []
    falsepositives: []
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Optional

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

from app.services.detection.evaluator import LEAF_OPS, is_group

DEFAULT_DETECTIONS_DIR = Path(__file__).resolve().parents[3] / "detections"

SEVERITIES = ("low", "medium", "high", "critical")
TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


def detections_dir() -> Path:
    return Path(os.environ.get("DETECTIONS_DIR") or DEFAULT_DETECTIONS_DIR)


class MitreSpec(BaseModel):
    tactic: Optional[str] = None
    techniques: list[str] = Field(default_factory=list)

    @field_validator("techniques")
    @classmethod
    def _valid_ids(cls, v: list[str]) -> list[str]:
        out = []
        for t in v:
            t = t.strip().upper()
            if not TECHNIQUE_RE.match(t):
                raise ValueError(f"invalid ATT&CK technique id {t!r}")
            out.append(t)
        return out


class AlertSpec(BaseModel):
    title: str = "{rule_name} triggered"
    description: str = "Rule {rule_name} triggered {count} times in {window} seconds."


def validate_condition(node: Any, path: str = "condition") -> None:
    """Raise ValueError if a condition tree is malformed."""
    if not isinstance(node, dict):
        raise ValueError(f"{path}: must be a mapping")
    if "field" in node and "filters" not in node:
        op = node.get("op", "equals")
        if op not in LEAF_OPS:
            raise ValueError(f"{path}: unknown op {op!r}")
        if op not in ("exists",) and "value" not in node and "value_field" not in node:
            raise ValueError(f"{path}: op {op!r} requires a value")
        return
    if not is_group(node):
        raise ValueError(f"{path}: needs either 'field' or 'filters'")
    if str(node.get("operator", "AND")).upper() not in ("AND", "OR"):
        raise ValueError(f"{path}: operator must be AND or OR")
    for i, child in enumerate(node.get("filters") or []):
        validate_condition(child, f"{path}.filters[{i}]")
    corr = node.get("correlation")
    if corr is not None:
        if corr.get("type") not in ("threshold", "impossible_travel"):
            raise ValueError(f"{path}.correlation: unknown type {corr.get('type')!r}")


class DetectionSpec(BaseModel):
    id: str
    name: str
    description: Optional[str] = None
    severity: str = "medium"
    category: str = "system"
    enabled: bool = True
    mitre: MitreSpec = Field(default_factory=MitreSpec)
    condition: dict
    threshold: int = 1
    time_window: int = 300
    alert: AlertSpec = Field(default_factory=AlertSpec)
    tags: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    falsepositives: list[str] = Field(default_factory=list)
    author: Optional[str] = None

    @field_validator("id")
    @classmethod
    def _uid(cls, v: str) -> str:
        if not re.match(r"^[a-z0-9][a-z0-9._-]{2,99}$", v):
            raise ValueError("id must be lowercase letters, digits, '.', '_' or '-' (3-100 chars)")
        return v

    @field_validator("severity")
    @classmethod
    def _sev(cls, v: str) -> str:
        v = v.lower()
        if v not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}")
        return v

    @model_validator(mode="after")
    def _check(self) -> "DetectionSpec":
        validate_condition(self.condition)
        if self.threshold < 1:
            raise ValueError("threshold must be >= 1")
        if self.time_window < 1:
            raise ValueError("time_window must be >= 1 second")
        return self

    def to_rule_kwargs(self) -> dict:
        techniques = self.mitre.techniques
        return {
            "rule_uid": self.id,
            "name": self.name,
            "description": self.description,
            "enabled": self.enabled,
            "severity": self.severity,
            "category": self.category,
            "condition": self.condition,
            "threshold": self.threshold,
            "time_window": self.time_window,
            "mitre_tactic": self.mitre.tactic,
            "mitre_technique": techniques[0] if techniques else None,
            "mitre_techniques": techniques or None,
            "alert_title_template": self.alert.title,
            "alert_description_template": self.alert.description,
            "tags": self.tags or None,
            "source": "builtin",
        }


def load_rule_file(path: Path) -> DetectionSpec:
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    try:
        return DetectionSpec.model_validate(data)
    except Exception as exc:
        raise ValueError(f"{path.name}: {exc}") from exc


def load_library(base: Optional[Path] = None) -> list[DetectionSpec]:
    base = base or detections_dir()
    rules_dir = base / "rules"
    specs: list[DetectionSpec] = []
    seen: set[str] = set()
    for path in sorted(rules_dir.glob("*.y*ml")):
        spec = load_rule_file(path)
        if spec.id in seen:
            raise ValueError(f"duplicate rule id {spec.id!r} in {path.name}")
        seen.add(spec.id)
        specs.append(spec)
    return specs


def load_test_suites(base: Optional[Path] = None) -> dict[str, dict]:
    """Return {rule_uid: suite_dict} for every file in detections/tests."""
    base = base or detections_dir()
    suites: dict[str, dict] = {}
    for path in sorted((base / "tests").glob("*.y*ml")):
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        uid = data.get("rule")
        if not uid:
            raise ValueError(f"{path.name}: missing 'rule' key")
        if uid in suites:
            raise ValueError(f"{path.name}: duplicate test suite for {uid}")
        data["_file"] = path.name
        suites[uid] = data
    return suites


def rule_to_spec_dict(rule: Any) -> dict:
    """Serialise a CorrelationRule (ORM or similar) back to the YAML format."""
    techniques = list(getattr(rule, "mitre_techniques", None) or [])
    if not techniques and getattr(rule, "mitre_technique", None):
        techniques = [rule.mitre_technique]
    uid = getattr(rule, "rule_uid", None) or re.sub(r"[^a-z0-9]+", "-", rule.name.lower()).strip("-")
    out: dict[str, Any] = {
        "id": uid,
        "name": rule.name,
        "description": rule.description,
        "severity": rule.severity,
        "category": rule.category,
        "enabled": rule.enabled,
        "mitre": {"tactic": rule.mitre_tactic, "techniques": techniques},
        "condition": rule.condition,
        "threshold": rule.threshold,
        "time_window": rule.time_window,
        "alert": {
            "title": rule.alert_title_template,
            "description": rule.alert_description_template,
        },
        "tags": list(rule.tags or []),
    }
    return out
