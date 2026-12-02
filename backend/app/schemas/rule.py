from datetime import datetime
from typing import Any, Optional
from uuid import UUID

from pydantic import BaseModel, field_validator


def _check_condition(v: Optional[dict]) -> Optional[dict]:
    if v is None:
        return v
    from app.services.detection.library import validate_condition

    validate_condition(v)
    return v


def _check_techniques(v: Optional[list[str]]) -> Optional[list[str]]:
    if v is None:
        return v
    from app.services.detection.library import TECHNIQUE_RE

    out = []
    for t in v:
        t = t.strip().upper()
        if not TECHNIQUE_RE.match(t):
            raise ValueError(f"invalid ATT&CK technique id {t!r}")
        if t not in out:
            out.append(t)
    return out


class CorrelationRuleCreate(BaseModel):
    name: str
    description: Optional[str] = None
    enabled: bool = True
    severity: str = "medium"
    category: str = "system"
    condition: dict[str, Any]
    threshold: int = 1
    time_window: int = 300
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    mitre_techniques: Optional[list[str]] = None
    alert_title_template: str = "{rule_name} triggered"
    alert_description_template: str = "Rule {rule_name} triggered {count} times in {window} seconds."
    tags: Optional[list[str]] = None

    @field_validator("condition")
    @classmethod
    def _valid_condition(cls, v):
        return _check_condition(v)

    @field_validator("mitre_techniques")
    @classmethod
    def _valid_techniques(cls, v):
        return _check_techniques(v)


class CorrelationRuleUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    enabled: Optional[bool] = None
    severity: Optional[str] = None
    category: Optional[str] = None
    condition: Optional[dict[str, Any]] = None
    threshold: Optional[int] = None
    time_window: Optional[int] = None
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    mitre_techniques: Optional[list[str]] = None
    alert_title_template: Optional[str] = None
    alert_description_template: Optional[str] = None
    tags: Optional[list[str]] = None

    @field_validator("condition")
    @classmethod
    def _valid_condition(cls, v):
        return _check_condition(v)

    @field_validator("mitre_techniques")
    @classmethod
    def _valid_techniques(cls, v):
        return _check_techniques(v)


class CorrelationRuleRead(BaseModel):
    model_config = {"from_attributes": True}

    id: UUID
    name: str
    description: Optional[str] = None
    enabled: bool
    severity: str
    category: str
    condition: dict[str, Any]
    threshold: int
    time_window: int
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    mitre_techniques: Optional[list[str]] = None
    rule_uid: Optional[str] = None
    source: str = "custom"
    sigma_source_id: Optional[str] = None   # owned by a subscribed Sigma source (SigmaHQ sync)
    local_override: bool = False            # edited here; Sigma sync leaves its logic alone
    suppressed_count: int = 0
    created_at: datetime
    updated_at: datetime
    last_triggered: Optional[datetime] = None
    trigger_count: int
    alert_title_template: str
    alert_description_template: str
    tags: Optional[list[str]] = None


class CorrelationRuleList(BaseModel):
    total: int
    items: list[CorrelationRuleRead]
