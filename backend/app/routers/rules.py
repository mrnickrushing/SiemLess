"""
Rules router: CRUD for correlation rules and rule testing.
"""
import logging
from datetime import datetime, timezone
from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Body, Depends, HTTPException, Query, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.event import SecurityEvent
from app.models.rule import CorrelationRule
from app.models.rule_version import CorrelationRuleVersion
from app.schemas.rule import (
    CorrelationRuleCreate,
    CorrelationRuleList,
    CorrelationRuleRead,
    CorrelationRuleUpdate,
)
from app.deps import get_current_user
from app.services.correlation import correlation_engine

router = APIRouter(prefix="/rules", tags=["rules"], dependencies=[Depends(get_current_user)])


def _sync_primary_technique(rule: CorrelationRule) -> None:
    """Keep mitre_technique (primary, copied to alerts) and mitre_techniques consistent."""
    techs = [t for t in (rule.mitre_techniques or []) if t]
    if rule.mitre_technique and rule.mitre_technique not in techs:
        techs.insert(0, rule.mitre_technique)
    rule.mitre_techniques = techs or None
    rule.mitre_technique = techs[0] if techs else None


_VERSIONED_FIELDS = (
    "name", "description", "enabled", "severity", "category", "condition",
    "threshold", "time_window", "mitre_tactic", "mitre_technique",
    "mitre_techniques", "rule_uid", "source", "source_document",
    "alert_title_template", "alert_description_template", "tags",
)


def _rule_snapshot(rule: CorrelationRule) -> dict:
    return {field: getattr(rule, field) for field in _VERSIONED_FIELDS}


async def _record_rule_version(
    db: AsyncSession, rule: CorrelationRule, actor: str, reason: str | None = None
) -> None:
    latest = await db.scalar(
        select(func.max(CorrelationRuleVersion.version)).where(
            CorrelationRuleVersion.rule_id == rule.id
        )
    )
    db.add(CorrelationRuleVersion(
        rule_id=rule.id, version=(latest or 0) + 1,
        snapshot=_rule_snapshot(rule), actor=actor, change_reason=reason,
    ))
logger = logging.getLogger(__name__)


@router.get("", response_model=CorrelationRuleList, summary="List all correlation rules")
async def list_rules(
    enabled: Optional[bool] = Query(None),
    category: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
) -> CorrelationRuleList:
    query = select(CorrelationRule)
    filters = []
    if enabled is not None:
        filters.append(CorrelationRule.enabled == enabled)
    if category:
        filters.append(CorrelationRule.category == category)
    if severity:
        filters.append(CorrelationRule.severity == severity)
    if filters:
        query = query.where(*filters)

    query = query.order_by(CorrelationRule.created_at.desc())
    result = await db.execute(query)
    items = list(result.scalars().all())

    total_result = await db.execute(select(func.count()).select_from(CorrelationRule))
    total = total_result.scalar() or 0

    return CorrelationRuleList(total=total, items=items)  # type: ignore[arg-type]


@router.post(
    "",
    response_model=CorrelationRuleRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new correlation rule",
)
async def create_rule(
    rule_data: CorrelationRuleCreate,
    db: AsyncSession = Depends(get_db),
    username: str = Depends(get_current_user),
) -> CorrelationRule:
    import uuid

    # Check name uniqueness
    existing = await db.execute(
        select(CorrelationRule).where(CorrelationRule.name == rule_data.name)
    )
    if existing.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Rule with name '{rule_data.name}' already exists",
        )

    rule = CorrelationRule(id=uuid.uuid4(), source="custom", **rule_data.model_dump())
    _sync_primary_technique(rule)
    db.add(rule)
    await db.flush()
    await _record_rule_version(db, rule, username, "created")
    await db.commit()
    await db.refresh(rule)

    # Reload rules in correlation engine
    await correlation_engine.load_rules(db)

    return rule


@router.get("/{rule_id}", response_model=CorrelationRuleRead, summary="Get a single rule")
async def get_rule(
    rule_id: UUID,
    db: AsyncSession = Depends(get_db),
) -> CorrelationRule:
    result = await db.execute(select(CorrelationRule).where(CorrelationRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found")
    return rule


@router.put("/{rule_id}", response_model=CorrelationRuleRead, summary="Update a rule")
async def update_rule(
    rule_id: UUID,
    update_data: CorrelationRuleUpdate,
    db: AsyncSession = Depends(get_db),
    username: str = Depends(get_current_user),
) -> CorrelationRule:
    result = await db.execute(
        select(CorrelationRule).where(CorrelationRule.id == rule_id).with_for_update()
    )
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found")

    # Check new name uniqueness if changing name
    update_dict = update_data.model_dump(exclude_unset=True)
    if "name" in update_dict and update_dict["name"] != rule.name:
        existing = await db.execute(
            select(CorrelationRule).where(CorrelationRule.name == update_dict["name"])
        )
        if existing.scalar_one_or_none():
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Rule with name '{update_dict['name']}' already exists",
            )

    for field, value in update_dict.items():
        setattr(rule, field, value)
    if rule.sigma_source_id and set(update_dict) - {"enabled"}:
        rule.local_override = True  # Sigma sync now leaves this rule's logic alone
    if "mitre_techniques" in update_dict and "mitre_technique" not in update_dict:
        rule.mitre_technique = None  # primary follows the new list
    _sync_primary_technique(rule)

    rule.updated_at = datetime.now(timezone.utc)
    db.add(rule)
    await _record_rule_version(db, rule, username)
    await db.commit()
    await db.refresh(rule)

    # Reload rules in correlation engine
    await correlation_engine.load_rules(db)

    return rule


@router.get("/{rule_id}/versions", summary="List rule versions")
async def list_rule_versions(rule_id: UUID, db: AsyncSession = Depends(get_db)) -> dict:
    if await db.get(CorrelationRule, rule_id) is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    rows = (await db.execute(
        select(CorrelationRuleVersion)
        .where(CorrelationRuleVersion.rule_id == rule_id)
        .order_by(CorrelationRuleVersion.version.desc())
        .limit(100)
    )).scalars().all()
    return {"items": [
        {"id": row.id, "version": row.version, "actor": row.actor,
         "change_reason": row.change_reason, "created_at": row.created_at,
         "snapshot": row.snapshot}
        for row in rows
    ]}


@router.post("/{rule_id}/rollback/{version}", response_model=CorrelationRuleRead, summary="Restore a prior rule version")
async def rollback_rule(
    rule_id: UUID, version: int, db: AsyncSession = Depends(get_db),
    username: str = Depends(get_current_user),
) -> CorrelationRule:
    rule = (await db.execute(
        select(CorrelationRule).where(CorrelationRule.id == rule_id).with_for_update()
    )).scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    prior = (await db.execute(select(CorrelationRuleVersion).where(
        CorrelationRuleVersion.rule_id == rule_id,
        CorrelationRuleVersion.version == version,
    ))).scalar_one_or_none()
    if prior is None:
        raise HTTPException(status_code=404, detail="Rule version not found")
    snapshot = prior.snapshot
    if snapshot.get("name") != rule.name:
        conflict = await db.scalar(select(CorrelationRule.id).where(
            CorrelationRule.name == snapshot.get("name"), CorrelationRule.id != rule_id,
        ))
        if conflict:
            raise HTTPException(status_code=409, detail="Cannot restore version: another rule uses that name")
    for field in _VERSIONED_FIELDS:
        setattr(rule, field, snapshot.get(field))
    _sync_primary_technique(rule)
    rule.updated_at = datetime.now(timezone.utc)
    await db.flush()
    await _record_rule_version(db, rule, username, f"rollback to version {version}")
    await db.commit()
    await db.refresh(rule)
    await correlation_engine.load_rules(db)
    return rule


@router.delete(
    "/{rule_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a rule",
)
async def delete_rule(
    rule_id: UUID,
    db: AsyncSession = Depends(get_db),
) -> None:
    result = await db.execute(select(CorrelationRule).where(CorrelationRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found")
    await db.delete(rule)
    await db.commit()
    await correlation_engine.load_rules(db)


@router.patch("/{rule_id}/toggle", response_model=CorrelationRuleRead, summary="Enable or disable a rule")
async def toggle_rule(
    rule_id: UUID,
    body: CorrelationRuleUpdate,
    db: AsyncSession = Depends(get_db),
    username: str = Depends(get_current_user),
) -> CorrelationRule:
    result = await db.execute(
        select(CorrelationRule).where(CorrelationRule.id == rule_id).with_for_update()
    )
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found")
    if body.enabled is not None:
        if rule.enabled != body.enabled:
            rule.enabled = body.enabled
            rule.updated_at = datetime.now(timezone.utc)
            await _record_rule_version(db, rule, username, "enabled state changed")
    await db.commit()
    await db.refresh(rule)
    await correlation_engine.load_rules(db)
    return rule


@router.post(
    "/{rule_id}/test",
    summary="Test a rule against recent events",
)
async def test_rule(
    rule_id: UUID,
    hours: int = Query(1, ge=1, le=168, description="How many hours of history to test against"),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """
    Test a rule against the last N hours of events.
    Returns which events would have matched and the threshold evaluation.
    """
    result = await db.execute(select(CorrelationRule).where(CorrelationRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found")

    from datetime import timedelta
    since = datetime.now(timezone.utc) - timedelta(hours=hours)

    events_result = await db.execute(
        select(SecurityEvent)
        .where(SecurityEvent.timestamp >= since)
        .order_by(SecurityEvent.timestamp.desc())
        .limit(5000)
    )
    events = list(events_result.scalars().all())

    matched_events = []
    for event in events:
        if correlation_engine._matches_condition(event, rule.condition):
            matched_events.append({
                "id": str(event.id),
                "timestamp": event.timestamp.isoformat() if event.timestamp else None,
                "source_ip": event.source_ip,
                "severity": event.severity,
                "log_type": event.log_type,
                "message": (event.message or "")[:200],
            })

    # Group by group_by field
    group_by = rule.condition.get("group_by", "source_ip")
    groups: dict[str, list] = {}
    for ev_dict in matched_events:
        gval = ev_dict.get(group_by) or "__all__"
        groups.setdefault(str(gval), []).append(ev_dict)

    would_trigger = {
        k: {"count": len(v), "would_alert": len(v) >= rule.threshold, "events": v[:5]}
        for k, v in groups.items()
    }

    return {
        "rule_id": str(rule_id),
        "rule_name": rule.name,
        "hours_tested": hours,
        "total_events_scanned": len(events),
        "matching_events": len(matched_events),
        "threshold": rule.threshold,
        "time_window": rule.time_window,
        "group_by": group_by,
        "groups": would_trigger,
        "alert_would_fire": any(g["would_alert"] for g in would_trigger.values()),
    }


@router.get(
    "/{rule_id}/sigma",
    response_class=PlainTextResponse,
    summary="Export a rule as Sigma YAML",
)
async def export_rule_sigma(rule_id: UUID, db: AsyncSession = Depends(get_db)) -> PlainTextResponse:
    """Threshold / distinct-count rules export as a base rule plus a Sigma correlation rule."""
    from app.services.sigma import SigmaConversionError, rule_to_sigma

    rule = (await db.execute(select(CorrelationRule).where(CorrelationRule.id == rule_id))).scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found")
    try:
        text, warnings = rule_to_sigma(rule)
    except SigmaConversionError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc))
    headers = {"Content-Disposition": f'attachment; filename="{rule.rule_uid or rule.id}.yml"'}
    if warnings:
        headers["X-Sigma-Warnings"] = " | ".join(warnings)[:1000]
    return PlainTextResponse(text, media_type="application/yaml", headers=headers)


@router.get(
    "/{rule_id}/yaml",
    response_class=PlainTextResponse,
    summary="Export a rule in SiemLess detection-as-code YAML",
)
async def export_rule_yaml(rule_id: UUID, db: AsyncSession = Depends(get_db)) -> PlainTextResponse:
    """The format used by backend/detections/rules — commit it to add the rule to the tested library."""
    import yaml

    from app.services.detection.library import rule_to_spec_dict

    rule = (await db.execute(select(CorrelationRule).where(CorrelationRule.id == rule_id))).scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found")
    text = yaml.safe_dump(rule_to_spec_dict(rule), sort_keys=False, allow_unicode=True, width=120)
    return PlainTextResponse(text, media_type="application/yaml", headers={
        "Content-Disposition": f'attachment; filename="{rule.rule_uid or rule.id}.yml"'})


@router.post("/{rule_id}/run-tests", summary="Run harness test cases against a rule")
async def run_rule_tests(
    rule_id: UUID,
    body: dict = Body(..., examples=[{"cases": [{"name": "fires", "expect": "alert", "events": [
        {"raw": "Jan 15 12:00:00 host sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2",
         "repeat": 5}]}]}]),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """
    Replay sample logs through the parser and this rule without storing
    anything. Uses the same case format as backend/detections/tests. When no
    cases are given, the rule's library suite is run (built-in rules only).
    """
    from app.services.detection.harness import run_suite
    from app.services.detection.library import load_test_suites

    rule = (await db.execute(select(CorrelationRule).where(CorrelationRule.id == rule_id))).scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found")
    cases = body.get("cases")
    if not cases and rule.rule_uid:
        cases = (load_test_suites().get(rule.rule_uid) or {}).get("cases")
    if not cases:
        raise HTTPException(status_code=400, detail="No test cases given and the rule has no library suite")
    if len(cases) > 50 or sum(int(e.get("repeat", 1)) for c in cases for e in c.get("events", [])) > 5000:
        raise HTTPException(status_code=400, detail="Too many cases or events (max 50 cases / 5000 events)")
    results = run_suite(rule, {"cases": cases})
    return {
        "rule_id": str(rule.id),
        "passed": all(r.passed for r in results),
        "results": [r.as_dict() for r in results],
    }
