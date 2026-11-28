"""
Detection engineering API: Sigma import/export, suppressions (tuning without
editing rule logic), per-rule metrics, and ATT&CK coverage.
"""
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.deps import get_current_user
from app.models.alert import Alert
from app.models.rule import CorrelationRule, RuleSuppression
from app.services.correlation import correlation_engine

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/detections", tags=["detections"], dependencies=[Depends(get_current_user)])
attack_router = APIRouter(prefix="/attack", tags=["attack"], dependencies=[Depends(get_current_user)])


# ---------------------------------------------------------------------------
# Sigma
# ---------------------------------------------------------------------------

class SigmaImportRequest(BaseModel):
    yaml: str = Field(..., description="One or more Sigma rules (multi-document YAML allowed)")
    enable: bool = True
    dry_run: bool = False
    on_conflict: str = Field("skip", pattern="^(skip|rename|update)$")


@router.post("/sigma/import", summary="Import Sigma rules")
async def import_sigma(
    body: SigmaImportRequest,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """
    Convert Sigma YAML to SiemLess rules. ``dry_run`` returns the converted
    rules without saving. Rules whose log source SiemLess cannot ingest, or
    whose Sigma status is deprecated, are imported disabled. ``on_conflict``
    decides what happens when a rule with the same Sigma id or name exists.
    """
    from app.services.sigma import SigmaConversionError, sigma_to_rules

    if len(body.yaml) > 2_000_000:
        raise HTTPException(status_code=413, detail="Sigma payload larger than 2 MB")
    try:
        converted = sigma_to_rules(body.yaml, enable=body.enable)
    except SigmaConversionError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc))

    results = []
    for conv in converted:
        data = dict(conv.rule)
        data["source_document"] = body.yaml if len(converted) == 1 else None
        entry: dict[str, Any] = {"name": data["name"], "rule_uid": data["rule_uid"],
                                 "enabled": data["enabled"], "warnings": conv.warnings,
                                 "rule": data if body.dry_run else None}
        if body.dry_run:
            entry["status"] = "preview"
            results.append(entry)
            continue
        existing = (await db.execute(
            select(CorrelationRule).where(or_(
                CorrelationRule.rule_uid == data["rule_uid"], CorrelationRule.name == data["name"]))
        )).scalars().first()
        if existing is not None:
            if body.on_conflict == "skip":
                entry.update(status="skipped", id=str(existing.id), reason="a rule with this id or name exists")
                results.append(entry)
                continue
            if body.on_conflict == "update":
                keep_enabled = existing.enabled
                for k, v in data.items():
                    setattr(existing, k, v)
                existing.enabled = keep_enabled
                existing.updated_at = datetime.now(timezone.utc)
                db.add(existing)
                entry.update(status="updated", id=str(existing.id))
                results.append(entry)
                continue
            # rename
            suffix = 2
            base_name, base_uid = data["name"], data["rule_uid"]
            while (await db.execute(select(CorrelationRule.id).where(or_(
                    CorrelationRule.name == data["name"], CorrelationRule.rule_uid == data["rule_uid"])))).first():
                data["name"] = f"{base_name} ({suffix})"[:255]
                data["rule_uid"] = f"{base_uid}-{suffix}"[:100]
                suffix += 1
            entry["name"], entry["rule_uid"] = data["name"], data["rule_uid"]
        rule = CorrelationRule(id=uuid.uuid4(), **data)
        db.add(rule)
        await db.flush()
        entry.update(status="imported", id=str(rule.id))
        results.append(entry)

    if not body.dry_run:
        await db.commit()
        await correlation_engine.load_rules(db)
    return {
        "dry_run": body.dry_run,
        "imported": sum(1 for r in results if r["status"] == "imported"),
        "updated": sum(1 for r in results if r["status"] == "updated"),
        "skipped": sum(1 for r in results if r["status"] == "skipped"),
        "results": results,
    }


@router.get("/sigma/export", response_class=PlainTextResponse, summary="Export rules as a Sigma collection")
async def export_sigma(
    enabled_only: bool = Query(True),
    source: Optional[str] = Query(None, description="builtin | sigma | custom"),
    db: AsyncSession = Depends(get_db),
) -> PlainTextResponse:
    from app.services.sigma import SigmaConversionError, rule_to_sigma

    q = select(CorrelationRule).order_by(CorrelationRule.name)
    if enabled_only:
        q = q.where(CorrelationRule.enabled == True)  # noqa: E712
    if source:
        q = q.where(CorrelationRule.source == source)
    docs = []
    skipped = []
    for rule in (await db.execute(q)).scalars():
        try:
            text, _ = rule_to_sigma(rule)
            docs.append(text.strip())
        except SigmaConversionError as exc:
            skipped.append(f"{rule.name}: {exc}")
    headers = {"Content-Disposition": 'attachment; filename="siemless-sigma-rules.yml"'}
    if skipped:
        headers["X-Sigma-Skipped"] = " | ".join(skipped)[:1000]
    return PlainTextResponse("\n---\n".join(docs) + "\n", media_type="application/yaml", headers=headers)


# ---------------------------------------------------------------------------
# Suppressions
# ---------------------------------------------------------------------------

class SuppressionIn(BaseModel):
    rule_id: Optional[UUID] = None  # None = applies to every rule
    name: str
    field: Optional[str] = None
    op: str = "equals"
    value: Any = None
    condition: Optional[dict] = None
    reason: Optional[str] = None
    enabled: bool = True
    expires_at: Optional[datetime] = None

    @field_validator("condition")
    @classmethod
    def _valid_condition(cls, v):
        if v is not None:
            from app.services.detection.library import validate_condition
            validate_condition(v)
        return v

    @field_validator("op")
    @classmethod
    def _valid_op(cls, v):
        from app.services.detection.evaluator import LEAF_OPS
        if v not in LEAF_OPS:
            raise ValueError(f"op must be one of {sorted(LEAF_OPS)}")
        return v


class SuppressionPatch(BaseModel):
    name: Optional[str] = None
    field: Optional[str] = None
    op: Optional[str] = None
    value: Any = None
    condition: Optional[dict] = None
    reason: Optional[str] = None
    enabled: Optional[bool] = None
    expires_at: Optional[datetime] = None


def _sup_dict(s: RuleSuppression) -> dict:
    return {
        "id": str(s.id), "rule_id": str(s.rule_id) if s.rule_id else None, "name": s.name,
        "field": s.field, "op": s.op, "value": s.value, "condition": s.condition, "reason": s.reason,
        "enabled": s.enabled, "expires_at": s.expires_at.isoformat() if s.expires_at else None,
        "hit_count": s.hit_count, "last_hit_at": s.last_hit_at.isoformat() if s.last_hit_at else None,
        "created_by": s.created_by, "created_at": s.created_at.isoformat() if s.created_at else None,
    }


@router.get("/suppressions", summary="List suppressions")
async def list_suppressions(
    rule_id: Optional[UUID] = Query(None),
    include_global: bool = Query(True),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    q = select(RuleSuppression).order_by(RuleSuppression.created_at.desc())
    if rule_id:
        cond = RuleSuppression.rule_id == rule_id
        q = q.where(or_(cond, RuleSuppression.rule_id.is_(None)) if include_global else cond)
    return [_sup_dict(s) for s in (await db.execute(q)).scalars()]


@router.post("/suppressions", status_code=status.HTTP_201_CREATED, summary="Create a suppression")
async def create_suppression(
    body: SuppressionIn,
    db: AsyncSession = Depends(get_db),
    username: str = Depends(get_current_user),
) -> dict:
    if not body.condition and not body.field:
        raise HTTPException(status_code=400, detail="Give either field/op/value or a condition")
    if body.rule_id and not (await db.execute(
            select(CorrelationRule.id).where(CorrelationRule.id == body.rule_id))).first():
        raise HTTPException(status_code=404, detail="Rule not found")
    sup = RuleSuppression(id=uuid.uuid4(), created_by=username, **body.model_dump())
    db.add(sup)
    await db.commit()
    await db.refresh(sup)
    await correlation_engine.load_rules(db)
    return _sup_dict(sup)


@router.patch("/suppressions/{sup_id}", summary="Update a suppression")
async def update_suppression(sup_id: UUID, body: SuppressionPatch, db: AsyncSession = Depends(get_db)) -> dict:
    sup = (await db.execute(select(RuleSuppression).where(RuleSuppression.id == sup_id))).scalar_one_or_none()
    if not sup:
        raise HTTPException(status_code=404, detail="Suppression not found")
    for k, v in body.model_dump(exclude_unset=True).items():
        setattr(sup, k, v)
    db.add(sup)
    await db.commit()
    await db.refresh(sup)
    await correlation_engine.load_rules(db)
    return _sup_dict(sup)


@router.delete("/suppressions/{sup_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Delete a suppression")
async def delete_suppression(sup_id: UUID, db: AsyncSession = Depends(get_db)) -> None:
    sup = (await db.execute(select(RuleSuppression).where(RuleSuppression.id == sup_id))).scalar_one_or_none()
    if not sup:
        raise HTTPException(status_code=404, detail="Suppression not found")
    await db.delete(sup)
    await db.commit()
    await correlation_engine.load_rules(db)


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def _avg_minutes(deltas: list[timedelta]) -> Optional[float]:
    if not deltas:
        return None
    return round(sum(d.total_seconds() for d in deltas) / len(deltas) / 60.0, 1)


@router.get("/metrics", summary="Per-rule alert volume, false-positive rate and triage times")
async def detection_metrics(
    days: int = Query(30, ge=1, le=365),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """
    * **alerts** — alerts created in the window (``hits`` counts deduplicated re-fires)
    * **false_positive_rate** — false_positive / (false_positive + resolved), i.e.
      of the alerts an analyst closed, how many were noise
    * **mean_time_to_triage_min** — created → first status change away from open
    * **mean_time_to_resolve_min** — created → resolved / false_positive
    * **suppressed** — events dropped by suppressions (lifetime counter)
    """
    since = datetime.now(timezone.utc) - timedelta(days=days)
    rules = {r.id: r for r in (await db.execute(select(CorrelationRule))).scalars()}
    alerts = (await db.execute(
        select(Alert.rule_id, Alert.status, Alert.created_at, Alert.triaged_at, Alert.resolved_at,
               Alert.hit_count).where(Alert.created_at >= since)
    )).all()

    per_rule: dict[Any, dict] = {}
    for rule_id, status_, created, triaged, resolved, hits in alerts:
        m = per_rule.setdefault(rule_id, {"alerts": 0, "hits": 0, "by_status": {}, "ttt": [], "ttr": []})
        m["alerts"] += 1
        m["hits"] += hits or 1
        m["by_status"][status_] = m["by_status"].get(status_, 0) + 1
        if triaged and created:
            m["ttt"].append(triaged - created)
        if resolved and created:
            m["ttr"].append(resolved - created)

    rows = []
    for rule_id, rule in rules.items():
        m = per_rule.get(rule_id, {"alerts": 0, "hits": 0, "by_status": {}, "ttt": [], "ttr": []})
        fp = m["by_status"].get("false_positive", 0)
        tp = m["by_status"].get("resolved", 0)
        rows.append({
            "rule_id": str(rule_id), "name": rule.name, "rule_uid": rule.rule_uid, "source": rule.source,
            "enabled": rule.enabled, "severity": rule.severity, "mitre_technique": rule.mitre_technique,
            "alerts": m["alerts"], "hits": m["hits"], "by_status": m["by_status"],
            "open": m["by_status"].get("open", 0),
            "false_positive_rate": round(fp / (fp + tp), 3) if (fp + tp) else None,
            "mean_time_to_triage_min": _avg_minutes(m["ttt"]),
            "mean_time_to_resolve_min": _avg_minutes(m["ttr"]),
            "suppressed": rule.suppressed_count or 0,
            "trigger_count": rule.trigger_count or 0,
            "last_triggered": rule.last_triggered.isoformat() if rule.last_triggered else None,
        })
    rows.sort(key=lambda r: (-r["alerts"], r["name"]))
    orphan = per_rule.get(None)
    all_ttt = [d for m in per_rule.values() for d in m["ttt"]]
    total_fp = sum(m["by_status"].get("false_positive", 0) for m in per_rule.values())
    total_tp = sum(m["by_status"].get("resolved", 0) for m in per_rule.values())
    return {
        "days": days,
        "summary": {
            "alerts": len(alerts),
            "rules_firing": sum(1 for r in rows if r["alerts"]),
            "rules_enabled": sum(1 for r in rules.values() if r.enabled),
            "silent_enabled_rules": sum(1 for r in rows if r["enabled"] and not r["alerts"]),
            "false_positive_rate": round(total_fp / (total_fp + total_tp), 3) if (total_fp + total_tp) else None,
            "mean_time_to_triage_min": _avg_minutes(all_ttt),
            "alerts_without_rule": orphan["alerts"] if orphan else 0,
        },
        "rules": rows,
    }


# ---------------------------------------------------------------------------
# ATT&CK coverage
# ---------------------------------------------------------------------------

async def _coverage_inputs(db: AsyncSession, days: int) -> tuple[list[dict], dict[str, int]]:
    from app.services.attack.coverage import current_technique_id
    from app.services.detection.library import load_test_suites

    try:
        suites = load_test_suites()
    except Exception:  # library not shipped (e.g. slim image) — tested flag unknown
        suites = {}
    rules = []
    for r in (await db.execute(select(CorrelationRule))).scalars():
        rules.append({
            "id": str(r.id), "rule_uid": r.rule_uid, "name": r.name, "enabled": r.enabled,
            "severity": r.severity, "source": r.source,
            "mitre_technique": r.mitre_technique, "mitre_techniques": r.mitre_techniques,
            "tested": bool(r.rule_uid and r.rule_uid in suites),
        })
    since = datetime.now(timezone.utc) - timedelta(days=days)
    counts: dict[str, int] = {}
    for tech, n in (await db.execute(
        select(Alert.mitre_technique, func.count()).where(
            Alert.created_at >= since, Alert.mitre_technique.isnot(None)
        ).group_by(Alert.mitre_technique)
    )).all():
        key = current_technique_id(tech)
        counts[key] = counts.get(key, 0) + n
    return rules, counts


@attack_router.get("/coverage", summary="ATT&CK Enterprise coverage of the current rules")
async def attack_coverage(
    platforms: Optional[str] = Query(
        None, description="Comma-separated ATT&CK platforms, or a group: cloud_identity, endpoint, network"),
    days: int = Query(30, ge=1, le=365, description="Window for alert counts"),
    db: AsyncSession = Depends(get_db),
) -> dict:
    from app.services.attack.coverage import PLATFORM_GROUPS, compute_coverage

    selected: Optional[set[str]] = None
    if platforms:
        selected = set()
        for p in platforms.split(","):
            p = p.strip()
            if p in PLATFORM_GROUPS:
                if PLATFORM_GROUPS[p]:
                    selected |= PLATFORM_GROUPS[p]
                else:
                    selected = None
                    break
            elif p:
                selected.add(p)
    rules, counts = await _coverage_inputs(db, days)
    return compute_coverage(rules, alert_counts=counts, platforms=selected)


@attack_router.get("/navigator-layer", summary="Download an ATT&CK Navigator layer")
async def attack_navigator_layer(
    days: int = Query(30, ge=1, le=365),
    db: AsyncSession = Depends(get_db),
) -> JSONResponse:
    """Open https://mitre-attack.github.io/attack-navigator/ → Open Existing Layer → Upload."""
    from app.services.attack.coverage import navigator_layer

    rules, counts = await _coverage_inputs(db, days)
    layer = navigator_layer(rules, alert_counts=counts)
    return JSONResponse(layer, headers={
        "Content-Disposition": 'attachment; filename="siemless-attack-coverage.json"'})
