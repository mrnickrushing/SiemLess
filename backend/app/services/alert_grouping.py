"""Group related alerts (shared source IPs or users within a time window)."""
import uuid
from datetime import timedelta
from typing import Optional

from sqlalchemy import String, cast, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alert import Alert

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


async def find_related_alerts(
    db: AsyncSession, alert: Alert, hours: int = 24, limit: int = 50, open_only: bool = False
) -> list[Alert]:
    """
    Alerts within ``hours`` either side of ``alert`` that share a source IP or
    an affected user with it. JSON list columns are matched on their quoted
    element so "10.0.0.1" does not match "10.0.0.11".
    """
    conditions = [cast(Alert.source_ips, String).contains(f'"{ip}"') for ip in (alert.source_ips or [])]
    conditions += [cast(Alert.affected_users, String).contains(f'"{u}"') for u in (alert.affected_users or [])]
    if not conditions:
        return []
    window = timedelta(hours=hours)
    q = (
        select(Alert)
        .where(
            Alert.id != alert.id,
            Alert.created_at >= alert.created_at - window,
            Alert.created_at <= alert.created_at + window,
            or_(*conditions),
        )
        .order_by(Alert.created_at.asc())
        .limit(limit)
    )
    if open_only:
        q = q.where(Alert.status.notin_(["resolved", "false_positive"]))
    return list((await db.execute(q)).scalars())


async def create_case_from_alert(
    db: AsyncSession, alert: Alert, username: str, hours: int = 24, title: Optional[str] = None
) -> dict:
    """
    Open an investigating case for ``alert`` plus every unresolved alert that
    shares a source IP or user within ``hours``, link their events (so the
    case timeline is reconstructed) and record why they were grouped.
    The caller commits.
    """
    from app.models.case import Case, CaseAlert, CaseComment, CaseEvent

    related = await find_related_alerts(db, alert, hours=hours, open_only=True)
    group = [alert, *related]
    severity = max((a.severity for a in group), key=lambda s: SEVERITY_RANK.get(s, 0))
    entities = sorted({*(alert.source_ips or []), *(alert.affected_users or [])})
    case = Case(
        id=str(uuid.uuid4()),
        title=(title or f"Investigation: {alert.title}")[:500],
        description=(f"Opened from alert {alert.id}. Grouped {len(group)} alert(s) sharing "
                     f"{', '.join(entities) or 'no entities'} within {hours}h."),
        severity=severity,
        status="investigating",
        created_by=username,
        tags={"auto_grouped": True, "entities": entities},
    )
    db.add(case)
    await db.flush()
    event_ids: list[str] = []
    for a in group:
        db.add(CaseAlert(id=str(uuid.uuid4()), case_id=case.id, alert_id=str(a.id)))
        for eid in a.event_ids or []:
            if eid not in event_ids:
                event_ids.append(eid)
    for eid in event_ids[:500]:
        db.add(CaseEvent(id=str(uuid.uuid4()), case_id=case.id, event_id=eid, added_by=username))
    db.add(CaseComment(
        id=str(uuid.uuid4()), case_id=case.id, author=username,
        body="Alerts grouped automatically:\n" + "\n".join(
            f"- {a.created_at:%Y-%m-%d %H:%M} [{a.severity}] {a.title}" for a in group),
    ))
    await db.flush()
    return {"case_id": case.id, "linked_alert_ids": [str(a.id) for a in group],
            "linked_event_count": min(len(event_ids), 500)}
