"""Group related alerts (shared source IPs or users within a time window)."""
from datetime import timedelta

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
