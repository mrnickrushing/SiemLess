"""
Daily partition maintenance for ``security_events`` (see migration 0023).

* Keeps ``EVENT_PARTITION_PREMAKE_DAYS`` of future day partitions in place so
  new events never land in the DEFAULT partition.
* Applies ``EVENT_RETENTION_DAYS``: whole expired day partitions are dropped
  (a metadata operation, no row-by-row DELETE, no table bloat), and expired
  rows that sit in DEFAULT are deleted in bounded batches.

No-op on databases where the table is not partitioned (SQLite tests, or a
deployment that has not run 0023 yet).
"""
from __future__ import annotations

import asyncio
import logging
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings

logger = logging.getLogger(__name__)

DEFAULT_DELETE_BATCH = 10_000


async def is_partitioned(db: AsyncSession) -> bool:
    if db.bind.dialect.name != "postgresql":
        return False
    kind = (await db.execute(text(
        "SELECT relkind::text FROM pg_class WHERE oid = to_regclass('public.security_events')"))).scalar()
    return kind == "p"


async def maintain(db: AsyncSession, today: date | None = None) -> dict:
    """Create upcoming partitions and drop expired ones. Returns what changed."""
    if not await is_partitioned(db):
        return {"partitioned": False}
    today = today or datetime.now(timezone.utc).date()
    created: list[str] = []
    for offset in range(-1, max(1, settings.EVENT_PARTITION_PREMAKE_DAYS) + 1):
        name = (await db.execute(text("SELECT siemless_ensure_event_partition(:d)"),
                                 {"d": today + timedelta(days=offset)})).scalar()
        if name:
            created.append(name)
    dropped = 0
    purged_default = 0
    if settings.EVENT_RETENTION_DAYS > 0:
        cutoff = today - timedelta(days=settings.EVENT_RETENTION_DAYS)
        dropped = (await db.execute(text("SELECT siemless_drop_event_partitions_before(:d)"),
                                    {"d": cutoff})).scalar() or 0
        purged_default = (await db.execute(text(
            'DELETE FROM security_events_default WHERE ctid IN ('
            ' SELECT ctid FROM security_events_default WHERE "timestamp" < :cutoff LIMIT :n)'),
            {"cutoff": datetime.combine(cutoff, datetime.min.time(), tzinfo=timezone.utc),
             "n": DEFAULT_DELETE_BATCH})).rowcount or 0
    await db.commit()
    result = {"partitioned": True, "created": created, "dropped": dropped, "purged_default_rows": purged_default}
    if created or dropped or purged_default:
        logger.info("Event partition maintenance: %s", result)
    return result


async def maintenance_loop(interval_seconds: int = 3600) -> None:
    from app.database import AsyncSessionLocal

    while True:
        try:
            async with AsyncSessionLocal() as db:
                await maintain(db)
                from app.services.ai.event_triage import purge_orphans
                await purge_orphans(db)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Event partition maintenance failed: %s", exc)
        await asyncio.sleep(interval_seconds)
