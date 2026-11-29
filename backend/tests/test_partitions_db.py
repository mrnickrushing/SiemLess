"""security_events day partitions (migration 0023) against a real PostgreSQL.

Uses dates in 2001 so it never touches partitions other tests write to.
"""
import os
import uuid
from datetime import date, datetime, timezone

import pytest

DB_URL = os.environ.get("SIEMLESS_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL, reason="SIEMLESS_TEST_DATABASE_URL not set")


async def test_partitions_are_created_ahead_rows_move_out_of_default_and_expired_days_drop(monkeypatch):
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    from app.config import settings
    from app.models.event import SecurityEvent
    from app.services import partitions

    engine = create_async_engine(DB_URL)
    Session = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    marker = f"pytest-partitions-{uuid.uuid4().hex[:8]}"
    try:
        async with Session() as db:
            assert await partitions.is_partitioned(db)
            # An event for a day with no partition yet lands in DEFAULT...
            ev = SecurityEvent(id=uuid.uuid4(), timestamp=datetime(2001, 1, 9, 12, tzinfo=timezone.utc),
                               log_source=marker, log_type="syslog", severity="info", category="system",
                               message="old import")
            db.add(ev)
            await db.commit()
            where = (await db.execute(text(
                "SELECT tableoid::regclass::text FROM security_events WHERE id = :id"), {"id": ev.id})).scalar()
            assert where == "security_events_default"

            # An old day partition that retention should remove.
            await db.execute(text("SELECT siemless_ensure_event_partition('2001-01-01')"))
            # ...and moves into its own partition once maintenance creates that day.
            monkeypatch.setattr(settings, "EVENT_PARTITION_PREMAKE_DAYS", 7)
            monkeypatch.setattr(settings, "EVENT_RETENTION_DAYS", 3)
            result = await partitions.maintain(db, today=date(2001, 1, 5))
            assert "security_events_p20010109" in result["created"]
            where = (await db.execute(text(
                "SELECT tableoid::regclass::text FROM security_events WHERE id = :id"), {"id": ev.id})).scalar()
            assert where == "security_events_p20010109"
            # Days before today - retention (2001-01-02) are dropped whole.
            assert result["dropped"] >= 1
            names = set((await db.execute(text(
                "SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid "
                "WHERE i.inhparent = 'security_events'::regclass"))).scalars())
            assert "security_events_p20010101" not in names
            assert "security_events_p20010104" in names

            # Idempotent: a second run creates nothing new.
            again = await partitions.maintain(db, today=date(2001, 1, 5))
            assert again["created"] == []
    finally:
        async with Session() as db:
            await db.execute(text("SELECT siemless_drop_event_partitions_before('2001-02-01')"))
            await db.execute(text("DELETE FROM security_events WHERE log_source = :m"), {"m": marker})
            await db.commit()
        await engine.dispose()
