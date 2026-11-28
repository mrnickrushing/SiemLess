"""user.signin_history against a real database: the alert's own events are not part of the baseline."""
import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.services.soar.actions import ActionContext, get_action, validate_params

DB_URL = os.environ.get("SIEMLESS_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL, reason="SIEMLESS_TEST_DATABASE_URL not set")


async def test_triggering_login_is_excluded_from_the_baseline():
    from sqlalchemy import delete
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    from app.models.event import SecurityEvent

    engine = create_async_engine(DB_URL)
    Session = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    user = f"baseline-{uuid.uuid4().hex[:8]}@example.com"
    now = datetime.now(timezone.utc)
    old = SecurityEvent(id=uuid.uuid4(), timestamp=now - timedelta(days=3), log_source="pytest-soar",
                        log_type="cloudtrail", severity="info", category="authentication", action="success",
                        user=user, source_ip="192.0.2.10", country="United States", message="ConsoleLogin")
    trigger = SecurityEvent(id=uuid.uuid4(), timestamp=now, log_source="pytest-soar", log_type="cloudtrail",
                            severity="high", category="authentication", action="success", user=user,
                            source_ip="203.0.113.99", country="Romania", message="ConsoleLogin")
    try:
        async with Session() as db:
            db.add_all([old, trigger])
            await db.commit()
            spec = get_action("user.signin_history")
            ctx = ActionContext(alert={"id": "a"}, run_id="r", db=db)
            everything = await spec.run(ctx, validate_params(spec, {"user": user, "days": 30}))
            assert "203.0.113.99" in everything["known_ips"]
            baseline = await spec.run(ctx, validate_params(
                spec, {"user": user, "days": 30, "exclude_event_ids": [str(trigger.id), "not-a-uuid"]}))
            assert baseline["known_ips"] == ["192.0.2.10"]
            assert baseline["countries"] == ["United States"]
            assert baseline["successes"] == 1
    finally:
        async with Session() as db:
            await db.execute(delete(SecurityEvent).where(SecurityEvent.user == user))
            await db.commit()
        await engine.dispose()
