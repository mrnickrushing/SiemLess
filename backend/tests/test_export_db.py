"""GET /events/export and /events/{id}/ocsf through the real app and PostgreSQL."""
import json
import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest

DB_URL = os.environ.get("SIEMLESS_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL, reason="SIEMLESS_TEST_DATABASE_URL not set")


@pytest.fixture
async def env(monkeypatch):
    import httpx
    from sqlalchemy import delete
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    import app.database as database
    from app.config import settings
    from app.deps import create_access_token
    from app.main import app
    from app.models.event import SecurityEvent

    engine = create_async_engine(DB_URL)
    Session = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(database, "AsyncSessionLocal", Session)
    marker = f"pytest-export-{uuid.uuid4().hex[:8]}"
    base = datetime(2026, 11, 20, 12, tzinfo=timezone.utc)
    async with Session() as db:
        for i in range(2500):
            db.add(SecurityEvent(id=uuid.uuid4(), timestamp=base - timedelta(seconds=i), log_source=marker,
                                 log_type="syslog", severity="high" if i % 2 else "low",
                                 category="authentication", action="failed", user=f"u{i % 7}",
                                 source_ip="203.0.113.9", message=f"failed login {i}"))
        await db.commit()
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1",
                               headers={"Authorization": f"Bearer {create_access_token(settings.ADMIN_USERNAME)}"})
    yield {"client": client, "marker": marker, "base": base, "Session": Session}
    await client.aclose()
    async with Session() as db:
        await db.execute(delete(SecurityEvent).where(SecurityEvent.log_source == marker))
        await db.commit()
    await engine.dispose()


def _window(env):
    return {"start_time": (env["base"] - timedelta(hours=1)).isoformat(), "end_time": env["base"].isoformat()}


async def test_ocsf_export_pages_through_every_event_without_duplicates(env):
    r = await env["client"].get("/events/export", params={**_window(env), "format": "ocsf", "limit": 100000})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/x-ndjson")
    rows = [json.loads(line) for line in r.text.splitlines()]
    mine = [o for o in rows if o["metadata"]["log_provider"] == env["marker"]]
    assert len(mine) == 2500                                         # > one 1000-row page
    assert len({o["metadata"]["uid"] for o in mine}) == 2500          # keyset paging, no repeats
    assert all(o["class_uid"] == 3002 and o["status_id"] == 2 for o in mine)
    times = [o["time"] for o in mine]
    assert times == sorted(times, reverse=True)


async def test_export_filters_limit_and_formats(env):
    p = {**_window(env), "severity": "high", "limit": 300}
    native = (await env["client"].get("/events/export", params={**p, "format": "native"})).text.splitlines()
    assert len(native) == 300 and all(json.loads(x)["severity"] == "high" for x in native)
    ecs = json.loads((await env["client"].get("/events/export", params={**p, "format": "ecs", "limit": 1})).text)
    assert ecs["source.ip"] == "203.0.113.9"
    bad = await env["client"].get("/events/export", params={"format": "csv"})
    assert bad.status_code == 422


async def test_single_event_ocsf(env):
    first = json.loads((await env["client"].get(
        "/events/export", params={**_window(env), "format": "native", "limit": 1})).text)
    o = (await env["client"].get(f"/events/{first['id']}/ocsf")).json()
    assert o["metadata"]["uid"] == first["id"] and o["class_name"] == "Authentication"
    assert (await env["client"].get(f"/events/{uuid.uuid4()}/ocsf")).status_code == 404
