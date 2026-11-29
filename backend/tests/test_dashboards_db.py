"""Dashboards and scheduled searches through the API and PostgreSQL."""
import os
import uuid
from datetime import datetime, timezone

import pytest

from app.services.scheduled import with_lookback

DB_URL = os.environ.get("SIEMLESS_TEST_DATABASE_URL")
db_only = pytest.mark.skipif(not DB_URL, reason="SIEMLESS_TEST_DATABASE_URL not set")


def test_lookback_is_added_unless_the_query_sets_one():
    assert with_lookback("action:failed | stats count()", "-1h") == "action:failed earliest=-1h | stats count()"
    assert with_lookback("action:failed earliest=-7d | head 5", "-1h") == "action:failed earliest=-7d | head 5"
    assert with_lookback("*", "-24h") == "* earliest=-24h"


@pytest.fixture
async def api(monkeypatch):
    import httpx
    from sqlalchemy import delete
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    import app.database as database
    from app.config import settings
    from app.deps import create_access_token
    from app.main import app
    from app.models.alert import Alert
    from app.models.dashboard import Dashboard, ScheduledSearch
    from app.models.event import SecurityEvent

    engine = create_async_engine(DB_URL)
    Session = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(database, "AsyncSessionLocal", Session)
    monkeypatch.setattr(settings, "SMTP_HOST", None)
    tag = uuid.uuid4().hex[:8]
    async with Session() as db:
        for i in range(7):
            db.add(SecurityEvent(id=uuid.uuid4(), timestamp=datetime.now(timezone.utc), log_source=f"pytest-{tag}",
                                 log_type="ssh", severity="medium", category="authentication", action="failed",
                                 user="root", source_ip="198.51.100.9", hostname=f"dash-{tag}", message="fail"))
        await db.commit()
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1",
                               headers={"Authorization": f"Bearer {create_access_token(settings.ADMIN_USERNAME)}"})
    yield {"c": client, "tag": tag, "Session": Session}
    await client.aclose()
    async with Session() as db:
        await db.execute(delete(SecurityEvent).where(SecurityEvent.log_source == f"pytest-{tag}"))
        await db.execute(delete(Dashboard).where(Dashboard.name.like(f"%{tag}%")))
        await db.execute(delete(Alert).where(Alert.title.like(f"%{tag}%")))
        await db.execute(delete(ScheduledSearch).where(ScheduledSearch.name.like(f"%{tag}%")))
        await db.commit()
    await engine.dispose()


@db_only
async def test_dashboard_panels_validate_and_render(api):
    c, tag = api["c"], api["tag"]
    bad = await c.post("/dashboards", json={"name": f"d {tag}", "panels": [
        {"title": "broken", "query": "action:failed | stats count( by"}]})
    assert bad.status_code == 422
    d = (await c.post("/dashboards", json={"name": f"d {tag}", "panels": [
        {"title": "fails by host", "viz": "bar", "query": f"hostname:dash-{tag} | stats count() as n by hostname"},
        {"title": "total", "viz": "number", "query": f"hostname:dash-{tag} | stats count() as n"}]})).json()
    data = (await c.get(f"/dashboards/{d['id']}/data")).json()
    p1, p2 = (data[p["id"]] for p in d["panels"])
    assert p1["rows"] == [{"hostname": f"dash-{tag}", "n": 7}] and p2["rows"][0]["n"] == 7


@db_only
async def test_scheduled_search_alerts_dedupes_and_reports(api):
    c, tag = api["c"], api["tag"]
    q = f"hostname:dash-{tag} action:failed | stats count() as fails by source_ip | where fails >= 5"
    s = (await c.post("/scheduled-searches", json={"name": f"brute {tag}", "query": q, "mode": "alert",
                                                   "comparator": "gt", "threshold": 0, "severity": "high",
                                                   "mitre_technique": "T1110.001"})).json()
    r1 = (await c.post(f"/scheduled-searches/{s['id']}/run")).json()
    assert r1["triggered"] and r1["rows"] == 1
    r2 = (await c.post(f"/scheduled-searches/{s['id']}/run")).json()
    assert r2["alert_id"] == r1["alert_id"]                       # deduplicated while open
    alert = (await c.get(f"/alerts/{r1['alert_id']}")).json()
    assert alert["hit_count"] == 2 and alert["severity"] == "high"

    # "absence of data" monitoring: alert when a host goes quiet
    quiet = (await c.post("/scheduled-searches", json={"name": f"quiet {tag}", "query": f"hostname:nope-{tag}",
                                                       "comparator": "eq", "threshold": 0})).json()
    assert (await c.post(f"/scheduled-searches/{quiet['id']}/run")).json()["triggered"] is True

    rep = (await c.post("/scheduled-searches", json={"name": f"report {tag}", "query": q, "mode": "report",
                                                     "recipients": ["soc@example.com"]})).json()
    out = (await c.post(f"/scheduled-searches/{rep['id']}/run")).json()
    assert out["ok"] and out["emailed"] == [] and "SMTP" in out["note"]
    assert (await c.post("/scheduled-searches", json={"name": "x", "query": "*", "recipients": ["not-an-email"]})).status_code == 422
