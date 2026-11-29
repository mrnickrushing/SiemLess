"""
Pipe queries against a real PostgreSQL database.

Skipped unless SIEMLESS_TEST_DATABASE_URL points at a migrated SiemLess
database, e.g.

    SIEMLESS_TEST_DATABASE_URL=postgresql+asyncpg://siemless@localhost:5432/siemless pytest tests/test_query

Every query runs twice — with SQL pushdown and fully in Python — and the
results must match, which is what keeps the two engines honest.
"""
import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio

DB_URL = os.environ.get("SIEMLESS_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL, reason="SIEMLESS_TEST_DATABASE_URL not set")

T0 = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)


def make_events(tag):
    from app.models.event import SecurityEvent

    rows = []
    for i in range(9):
        rows.append(dict(log_type="okta", action="failed", source_ip="192.0.2.99", user=f"victim{i}@example.com",
                         timestamp=T0 + timedelta(minutes=i),
                         parsed_fields={"eventType": "user.session.start", "outcome": {"result": "FAILURE"}}))
    for i in range(4):
        rows.append(dict(log_type="okta", action="success", source_ip="198.51.100.10", user="Jane.Doe@example.com",
                         timestamp=T0 + timedelta(hours=1, minutes=i),
                         parsed_fields={"eventType": "user.session.start", "outcome": {"result": "SUCCESS"}}))
    for i, api in enumerate(["StopLogging", "CreateAccessKey", "DescribeInstances", "DescribeInstances"]):
        rows.append(dict(log_type="cloudtrail", action="success", source_ip=f"203.0.113.{i}", user="ops-admin",
                         timestamp=T0 + timedelta(hours=2, minutes=i), destination_port=None,
                         parsed_fields={"eventName": api, "bytes": str(100 * (i + 1))}))
    rows.append(dict(log_type="firewall", action="deny", source_ip="198.51.100.7", destination_port=22,
                     timestamp=T0 + timedelta(hours=3), message="password=hunter2 blocked"))
    return [SecurityEvent(id=uuid.uuid4(), log_source=tag, severity="low", category="test",
                          received_at=r["timestamp"], **r) for r in rows]


@pytest_asyncio.fixture
async def db():
    from sqlalchemy import delete
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    from app.models.event import SecurityEvent

    engine = create_async_engine(DB_URL)
    tag = f"pytest-{uuid.uuid4().hex[:8]}"
    async with AsyncSession(engine) as session:
        session.add_all(make_events(tag))
        await session.commit()
    async with AsyncSession(engine) as session:
        yield session, tag
    async with AsyncSession(engine) as session:
        await session.execute(delete(SecurityEvent).where(SecurityEvent.log_source == tag))
        await session.commit()
    await engine.dispose()


QUERIES = [
    "| stats count() as fails, dc(user) as users by source_ip | where users >= 5 | sort -fails",
    "| where parsed_fields.outcome.result = 'failure' | stats count() by log_type",
    "| where user in ('jane.doe@example.com', 'nobody') | stats count() as n, earliest(timestamp) as first",
    "| top 2 parsed_fields.eventName",
    "| rare 1 log_type",
    "| stats sum(parsed_fields.bytes) as b, avg(parsed_fields.bytes) as a by user",
    "| timechart span=1h count() by log_type",
    "| timechart span=30m dc(user) as users",
    "| where destination_port >= 22 | table source_ip, destination_port, message",
    "| where user contains 'VICTIM' and not source_ip = '1.1.1.1' | stats count()",
    "| where isnull(destination_port) | stats count() by log_type | sort -count | head 2",
    "| stats values(parsed_fields.eventName) as apis, latest(source_ip) as last_ip by user",
    "| sort -timestamp | head 3 | table user, log_type",
    # regression: a pushed-down head must still bound later Python stages
    "| sort -timestamp | head 2 | stats count() as n",
    "| head 4 | where log_type != 'nothing' | stats count() as n",
    # regression: `not` over a missing field must match the Python engine
    "| where not user = 'ops-admin' | stats count() by log_type",
    "| where not destination_port >= 22 | stats count() by log_type",
]


def _normalise(res):
    return res["columns"], res["rows"]


@pytest.mark.parametrize("pipeline", QUERIES)
async def test_sql_and_python_agree(db, pipeline):
    from app.services.query.runner import execute

    session, tag = db
    q = f"log_source:{tag} {pipeline}"
    pushed = await execute(session, q)
    await session.rollback()
    python = await execute(session, q, pushdown=False)
    await session.rollback()
    assert python["stats"]["compiled"] == "hybrid"
    assert _normalise(pushed) == _normalise(python), (pushed["stats"], pushed["rows"], python["rows"])


async def test_results_and_pushdown(db):
    from app.services.query.runner import execute

    session, tag = db
    res = await execute(session, f"log_source:{tag} | stats count() as fails, dc(user) as users by source_ip "
                                  f"| where users >= 5 | sort -fails")
    assert res["rows"] == [{"source_ip": "192.0.2.99", "fails": 9, "users": 9}]
    assert res["stats"]["compiled"] == "sql" and res["stats"]["scanned"] == 18
    assert res["chart"] == {"type": "bar", "x": "source_ip", "y": ["fails", "users"]}

    res = await execute(session, f"log_source:{tag} | where log_type = 'firewall' | table message")
    assert res["rows"][0]["message"] == "password=[REDACTED] blocked"


async def test_bad_filter_is_a_query_error(db):
    from app.services.query import QueryError
    from app.services.query.runner import execute

    session, _ = db
    with pytest.raises(QueryError, match="Unknown search field"):
        await execute(session, "nosuchfield:x | stats count()")


async def test_head_bounds_following_aggregation(db):
    from app.services.query.runner import execute

    session, tag = db
    res = await execute(session, f"log_source:{tag} | sort -timestamp | head 2 | stats count() as n")
    assert res["rows"] == [{"n": 2}]
