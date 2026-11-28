"""
SOAR engine against a real PostgreSQL database: trigger → pause for approval
→ human decision → resume, cooldown, approval expiry and side-effect-free
simulation. Skipped unless SIEMLESS_TEST_DATABASE_URL points at a migrated DB.
"""
import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio

DB_URL = os.environ.get("SIEMLESS_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL, reason="SIEMLESS_TEST_DATABASE_URL not set")

STEPS = [
    {"id": "note", "phase": "detection_analysis", "action": "set", "params": {"ip": "{{ alert.source_ip }}"}},
    {"id": "gate", "phase": "containment", "action": "approval",
     "params": {"title": "Block {{ vars.ip }}?", "timeout_minutes": 5}},
    {"id": "watch", "phase": "containment", "action": "watchlist.add",
     "params": {"type": "ip", "value": "{{ vars.ip }}", "label": "soar-test"}},
]


@pytest_asyncio.fixture
async def env(monkeypatch):
    from sqlalchemy import delete
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    import app.database as database
    from app.models.alert import Alert
    from app.models.soar import Playbook, PlaybookApproval, PlaybookRun
    from app.models.watchlist import WatchlistEntry

    engine = create_async_engine(DB_URL)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    monkeypatch.setattr(database, "AsyncSessionLocal", maker)
    ip = f"203.0.113.{uuid.uuid4().int % 250 + 1}"
    async with maker() as db:
        pb = Playbook(id=str(uuid.uuid4()), name=f"soar-test-{uuid.uuid4().hex[:8]}", trigger_type="alert_severity",
                      trigger_config={"severity": "critical", "cooldown_minutes": 60}, steps=STEPS,
                      enabled=True, mode="live", source="custom")
        alert = Alert(id=uuid.uuid4(), title="t", severity="critical", status="open", source_ips=[ip],
                      event_ids=[], hit_count=1)
        db.add_all([pb, alert])
        await db.commit()
    yield {"maker": maker, "pb": pb, "alert": alert, "ip": ip}
    async with maker() as db:
        await db.execute(delete(PlaybookApproval).where(PlaybookApproval.playbook_id == pb.id))
        await db.execute(delete(PlaybookRun).where(PlaybookRun.playbook_id == pb.id))
        await db.execute(delete(Playbook).where(Playbook.id == pb.id))
        await db.execute(delete(Alert).where(Alert.id == alert.id))
        await db.execute(delete(WatchlistEntry).where(WatchlistEntry.value == ip))
        await db.commit()
    await engine.dispose()


async def _run(maker, run_id):
    from app.models.soar import PlaybookRun
    async with maker() as db:
        return await db.get(PlaybookRun, run_id)


async def test_pause_approve_resume_and_cooldown(env):
    from sqlalchemy import select

    from app.models.soar import PlaybookApproval
    from app.models.watchlist import WatchlistEntry
    from app.services.soar.engine import engine

    run_id = await engine.start_run(env["pb"].id, str(env["alert"].id), "system")
    run = await _run(env["maker"], run_id)
    assert run.status == "waiting_approval" and run.mode == "live"
    async with env["maker"]() as db:
        appr = (await db.execute(select(PlaybookApproval).where(PlaybookApproval.run_id == run_id))).scalar_one()
        assert appr.title == f"Block {env['ip']}?"
        assert appr.plan[0]["plan"]["watchlist_add"]["value"] == env["ip"]
        await engine.decide(db, appr.id, "approve", "alice", "ok")
        # a second decision loses the compare-and-set and changes nothing
        again = await engine.decide(db, appr.id, "reject", "bob")
        assert again.status == "approved" and again.decided_by == "alice"
    run = await _run(env["maker"], run_id)
    assert run.status == "completed"
    assert [s["status"] for s in run.step_results] == ["ok", "approved", "ok"]
    async with env["maker"]() as db:
        assert (await db.execute(select(WatchlistEntry).where(WatchlistEntry.value == env["ip"]))).scalar_one()
        # cooldown: the same alert does not start the playbook again
        from app.models.alert import Alert
        alert = await db.get(Alert, env["alert"].id)
        assert await engine._in_cooldown(db, env["pb"], str(alert.id)) is True


async def test_reject_aborts_without_side_effects(env):
    from sqlalchemy import select

    from app.models.soar import PlaybookApproval
    from app.models.watchlist import WatchlistEntry
    from app.services.soar.engine import engine

    run_id = await engine.start_run(env["pb"].id, str(env["alert"].id), "system")
    async with env["maker"]() as db:
        appr = (await db.execute(select(PlaybookApproval).where(PlaybookApproval.run_id == run_id))).scalar_one()
        await engine.decide(db, appr.id, "reject", "alice")
        assert (await db.execute(select(WatchlistEntry).where(WatchlistEntry.value == env["ip"]))).first() is None
    assert (await _run(env["maker"], run_id)).status == "aborted"


async def test_expired_approval_follows_on_timeout(env):
    from sqlalchemy import update

    from app.models.soar import PlaybookApproval
    from app.services.soar.engine import engine

    run_id = await engine.start_run(env["pb"].id, str(env["alert"].id), "system")
    async with env["maker"]() as db:
        await db.execute(update(PlaybookApproval).where(PlaybookApproval.run_id == run_id)
                         .values(expires_at=datetime.now(timezone.utc) - timedelta(minutes=1)))
        await db.commit()
    assert await engine.expire_approvals() >= 1
    run = await _run(env["maker"], run_id)
    assert run.status == "aborted" and run.step_results[1]["status"] == "timed_out"


async def test_dry_run_playbook_never_writes(env):
    from sqlalchemy import select, update

    from app.models.soar import Playbook, PlaybookApproval
    from app.models.watchlist import WatchlistEntry
    from app.services.soar.engine import engine

    async with env["maker"]() as db:
        await db.execute(update(Playbook).where(Playbook.id == env["pb"].id).values(mode="dry_run"))
        await db.commit()
    run_id = await engine.start_run(env["pb"].id, str(env["alert"].id), "system", mode="live")
    async with env["maker"]() as db:
        appr = (await db.execute(select(PlaybookApproval).where(PlaybookApproval.run_id == run_id))).scalar_one()
        assert appr.mode == "dry_run"  # asking for live on a dry_run playbook is downgraded
        await engine.decide(db, appr.id, "approve", "alice")
        assert (await db.execute(select(WatchlistEntry).where(WatchlistEntry.value == env["ip"]))).first() is None
    run = await _run(env["maker"], run_id)
    assert run.status == "completed" and run.step_results[-1]["status"] == "planned"


async def test_simulate_renders_plan_without_persisting(env):
    from sqlalchemy import func, select

    from app.models.alert import Alert
    from app.models.soar import PlaybookRun
    from app.services.soar.engine import engine

    async with env["maker"]() as db:
        alert = await db.get(Alert, env["alert"].id)
        res = await engine.simulate(db, STEPS, alert)
        n = (await db.execute(select(func.count()).select_from(PlaybookRun)
                              .where(PlaybookRun.playbook_id == env["pb"].id))).scalar()
    assert res["status"] == "completed" and res["approvals"][0]["title"] == f"Block {env['ip']}?"
    assert res["calls"][0]["mode"] == "dry_run" and n == 0


def test_scopes_keep_playbooks_read_only_for_demo_and_agents():
    from app.services.scopes import scope_allows

    pid = "0b4c6a8e-1d2f-4a5b-8c9d-0e1f2a3b4c5d"
    base = "/api/v1/playbooks"
    assert scope_allows("readonly", "GET", base)
    assert scope_allows("readonly", "GET", f"{base}/runs/{pid}")
    assert scope_allows("readonly", "POST", f"{base}/{pid}/simulate")
    for method, path in (("POST", f"{base}/approvals/{pid}/approve"), ("POST", f"{base}/{pid}/mode"),
                         ("PATCH", f"{base}/{pid}"), ("POST", f"{base}/{pid}/trigger"), ("POST", base)):
        assert not scope_allows("readonly", method, path), (method, path)
        assert not scope_allows("agent", method, path), (method, path)
