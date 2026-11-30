"""Recovery of durable playbook runs: stalled leases, live runs, tenant of approvals."""
import asyncio
import uuid
from datetime import datetime, timedelta, timezone

from tests.test_soar.test_engine_postgres import DB_URL, env, pytestmark  # noqa: F401


async def _seed(env, **kw):  # noqa: F811
    from app.models.soar import PlaybookRun
    from app.services.soar.executor import RunState, normalise_steps
    now = datetime.now(timezone.utc)
    vals = dict(id=str(uuid.uuid4()), playbook_id=env["pb"].id, alert_id=str(env["alert"].id), triggered_by="system",
                started_at=now, updated_at=now, status="queued", mode="live", playbook_name=env["pb"].name,
                playbook_snapshot=normalise_steps(env["pb"].steps), state=RunState().to_dict())
    async with env["maker"]() as db:
        db.add(PlaybookRun(**{**vals, **kw}))
        await db.commit()
    return {**vals, **kw}["id"]


async def _drain(engine):
    while engine._queued_tasks:
        await asyncio.gather(*list(engine._queued_tasks), return_exceptions=True)
        await asyncio.sleep(0)


async def _get(env, run_id):  # noqa: F811
    from app.models.soar import PlaybookRun
    async with env["maker"]() as db:
        return await db.get(PlaybookRun, run_id)


async def test_sweep_recovers_queued_runs_after_startup(env):  # noqa: F811
    from app.services.soar.engine import PlaybookEngine
    engine = PlaybookEngine()
    run_id = await _seed(env)
    task = asyncio.create_task(engine.approval_loop(interval=0))
    for _ in range(100):
        await asyncio.sleep(0.05)
        if (await _get(env, run_id)).status != "queued":
            break
    task.cancel()
    await _drain(engine)
    assert (await _get(env, run_id)).status == "waiting_approval"


async def test_lost_live_run_is_failed_not_replayed(env):  # noqa: F811
    from app.services.soar.engine import PlaybookEngine
    engine = PlaybookEngine()
    run_id = await _seed(env, status="running", lease_owner="dead-worker",
                         lease_until=datetime.now(timezone.utc) - timedelta(minutes=5))
    await engine.recover_queued_runs()
    await _drain(engine)
    run = await _get(env, run_id)
    assert run.status == "failed" and "worker" in run.error_message and run.lease_owner is None


async def test_lost_dry_run_is_replayed(env):  # noqa: F811
    from app.services.soar.engine import PlaybookEngine
    engine = PlaybookEngine()
    run_id = await _seed(env, status="running", mode="dry_run", lease_owner="dead-worker",
                         lease_until=datetime.now(timezone.utc) - timedelta(minutes=5))
    await engine.recover_queued_runs()
    await _drain(engine)
    assert (await _get(env, run_id)).status in ("completed", "waiting_approval")


async def test_queued_run_executes_inside_its_tenant(env, monkeypatch):  # noqa: F811
    """Records a customer's playbook creates (cases...) must land in that customer's tenant."""
    from app.config import settings
    from app.models.alert import Alert
    from app.models.rbac import Organization
    from app.models.tenant_mixin import CURRENT
    from app.services.soar import engine as engine_module
    monkeypatch.setattr(settings, "MULTI_TENANT", True)
    org = f"t{uuid.uuid4().hex[:8]}"
    async with env["maker"]() as db:
        db.add(Organization(id=org, name=org, slug=org))
        (await db.get(Alert, env["alert"].id)).tenant_id = org
        await db.commit()
    seen = []
    real = engine_module.Executor.run

    async def spy(self, state=None):
        seen.append(CURRENT.get())
        return await real(self, state)

    monkeypatch.setattr(engine_module.Executor, "run", spy)
    engine = engine_module.PlaybookEngine()
    run_id = await _seed(env)
    await engine.recover_queued_runs()
    await _drain(engine)
    assert seen == [org] and (await _get(env, run_id)).status == "waiting_approval"
    assert CURRENT.get() is None
    async with env["maker"]() as db:
        await db.delete(await db.get(Organization, org))
        await db.commit()
