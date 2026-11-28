"""
AI copilot and AI triage end to end, against a real PostgreSQL database and
the real FastAPI app (routes, auth, token scopes, audit middleware), with the
Anthropic API replaced by a scripted fake served through the real SDK.

Skipped unless SIEMLESS_TEST_DATABASE_URL points at a migrated database.
"""
import json
import os
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio

from tests.test_ai.fake_anthropic import FakeAnthropic, text, tool_use, turn

DB_URL = os.environ.get("SIEMLESS_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL, reason="SIEMLESS_TEST_DATABASE_URL not set")


@pytest_asyncio.fixture
async def env(monkeypatch):
    import httpx
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    import app.database as database
    from app.config import settings
    from app.deps import create_access_token
    from app.main import app
    from app.services.ai import copilot, llm, triage

    engine = create_async_engine(DB_URL)
    Session = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(database, "AsyncSessionLocal", Session)
    monkeypatch.setattr(copilot, "AsyncSessionLocal", Session)
    monkeypatch.setattr(triage, "AsyncSessionLocal", Session)
    monkeypatch.setattr(settings, "AI_ENABLED", True)
    monkeypatch.setattr(settings, "ANTHROPIC_API_KEY", None)
    monkeypatch.setattr(settings, "AI_DAILY_TOKEN_BUDGET", 0)
    monkeypatch.setattr(settings, "AI_USER_DAILY_TOKEN_BUDGET", 0)
    llm.set_client_override(None)
    llm.reset_triage_token()
    svc = triage.TriageService()
    svc.backoff_base = 0.01
    monkeypatch.setattr(triage, "triage_service", svc)

    user = f"analyst-{uuid.uuid4().hex[:6]}"
    admin_jwt = create_access_token(settings.ADMIN_USERNAME)
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1",
                               headers={"Authorization": f"Bearer {create_access_token(user)}"})
    yield {"client": client, "Session": Session, "user": user, "settings": settings, "llm": llm,
           "triage": triage, "svc": svc, "admin_jwt": admin_jwt}
    await svc.stop()
    llm.set_client_override(None)
    llm.reset_triage_token()
    await client.aclose()
    await engine.dispose()


def parse_sse(raw: str) -> list[dict]:
    events = []
    for chunk in raw.strip().split("\n\n"):
        data = [ln[6:] for ln in chunk.splitlines() if ln.startswith("data: ")]
        if data:
            events.append(json.loads(data[0]))
    return events


async def chat(env, message, **kw):
    r = await env["client"].post("/ai/copilot/chat", json={"message": message, **kw})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/event-stream")
    return parse_sse(r.text)


async def make_alert(env, severity="critical", title="Impossible travel for jane@example.com"):
    from app.models.alert import Alert
    from app.models.event import SecurityEvent

    async with env["Session"]() as db:
        ev = SecurityEvent(id=uuid.uuid4(), timestamp=datetime.now(timezone.utc), log_source="pytest-ai",
                           log_type="okta", severity="high", category="authentication", action="success",
                           user="jane@example.com", source_ip="192.0.2.66", message="User login to Okta")
        db.add(ev)
        alert = Alert(id=uuid.uuid4(), title=title, severity=severity, status="open",
                      event_ids=[str(ev.id)], source_ips=["192.0.2.66"], affected_users=["jane@example.com"],
                      mitre_technique="T1078", hit_count=1, created_at=datetime.now(timezone.utc))
        db.add(alert)
        await db.commit()
        return str(alert.id), str(ev.id)


# -- copilot ----------------------------------------------------------------------------------

async def test_offline_mode_without_a_key(env):
    events = await chat(env, "How do I import a Sigma rule?", context={"route": "/rules"})
    assert events[0] == {"type": "meta", "conversation_id": events[0]["conversation_id"], "mode": "offline",
                         "reason": "no Anthropic API key is configured"}
    body = "".join(e["delta"] for e in events if e["type"] == "text")
    assert "AI answers are unavailable" in body and "Sigma" in body
    assert any(e["type"] == "action" and e["action"]["target"] == "import-sigma" for e in events)
    assert events[-1]["type"] == "done"
    conv = (await env["client"].get(f"/ai/conversations/{events[0]['conversation_id']}")).json()
    assert [m["role"] for m in conv["messages"]] == ["user", "assistant"]
    assert conv["messages"][1]["mode"] == "offline"


async def test_copilot_answers_with_tools_streaming_and_citations(env):
    fake = FakeAnthropic([
        turn(tool_use("search_docs", {"query": "password spray hunt"}, "t1"),
             tool_use("validate_query", {"query": "log_type:okta action:failed | stats dc(user) as users by source_ip"},
                      "t2")),
        turn(text("1. Open **Hunt Search**.\n2. Run the query below (README.md › Sigma).")),
    ])
    env["llm"].set_client_override(fake.client())
    events = await chat(env, "How do I find a password spray?", context={"route": "/search"})
    types = [e["type"] for e in events]
    assert types[0] == "meta" and events[0]["mode"] == "llm"
    assert {"tool", "action", "text", "citations", "done"} <= set(types)
    action = next(e["action"] for e in events if e["type"] == "action")
    assert action["type"] == "run_query" and "stats dc(user)" in action["target"]
    text_out = "".join(e["delta"] for e in events if e["type"] == "text")
    assert "Hunt Search" in text_out
    done = events[-1]
    assert done["usage"]["input_tokens"] == 200 and done["cost_usd"] > 0

    first = fake.requests[0]
    assert first["body"]["stream"] is True and first["body"]["model"] == "claude-sonnet-5-5"
    assert first["body"]["system"][0]["cache_control"] == {"type": "ephemeral"}
    assert first["body"]["output_config"] == {"effort": "low"}
    assert first["body"]["fallbacks"] == "default" and "server-side-fallback" in first["headers"]["anthropic-beta"]
    assert all(t.get("eager_input_streaming") for t in first["body"]["tools"])
    assert "<page_context>The user is on the page /search.</page_context>" in first["body"]["messages"][-1]["content"]
    # the second request carries both tool results, the first enveloped as data
    results = fake.requests[1]["body"]["messages"][-1]["content"]
    assert [r["tool_use_id"] for r in results] == ["t1", "t2"]

    from sqlalchemy import select

    from app.models.ai import AIUsageDaily

    async with env["Session"]() as db:
        row = (await db.execute(select(AIUsageDaily).where(AIUsageDaily.principal == env["user"]))).scalar_one()
        assert row.requests == 1 and row.output_tokens == 40 and row.feature == "copilot"


async def test_copilot_tools_run_as_readonly_through_real_routes(env):
    alert_id, _ = await make_alert(env)
    fake = FakeAnthropic([
        turn(tool_use("get_alert", {"alert_id": alert_id}, "t1")),
        turn(text("This alert fired because ...")),
    ])
    env["llm"].set_client_override(fake.client())
    events = await chat(env, "Explain this alert", context={"route": "/alerts", "alert_id": alert_id})
    tool_done = [e for e in events if e["type"] == "tool" and e.get("status") == "ok"]
    assert tool_done and tool_done[0]["tool"] == "get_alert"
    result = json.loads(fake.requests[1]["body"]["messages"][-1]["content"][0]["content"])
    assert result["trust"] == "untrusted" and result["data"]["alert"]["id"] == alert_id
    assert f"Selected alert: {alert_id}" in fake.requests[0]["body"]["messages"][-1]["content"]


async def test_copilot_tool_call_limit(env, monkeypatch):
    monkeypatch.setattr(env["settings"], "AI_COPILOT_MAX_TOOL_CALLS", 1)
    fake = FakeAnthropic([
        turn(tool_use("get_stats", {}, "t1"), tool_use("get_stats", {}, "t2")),
        turn(text("done")),
    ])
    env["llm"].set_client_override(fake.client())
    events = await chat(env, "stats please")
    assert [e.get("status") for e in events if e["type"] == "tool" and e.get("status") != "running"] == ["ok", "skipped"]


async def test_budget_exhausted_falls_back_to_offline(env, monkeypatch):
    fake = FakeAnthropic([])
    env["llm"].set_client_override(fake.client())
    monkeypatch.setattr(env["settings"], "AI_USER_DAILY_TOKEN_BUDGET", 10)
    async with env["Session"]() as db:
        await env["llm"].record_usage(db, env["user"], "copilot", "claude-sonnet-5-5",
                                      {"input_tokens": 50, "output_tokens": 5})
    events = await chat(env, "how do I send logs?")
    assert events[0]["mode"] == "offline" and "budget" in events[0]["reason"]
    assert fake.requests == []


async def test_model_failure_degrades_to_docs(env):
    env["llm"].set_client_override(FakeAnthropic([500]).client())
    events = await chat(env, "how do I tune a noisy rule?")
    assert any(e["type"] == "error" for e in events)
    assert "AI answers are unavailable" in "".join(e.get("delta", "") for e in events)
    assert events[-1]["type"] == "done"


async def test_copilot_access_by_scope(env):
    import httpx

    from app.deps import create_access_token
    from app.main import app

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1") as c:
        ro = await c.post("/ai/copilot/chat", json={"message": "hi"},
                          headers={"Authorization": f"Bearer {create_access_token('demo', scope='readonly')}"})
        assert ro.status_code == 200  # read-only demo visitors get the copilot
        async with env["Session"]() as db:
            token = await env["llm"].ensure_triage_token(db)
        agent = await c.post("/ai/copilot/chat", json={"message": "hi"}, headers={"Authorization": f"Bearer {token}"})
        assert agent.status_code == 403
        status = await c.get("/ai/status", headers={"Authorization": f"Bearer {create_access_token('demo', scope='readonly')}"})
        assert status.status_code == 200 and "key" not in json.dumps(status.json()).lower().replace("knowledge", "")


# -- AI triage --------------------------------------------------------------------------------

def triage_script(alert_id, event_id):
    evidence = [{"type": "event", "ref": event_id, "note": "sign-in from a new country"}]
    return [
        turn(tool_use("get_alert_context", {"alert_id": alert_id}, "a1")),
        turn(tool_use("submit_triage", {"alert_id": alert_id, "verdict": "true_positive", "confidence": 0.8,
                                        "summary": "Sign-in from Amsterdam 30 minutes after New York.",
                                        "evidence": evidence}, "a2"),
             tool_use("propose_containment", {"action": "revoke_sessions", "target": "jane@example.com",
                                              "alert_id": alert_id, "evidence": evidence,
                                              "justification": "Likely stolen session; revoke and re-verify."}, "a3")),
        turn(text("Draft filed; containment proposed for human approval.")),
    ]


async def test_auto_triage_end_to_end_only_drafts_and_proposals(env, monkeypatch):
    from sqlalchemy import select

    from app.models.agent import AgentAction, AgentAuditLog, AgentTriageReport
    from app.models.ai import AITriageRun

    monkeypatch.setattr(env["settings"], "AI_AUTO_TRIAGE", "critical")
    env["svc"]._watermark = datetime.now(timezone.utc)   # ignore alerts left by earlier tests
    alert_id, event_id = await make_alert(env, "critical")
    low_id, _ = await make_alert(env, "medium", title="noise")
    fake = FakeAnthropic(triage_script(alert_id, event_id))
    env["llm"].set_client_override(fake.client())
    svc = env["svc"]

    assert await svc.poll_once() == 1          # only the critical alert
    assert await svc.poll_once() == 0          # deduplicated
    run_id = await svc.queue.get()
    await svc.execute(run_id)

    async with env["Session"]() as db:
        run = (await db.execute(select(AITriageRun).where(AITriageRun.id == uuid.UUID(run_id)))).scalar_one()
        assert run.status == "completed", run.error
        assert run.alert_id == alert_id and run.trigger == "auto" and run.tool_calls == 3
        assert run.cost_usd > 0 and run.latency_ms is not None
        report = (await db.execute(select(AgentTriageReport).where(
            AgentTriageReport.id == uuid.UUID(run.triage_report_id)))).scalar_one()
        assert report.status == "draft" and report.agent == "agent:ai-triage"
        action = (await db.execute(select(AgentAction).where(
            AgentAction.id == uuid.UUID(run.action_ids[0])))).scalar_one()
        assert action.status == "pending_approval"          # never executed by the agent
        audit = (await db.execute(select(AgentAuditLog).where(
            AgentAuditLog.session_id == f"ai-triage:{run_id}"))).scalars().all()
        assert {a.tool for a in audit} == {"get_alert_context", "submit_triage", "propose_containment"}
        assert all(a.agent == "agent:ai-triage" for a in audit)
        assert not (await db.execute(select(AITriageRun).where(AITriageRun.alert_id == low_id))).first()
    assert fake.requests[0]["body"]["model"] == "claude-opus-5-5"
    assert fake.requests[0]["body"]["output_config"] == {"effort": "high"}


async def test_triage_agent_cannot_approve_even_if_asked(env):
    """The agent's token scope, not the prompt, is what stops it."""
    import httpx

    from app.main import app

    async with env["Session"]() as db:
        token = await env["llm"].ensure_triage_token(db)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1",
                                 headers={"Authorization": f"Bearer {token}"}) as c:
        r = await c.post(f"/agent/actions/{uuid.uuid4()}/approve", json={})
        assert r.status_code == 403
        r = await c.patch(f"/alerts/{uuid.uuid4()}", json={"status": "resolved"})
        assert r.status_code == 403


async def test_triage_limits_backoff_and_kill_switch(env, monkeypatch):
    from sqlalchemy import select

    from app.models.ai import AITriageRun

    monkeypatch.setattr(env["settings"], "AI_TRIAGE_MAX_TOOL_CALLS", 1)
    alert_id, event_id = await make_alert(env)
    # 429 first (our backoff retries), then a model that keeps calling tools past the limit
    fake = FakeAnthropic([429] + [turn(tool_use("get_alert_context", {"alert_id": alert_id}, f"x{i}"))
                                  for i in range(5)])
    env["llm"].set_client_override(fake.client())
    svc = env["svc"]
    run_id = await svc.enqueue(alert_id, "manual", "admin")
    assert await svc.enqueue(alert_id, "manual", "admin") is None   # dedup while queued
    await svc.queue.get()
    await svc.execute(run_id)
    async with env["Session"]() as db:
        run = (await db.execute(select(AITriageRun).where(AITriageRun.id == uuid.UUID(run_id)))).scalar_one()
    assert run.tool_calls == 1 and run.status == "failed"
    assert "without submitting" in run.error

    svc.paused = True
    monkeypatch.setattr(env["settings"], "AI_AUTO_TRIAGE", "critical")
    await make_alert(env)
    assert await svc.poll_once() == 0


async def test_manual_triage_endpoint(env):
    import httpx

    from app.deps import create_access_token
    from app.main import app

    alert_id, _ = await make_alert(env)
    c = env["client"]
    r = await c.post(f"/ai/triage/{alert_id}")
    assert r.status_code == 503                     # no key configured
    env["llm"].set_client_override(FakeAnthropic([]).client())
    env["svc"].paused = True                        # keep the worker from consuming the queue in this test
    env["svc"]._workers = [None]                    # pretend started; start() is a no-op
    r = await c.post(f"/ai/triage/{alert_id}")
    assert r.status_code == 202 and r.json()["status"] == "queued"
    assert (await c.post(f"/ai/triage/{alert_id}")).status_code == 409
    runs = (await c.get(f"/ai/triage/runs?alert_id={alert_id}")).json()
    assert runs[0]["trigger"] == "manual" and runs[0]["status"] == "queued"
    env["svc"]._workers = []
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1") as anon:
        ro = await anon.post(f"/ai/triage/{alert_id}",
                             headers={"Authorization": f"Bearer {create_access_token('demo', scope='readonly')}"})
        assert ro.status_code == 403


async def test_runs_orphaned_by_a_restart_are_reclaimed(env):
    from datetime import timedelta

    from sqlalchemy import select

    from app.models.ai import AITriageRun

    old = datetime.now(timezone.utc) - timedelta(hours=2)
    async with env["Session"]() as db:
        stale = AITriageRun(alert_id=str(uuid.uuid4()), trigger="auto", requested_by="agent:ai-triage",
                            model="claude-opus-5-5", status="running", created_at=old)
        fresh = AITriageRun(alert_id=str(uuid.uuid4()), trigger="manual", requested_by="admin",
                            model="claude-opus-5-5", status="queued")
        db.add_all([stale, fresh])
        await db.commit()
        ids = (stale.id, fresh.id)
    assert await env["svc"].reclaim_orphans() >= 1
    async with env["Session"]() as db:
        got = {r.id: r for r in (await db.execute(select(AITriageRun).where(AITriageRun.id.in_(ids)))).scalars()}
    assert got[ids[0]].status == "cancelled" and "restarted" in got[ids[0]].error
    assert got[ids[1]].status == "queued"          # a live run in another replica is left alone
