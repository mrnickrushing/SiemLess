"""
AI copilot and AI triage API.

* ``/ai/status``                         — which AI features are on (never the key)
* ``/ai/walkthroughs`` / ``/ai/docs/search`` — offline help, no model needed
* ``POST /ai/copilot/chat``              — streaming copilot answer (Server-Sent Events)
* ``/ai/conversations``                  — the caller's own copilot history
* ``POST /ai/triage/{alert_id}``         — run AI triage on demand (human sessions only)
* ``/ai/events/{event_id}/triage``       — what one event is, what to fix and how (POST runs it)
* ``/ai/triage/runs``                    — run history with tokens, cost, latency and errors
* ``POST /ai/triage-control/pause|resume`` — kill switch for auto-triage (admins)
"""
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.deps import get_current_user, get_principal, require_analyst, require_human
from app.models.ai import AIConversation, AIEventTriage, AIMessage, AITriageRun, AIUsageDaily
from app.models.alert import Alert
from app.models.event import SecurityEvent
from app.services.ai import knowledge, llm
from app.services.scopes import Principal

router = APIRouter(prefix="/ai", tags=["ai"], dependencies=[Depends(get_current_user)])


def _require_viewer(principal: Principal) -> None:
    """The copilot is for people (full or readonly sessions), not agents or log shippers."""
    if principal.scope not in ("full", "readonly") or principal.username.startswith("agent:"):
        raise HTTPException(status_code=403, detail="The copilot is available to analyst sessions only")


@router.get("/status", summary="Which AI features are enabled")
async def ai_status(db: AsyncSession = Depends(get_db), principal: Principal = Depends(get_principal)) -> dict:
    from app.services.ai.triage import triage_service

    configured = llm.ai_configured()
    used = await llm.tokens_used_today(db)
    mine = await llm.tokens_used_today(db, principal.username)
    return {
        "enabled": settings.AI_ENABLED,
        "configured": configured,                 # a key is present (the key itself is never returned)
        "copilot_mode": "llm" if configured else "offline",
        "copilot_model": settings.AI_COPILOT_MODEL,
        "triage_model": settings.AI_TRIAGE_MODEL,
        "auto_triage": triage_service.status() if configured else {"auto": "off", "paused": False},
        "budget": {
            "daily_tokens": settings.AI_DAILY_TOKEN_BUDGET, "used_today": used,
            "user_daily_tokens": settings.AI_USER_DAILY_TOKEN_BUDGET, "used_today_by_you": mine,
        },
        "knowledge_base": knowledge.kb_stats(),
    }


@router.get("/walkthroughs", summary="Guided walkthroughs")
async def walkthroughs() -> list[dict]:
    return [{"id": w["id"], "title": w["title"], "summary": w.get("summary"), "steps": len(w.get("steps") or [])}
            for w in knowledge.load_walkthroughs()]


@router.get("/walkthroughs/{walkthrough_id}", summary="One walkthrough with its steps")
async def walkthrough(walkthrough_id: str) -> dict:
    w = knowledge.get_walkthrough(walkthrough_id)
    if not w:
        raise HTTPException(status_code=404, detail="Walkthrough not found")
    return w


@router.get("/docs/search", summary="Search the SiemLess docs (no model)")
async def docs_search(q: str = Query(..., min_length=1, max_length=300), k: int = Query(5, ge=1, le=10)) -> dict:
    return {"query": q, "results": knowledge.search_docs(q, k=k), "walkthroughs": knowledge.suggest_walkthroughs(q)}


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=4000)
    conversation_id: Optional[str] = None
    context: dict[str, Any] = Field(default_factory=dict)


@router.post("/copilot/chat", summary="Ask the copilot (Server-Sent Events stream)")
async def copilot_chat(body: ChatRequest, principal: Principal = Depends(get_principal)) -> StreamingResponse:
    from app.services.ai.copilot import run_copilot

    _require_viewer(principal)
    context = {k: body.context.get(k) for k in ("route", "alert_id", "rule_id", "event_id", "case_id")
               if isinstance(body.context.get(k), str)}

    async def sse():
        async for event in run_copilot(principal.username, body.message, context, body.conversation_id):
            yield f"event: {event['type']}\ndata: {json.dumps(event, default=str)}\n\n"

    return StreamingResponse(sse(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.get("/conversations", summary="Your copilot conversations")
async def conversations(db: AsyncSession = Depends(get_db), principal: Principal = Depends(get_principal),
                        limit: int = Query(20, ge=1, le=100)) -> list[dict]:
    _require_viewer(principal)
    rows = (await db.execute(select(AIConversation).where(AIConversation.username == principal.username)
                             .order_by(AIConversation.updated_at.desc()).limit(limit))).scalars()
    return [{"id": str(c.id), "title": c.title, "updated_at": c.updated_at.isoformat()} for c in rows]


@router.get("/conversations/{conversation_id}", summary="One conversation's messages")
async def conversation(conversation_id: UUID, db: AsyncSession = Depends(get_db),
                       principal: Principal = Depends(get_principal)) -> dict:
    _require_viewer(principal)
    conv = (await db.execute(select(AIConversation).where(
        AIConversation.id == conversation_id, AIConversation.username == principal.username))).scalar_one_or_none()
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    msgs = (await db.execute(select(AIMessage).where(AIMessage.conversation_id == conv.id)
                             .order_by(AIMessage.created_at.asc()))).scalars()
    return {"id": str(conv.id), "title": conv.title, "messages": [{
        "id": str(m.id), "role": m.role, "content": m.content, "mode": m.mode, "actions": m.actions,
        "citations": m.citations, "tool_events": m.tool_events, "usage": m.usage,
        "created_at": m.created_at.isoformat()} for m in msgs]}


@router.delete("/conversations/{conversation_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_conversation(conversation_id: UUID, db: AsyncSession = Depends(get_db),
                              principal: Principal = Depends(get_principal)) -> None:
    _require_viewer(principal)
    await db.execute(delete(AIConversation).where(
        AIConversation.id == conversation_id, AIConversation.username == principal.username))
    await db.commit()


# ---------------------------------------------------------------------------
# AI triage
# ---------------------------------------------------------------------------

def _run_dict(r: AITriageRun) -> dict:
    return {
        "id": str(r.id), "alert_id": r.alert_id, "trigger": r.trigger, "requested_by": r.requested_by,
        "model": r.model, "served_model": r.served_model, "status": r.status,
        "created_at": r.created_at.isoformat() if r.created_at else None,
        "started_at": r.started_at.isoformat() if r.started_at else None,
        "finished_at": r.finished_at.isoformat() if r.finished_at else None,
        "tool_calls": r.tool_calls, "tool_log": r.tool_log, "input_tokens": r.input_tokens,
        "output_tokens": r.output_tokens, "cache_read_tokens": r.cache_read_tokens, "cost_usd": r.cost_usd,
        "latency_ms": r.latency_ms, "triage_report_id": r.triage_report_id, "action_ids": r.action_ids,
        "error": r.error,
    }


@router.post("/triage/{alert_id}", status_code=status.HTTP_202_ACCEPTED, summary="Triage an alert with AI now")
async def triage_now(alert_id: UUID, db: AsyncSession = Depends(get_db),
                     username: str = Depends(require_human)) -> dict:
    from app.services.ai.triage import triage_service

    if not llm.ai_configured():
        raise HTTPException(status_code=503, detail="AI triage needs an Anthropic API key (ANTHROPIC_API_KEY)")
    if not (await db.execute(select(Alert.id).where(Alert.id == alert_id))).first():
        raise HTTPException(status_code=404, detail="Alert not found")
    reason = await llm.budget_check(db, llm.TRIAGE_AGENT, per_user=False)
    if reason:
        raise HTTPException(status_code=429, detail=reason)
    await triage_service.start()
    run_id = await triage_service.enqueue(str(alert_id), "manual", username)
    if run_id is None:
        raise HTTPException(status_code=409, detail="This alert is already queued for AI triage")
    return {"run_id": run_id, "status": "queued"}


@router.get("/triage/runs", summary="AI triage runs")
async def triage_runs(alert_id: Optional[UUID] = Query(None), limit: int = Query(25, ge=1, le=200),
                      db: AsyncSession = Depends(get_db)) -> list[dict]:
    q = select(AITriageRun).order_by(AITriageRun.created_at.desc()).limit(limit)
    if alert_id:
        q = q.where(AITriageRun.alert_id == str(alert_id))
    return [_run_dict(r) for r in (await db.execute(q)).scalars()]


@router.get("/events/triage", summary="Events AI triage has explained, latest first")
async def event_triage_list(limit: int = Query(50, ge=1, le=200), db: AsyncSession = Depends(get_db),
                            principal: Principal = Depends(get_principal)) -> list[dict]:
    _require_viewer(principal)
    rows = (await db.execute(
        select(AIEventTriage, SecurityEvent.message, SecurityEvent.hostname)
        .join(SecurityEvent, SecurityEvent.id == AIEventTriage.event_id)
        .where(AIEventTriage.status == "done").order_by(AIEventTriage.finished_at.desc()).limit(limit))).all()
    return [{"id": str(t.event_id), "event_id": str(t.event_id), "message": message, "hostname": hostname, "verdict": t.result["verdict"],
             "urgency": t.result["urgency"], "headline": t.result["headline"], "requested_by": t.requested_by,
             "finished_at": t.finished_at.isoformat()} for t, message, hostname in rows if t.result]


async def _event_or_404(db: AsyncSession, event_id: UUID) -> SecurityEvent:
    event = (await db.execute(select(SecurityEvent).where(SecurityEvent.id == event_id))).scalar_one_or_none()
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")
    return event


@router.get("/events/{event_id}/triage", summary="What AI triage said about an event")
async def event_triage(event_id: UUID, db: AsyncSession = Depends(get_db),
                       principal: Principal = Depends(get_principal)) -> dict:
    from app.services.ai import event_triage as service

    _require_viewer(principal)
    await _event_or_404(db, event_id)
    return service.view(await service.load(db, event_id))


@router.post("/events/{event_id}/triage", status_code=status.HTTP_202_ACCEPTED,
             summary="Ask AI what an event is, what to fix and how")
async def event_triage_now(event_id: UUID, again: bool = Query(False), db: AsyncSession = Depends(get_db),
                           username: str = Depends(require_human), _: str = Depends(require_analyst)) -> dict:
    """Answers with the saved result if there is one, unless ``again`` is set. Otherwise runs in the background: poll GET."""
    from app.services.ai import event_triage as service

    event = await _event_or_404(db, event_id)
    row = await service.load(db, event_id)
    if row and row.status == "done" and not again:
        return service.view(row)
    if not llm.ai_configured():
        raise HTTPException(status_code=503, detail="AI triage is not set up on this server (ANTHROPIC_API_KEY)")
    reason = await llm.budget_check(db, username)
    if reason:
        raise HTTPException(status_code=429, detail=reason[0].upper() + reason[1:] + ".")
    await service.start(db, event, username)
    return service.view(await service.load(db, event_id))


async def _require_admin(db: AsyncSession, username: str) -> None:
    from app.services.rbac import rbac_service

    if not await rbac_service.has_role(db, username, "admin"):
        raise HTTPException(status_code=403, detail="Admin role required")


@router.post("/triage-control/{action}", summary="Kill switch: pause or resume auto-triage (admins)")
async def triage_switch(action: str, db: AsyncSession = Depends(get_db), username: str = Depends(require_human)) -> dict:
    from app.services.ai.triage import triage_service

    if action not in ("pause", "resume"):
        raise HTTPException(status_code=404, detail="Unknown action")
    await _require_admin(db, username)
    triage_service.paused = action == "pause"
    return triage_service.status()


@router.get("/usage", summary="Today's AI token usage and cost")
async def usage(db: AsyncSession = Depends(get_db)) -> dict:
    day = datetime.now(timezone.utc).date()
    rows = (await db.execute(select(
        AIUsageDaily.feature, func.sum(AIUsageDaily.requests), func.sum(AIUsageDaily.input_tokens),
        func.sum(AIUsageDaily.output_tokens), func.sum(AIUsageDaily.cost_usd),
    ).where(AIUsageDaily.day == day).group_by(AIUsageDaily.feature))).all()
    return {"day": day.isoformat(), "features": [
        {"feature": f, "requests": int(r or 0), "input_tokens": int(i or 0), "output_tokens": int(o or 0),
         "cost_usd": round(float(c or 0), 4)} for f, r, i, o, c in rows]}
