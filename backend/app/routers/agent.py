"""
AI triage agent API.

The agent (see ``mcp-server/``) authenticates with an ``agent``-scoped API
token. It can read alert context, file a draft triage summary with its
evidence, and *propose* containment. Approval endpoints require a human
analyst session (``require_human``); every request an agent token makes is
written to ``agent_audit_log`` by middleware in ``app.main``.
"""
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal, Optional
from uuid import UUID

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.deps import get_current_user, get_principal, require_analyst, require_human, require_human_viewer
from app.models.agent import AgentAction, AgentAuditLog, AgentTriageReport
from app.models.alert import Alert
from app.models.event import SecurityEvent
from app.services import push
from app.services.scopes import Principal

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/agent", tags=["agent"], dependencies=[Depends(get_current_user)])

CONTAINMENT_ACTIONS = ("block_ip", "disable_user", "isolate_host", "revoke_sessions")


class Evidence(BaseModel):
    type: Literal["event", "alert", "enrichment", "asset", "rule", "note"]
    ref: str = Field(..., max_length=500, description="event/alert id, indicator, hostname…")
    note: Optional[str] = Field(None, max_length=2000)


class TriageIn(BaseModel):
    alert_id: UUID
    summary: str = Field(..., min_length=20, max_length=20000)
    verdict: Literal["true_positive", "false_positive", "benign", "needs_review"]
    confidence: float = Field(..., ge=0.0, le=1.0)
    evidence: list[Evidence] = Field(..., min_length=1, max_length=100)
    recommended_actions: Optional[list[str]] = Field(None, max_length=20)


class ActionIn(BaseModel):
    action: Literal["block_ip", "disable_user", "isolate_host", "revoke_sessions"]
    target: str = Field(..., min_length=1, max_length=500)
    alert_id: Optional[UUID] = None
    justification: str = Field(..., min_length=20, max_length=5000)
    evidence: list[Evidence] = Field(..., min_length=1, max_length=100)


class DecisionIn(BaseModel):
    note: Optional[str] = Field(None, max_length=5000)


def _triage_dict(t: AgentTriageReport) -> dict:
    return {
        "id": str(t.id), "created_at": t.created_at.isoformat() if t.created_at else None,
        "alert_id": t.alert_id, "agent": t.agent, "summary": t.summary, "verdict": t.verdict,
        "confidence": t.confidence, "evidence": t.evidence, "recommended_actions": t.recommended_actions,
        "status": t.status, "reviewed_by": t.reviewed_by,
        "reviewed_at": t.reviewed_at.isoformat() if t.reviewed_at else None,
    }


def _action_dict(a: AgentAction) -> dict:
    return {
        "id": str(a.id), "created_at": a.created_at.isoformat() if a.created_at else None,
        "action": a.action, "target": a.target, "alert_id": a.alert_id,
        "justification": a.justification, "evidence": a.evidence, "requested_by": a.requested_by,
        "status": a.status, "decided_by": a.decided_by,
        "decided_at": a.decided_at.isoformat() if a.decided_at else None,
        "decision_note": a.decision_note,
        "expires_at": a.expires_at.isoformat() if a.expires_at else None,
        "result": a.result,
    }


async def _get_alert(db: AsyncSession, alert_id) -> Alert:
    alert = (await db.execute(select(Alert).where(Alert.id == alert_id))).scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


def _expire_if_stale(a: AgentAction) -> bool:
    if a.status == "pending_approval" and a.expires_at and a.expires_at < datetime.now(timezone.utc):
        a.status = "expired"
        return True
    return False


# ---------------------------------------------------------------------------
# Context for the agent
# ---------------------------------------------------------------------------

@router.get("/alerts/{alert_id}/context", summary="Alert with its events, related alerts and prior triage")
async def alert_context(
    alert_id: UUID,
    event_limit: int = Query(25, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
) -> dict:
    alert = await _get_alert(db, alert_id)
    ids = [i for i in (alert.event_ids or [])][:event_limit]
    events = []
    if ids:
        rows = (await db.execute(select(SecurityEvent).where(SecurityEvent.id.in_(ids)))).scalars()
        for e in sorted(rows, key=lambda x: x.timestamp):
            events.append({
                "id": str(e.id), "timestamp": e.timestamp.isoformat(), "log_type": e.log_type,
                "severity": e.severity, "category": e.category, "action": e.action,
                "source_ip": e.source_ip, "destination_ip": e.destination_ip, "user": e.user,
                "hostname": e.hostname, "country": e.country, "message": (e.message or "")[:1000],
                "tags": e.tags,
            })
    from app.services.alert_grouping import find_related_alerts

    related = [{"id": str(a.id), "title": a.title, "severity": a.severity, "status": a.status,
                "created_at": a.created_at.isoformat(), "mitre_technique": a.mitre_technique}
               for a in await find_related_alerts(db, alert, hours=24 * 7, limit=20)]
    prior = (await db.execute(
        select(AgentTriageReport).where(AgentTriageReport.alert_id == str(alert.id))
        .order_by(AgentTriageReport.created_at.desc()).limit(5)
    )).scalars()
    return {
        "alert": {
            "id": str(alert.id), "title": alert.title, "description": alert.description,
            "severity": alert.severity, "status": alert.status, "created_at": alert.created_at.isoformat(),
            "rule_id": str(alert.rule_id) if alert.rule_id else None, "hit_count": alert.hit_count,
            "risk_score": alert.risk_score, "source_ips": alert.source_ips,
            "affected_users": alert.affected_users, "mitre_tactic": alert.mitre_tactic,
            "mitre_technique": alert.mitre_technique, "notes": alert.notes,
        },
        "events": events,
        "events_total": len(alert.event_ids or []),
        "related_alerts": related,
        "prior_triage": [_triage_dict(t) for t in prior],
    }


# ---------------------------------------------------------------------------
# Triage drafts
# ---------------------------------------------------------------------------

@router.post("/triage", status_code=status.HTTP_201_CREATED, summary="File a draft triage summary")
async def create_triage(
    body: TriageIn,
    db: AsyncSession = Depends(get_db),
    principal: Principal = Depends(get_principal),
) -> dict:
    """Stored as a draft. Nothing about the alert changes until a human accepts it."""
    await _get_alert(db, body.alert_id)
    report = AgentTriageReport(
        id=uuid.uuid4(), alert_id=str(body.alert_id), agent=principal.username,
        summary=body.summary, verdict=body.verdict, confidence=body.confidence,
        evidence=[e.model_dump() for e in body.evidence],
        recommended_actions=body.recommended_actions, status="draft",
    )
    db.add(report)
    await db.commit()
    await db.refresh(report)
    return _triage_dict(report)


@router.get("/triage", summary="List triage drafts")
async def list_triage(
    alert_id: Optional[UUID] = Query(None),
    status_filter: Optional[str] = Query(None, alias="status"),
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    q = select(AgentTriageReport).order_by(AgentTriageReport.created_at.desc()).limit(limit)
    if alert_id:
        q = q.where(AgentTriageReport.alert_id == str(alert_id))
    if status_filter:
        q = q.where(AgentTriageReport.status == status_filter)
    return [_triage_dict(t) for t in (await db.execute(q)).scalars()]


@router.post("/triage/{report_id}/{decision}", summary="Accept or discard a triage draft (human only)")
async def decide_triage(
    report_id: UUID,
    decision: Literal["accept", "discard"],
    body: DecisionIn = DecisionIn(),
    db: AsyncSession = Depends(get_db),
    username: str = Depends(require_human),
    _analyst: str = Depends(require_analyst),
) -> dict:
    reviewed_at = datetime.now(timezone.utc)
    claimed = (await db.execute(
        update(AgentTriageReport)
        .where(AgentTriageReport.id == report_id, AgentTriageReport.status == "draft")
        .values(status="accepted" if decision == "accept" else "discarded",
                reviewed_by=username, reviewed_at=reviewed_at)
        .returning(AgentTriageReport.id)
    )).first()
    report = (await db.execute(
        select(AgentTriageReport).where(AgentTriageReport.id == report_id))).scalar_one_or_none()
    if not report:
        raise HTTPException(status_code=404, detail="Triage report not found")
    if claimed is None:
        raise HTTPException(status_code=409, detail=f"Report already {report.status}")
    if decision == "accept":
        alert = await _get_alert(db, report.alert_id)
        stamp = report.reviewed_at.strftime("%Y-%m-%d %H:%M UTC")
        note = (f"[AI triage by {report.agent}, accepted by {username} {stamp}] "
                f"verdict={report.verdict} confidence={report.confidence:.2f}\n{report.summary}")
        if body.note:
            note += f"\nReviewer note: {body.note}"
        alert.notes = f"{alert.notes}\n\n{note}" if alert.notes else note
        db.add(alert)
    db.add(report)
    await db.commit()
    return _triage_dict(report)


# ---------------------------------------------------------------------------
# Containment proposals — human approval required
# ---------------------------------------------------------------------------

@router.post("/actions", status_code=status.HTTP_201_CREATED, summary="Propose a containment action")
async def propose_action(
    body: ActionIn,
    db: AsyncSession = Depends(get_db),
    principal: Principal = Depends(get_principal),
) -> dict:
    """Never executes anything. Creates a pending proposal a human must approve."""
    if body.alert_id:
        await _get_alert(db, body.alert_id)
    duplicate = (await db.execute(select(AgentAction).where(
        AgentAction.action == body.action, AgentAction.target == body.target,
        AgentAction.status == "pending_approval"))).scalars().first()
    if duplicate and not _expire_if_stale(duplicate):
        return {**_action_dict(duplicate), "duplicate": True}
    action = AgentAction(
        id=uuid.uuid4(), action=body.action, target=body.target,
        alert_id=str(body.alert_id) if body.alert_id else None,
        justification=body.justification, evidence=[e.model_dump() for e in body.evidence],
        requested_by=principal.username, status="pending_approval",
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=settings.AGENT_ACTION_TTL_MINUTES),
    )
    db.add(action)
    await db.flush()
    push.enqueue_action(db, action)
    await db.commit()
    await db.refresh(action)
    logger.warning("Containment proposed by %s: %s %s (awaiting approval)",
                   principal.username, body.action, body.target)
    return _action_dict(action)


@router.get("/actions", summary="List containment proposals")
async def list_actions(
    status_filter: Optional[str] = Query(None, alias="status"),
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    q = select(AgentAction).order_by(AgentAction.created_at.desc()).limit(limit)
    if status_filter:
        q = q.where(AgentAction.status == status_filter)
    rows = list((await db.execute(q)).scalars())
    if any(_expire_if_stale(a) for a in rows):
        await db.commit()
    return [_action_dict(a) for a in rows]


@router.get("/actions/{action_id}", summary="Get a containment proposal")
async def get_action(action_id: UUID, db: AsyncSession = Depends(get_db)) -> dict:
    a = (await db.execute(select(AgentAction).where(AgentAction.id == action_id))).scalar_one_or_none()
    if not a:
        raise HTTPException(status_code=404, detail="Action not found")
    if _expire_if_stale(a):
        await db.commit()
    return _action_dict(a)


async def _execute(db: AsyncSession, a: AgentAction, approver: str) -> dict:
    """
    Record the containment in SiemLess (watchlist, so future events are
    tagged) and hand it to external automation via CONTAINMENT_WEBHOOK_URL.
    SiemLess itself has no firewall or IdP credentials.
    """
    from app.models.watchlist import WatchlistEntry

    entry_type = {"block_ip": "ip", "disable_user": "user", "revoke_sessions": "user",
                  "isolate_host": "host"}[a.action]
    result: dict = {"watchlist": None, "webhook": None}
    existing = (await db.execute(select(WatchlistEntry).where(
        WatchlistEntry.entry_type == entry_type, WatchlistEntry.value == a.target))).scalar_one_or_none()
    if existing is None:
        entry = WatchlistEntry(
            id=uuid.uuid4(), entry_type=entry_type, value=a.target,
            label=f"{a.action} approved by {approver} (agent proposal {a.id})"[:255],
            tags=["containment", a.action],
        )
        db.add(entry)
        await db.flush()
        result["watchlist"] = str(entry.id)
    else:
        result["watchlist"] = str(existing.id)

    if settings.CONTAINMENT_WEBHOOK_URL:
        payload = {"action": a.action, "target": a.target, "alert_id": a.alert_id,
                   "proposal_id": str(a.id), "requested_by": a.requested_by, "approved_by": approver,
                   "justification": a.justification}
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.post(settings.CONTAINMENT_WEBHOOK_URL, json=payload)
            result["webhook"] = {"status_code": resp.status_code}
            if resp.status_code >= 400:
                raise RuntimeError(f"containment webhook returned {resp.status_code}")
        except Exception as exc:
            result["webhook"] = {"error": str(exc)[:500]}
            raise
    return result


@router.post("/actions/{action_id}/{decision}", summary="Approve or reject a proposal (human only)")
async def decide_action(
    action_id: UUID,
    decision: Literal["approve", "reject"],
    body: DecisionIn = DecisionIn(),
    db: AsyncSession = Depends(get_db),
    username: str = Depends(require_human),
    _analyst: str = Depends(require_analyst),
) -> dict:
    now = datetime.now(timezone.utc)
    # Atomically claim the proposal (compare-and-set on status) and commit the
    # claim BEFORE any side effect, so two concurrent decisions cannot both
    # see pending_approval: the loser gets 409 and nothing runs twice.
    claimed = (await db.execute(
        update(AgentAction)
        .where(
            AgentAction.id == action_id,
            AgentAction.status == "pending_approval",
            or_(AgentAction.expires_at.is_(None), AgentAction.expires_at > now),
        )
        .values(status="rejected" if decision == "reject" else "approved",
                decided_by=username, decided_at=now, decision_note=body.note)
        .returning(AgentAction.id)
    )).first()
    await db.commit()
    a = (await db.execute(select(AgentAction).where(AgentAction.id == action_id))).scalar_one_or_none()
    if not a:
        raise HTTPException(status_code=404, detail="Action not found")
    if claimed is None:
        if _expire_if_stale(a):
            await db.commit()
        raise HTTPException(status_code=409, detail=f"Action is {a.status}, not pending approval")
    if decision == "approve":
        try:
            a.result = await _execute(db, a, username)
            a.status = "executed"
        except Exception as exc:
            logger.error("Containment %s failed: %s", a.id, exc)
            await db.rollback()
            a = (await db.execute(select(AgentAction).where(AgentAction.id == action_id))).scalar_one()
            a.status = "failed"
            a.result = {"error": str(exc)[:500]}
        db.add(a)
        await db.commit()
        await db.refresh(a)
    logger.warning("Containment %s %s by %s: %s %s", a.id, a.status, username, a.action, a.target)
    return _action_dict(a)


# ---------------------------------------------------------------------------
# Audit log (human only)
# ---------------------------------------------------------------------------

@router.get("/audit", summary="Every request made with an agent token")
async def audit_log(
    agent: Optional[str] = Query(None),
    denied_only: bool = Query(False),
    limit: int = Query(100, ge=1, le=1000),
    db: AsyncSession = Depends(get_db),
    _human: str = Depends(require_human_viewer),
) -> list[dict]:
    q = select(AgentAuditLog).order_by(AgentAuditLog.created_at.desc()).limit(limit)
    if agent:
        q = q.where(AgentAuditLog.agent == agent)
    if denied_only:
        q = q.where(AgentAuditLog.allowed == False)  # noqa: E712
    return [{
        "id": str(r.id), "created_at": r.created_at.isoformat() if r.created_at else None,
        "agent": r.agent, "tool": r.tool, "session_id": r.session_id, "method": r.method,
        "path": r.path, "query": r.query, "status_code": r.status_code, "allowed": r.allowed,
        "duration_ms": r.duration_ms, "client_ip": r.client_ip,
    } for r in (await db.execute(q)).scalars()]
