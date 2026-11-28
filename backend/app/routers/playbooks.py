"""
SOAR playbook API: the playbook library, dry-run/live mode, run history with
per-step audit records, human approval gates, simulation and validation.

Safety model
------------
* New and library playbooks start in ``dry_run``: every step is rendered and
  recorded, nothing external is called. Only an **admin human** can switch a
  playbook to ``live`` (``POST /playbooks/{id}/mode``).
* Approval decisions require a human session (``require_human``); agent and
  read-only demo tokens can view but never decide.
* Simulation is side-effect free and allowed for read-only sessions.
"""
import logging
import uuid
from datetime import datetime, timezone
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.deps import get_current_user, require_human
from app.models.alert import Alert
from app.models.soar import Playbook, PlaybookApproval, PlaybookRun
from app.services.playbook_engine import playbook_engine
from app.services.soar.executor import PHASE_LABELS, normalise_steps
from app.services.soar.engine import _log_safe

router = APIRouter(prefix="/playbooks", tags=["playbooks"], dependencies=[Depends(get_current_user)])
logger = logging.getLogger(__name__)

TRIGGERS = ("detection", "alert_severity", "alert_rule", "manual")


async def _require_admin(db: AsyncSession = Depends(get_db), username: str = Depends(require_human)) -> str:
    from app.services.rbac import rbac_service

    if not await rbac_service.has_role(db, username, "admin"):
        raise HTTPException(status_code=403, detail="Admin role required to change playbook mode")
    return username


def _validate_steps(steps: list) -> list[dict]:
    from app.services.soar.library import lint_steps

    try:
        normalised = normalise_steps(steps)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    problems = lint_steps(normalised)
    if problems:
        raise HTTPException(status_code=422, detail={"message": "playbook has problems", "problems": problems})
    return normalised


# ---------------------------------------------------------------------------
# Library, catalog, validation
# ---------------------------------------------------------------------------

@router.get("", summary="List playbooks")
async def list_playbooks(db: AsyncSession = Depends(get_db)) -> list:
    pbs = list((await db.execute(select(Playbook).order_by(Playbook.name))).scalars())
    pending = dict((await db.execute(
        select(PlaybookApproval.playbook_id, func.count()).where(PlaybookApproval.status == "pending")
        .group_by(PlaybookApproval.playbook_id))).all())
    last = {}
    for pb_id, st, started in (await db.execute(
            select(PlaybookRun.playbook_id, PlaybookRun.status, func.max(PlaybookRun.started_at))
            .group_by(PlaybookRun.playbook_id, PlaybookRun.status))).all():
        if pb_id not in last or started > last[pb_id][1]:
            last[pb_id] = (st, started)
    return [{**_pb_to_dict(p), "pending_approvals": pending.get(p.id, 0),
             "last_run_status": last.get(p.id, (None,))[0]} for p in pbs]


@router.get("/actions", summary="Response action catalog")
async def action_catalog() -> dict:
    from app.services.soar.actions import REGISTRY, load_all

    load_all()
    return {"actions": [s.describe() for _, s in sorted(REGISTRY.items())],
            "flow": ["approval", "set", "stop", "fail"], "phases": PHASE_LABELS}


class ValidateIn(BaseModel):
    steps: list = Field(..., max_length=100)


@router.post("/validate", summary="Lint a playbook definition and return its graph")
async def validate_playbook(body: ValidateIn) -> dict:
    from app.services.soar.library import graph, lint_steps

    problems = lint_steps(body.steps)
    out: dict = {"valid": not problems, "problems": problems}
    if not problems:
        out["graph"] = graph(body.steps)
    return out


# ---------------------------------------------------------------------------
# Runs and approvals (static paths before /{playbook_id})
# ---------------------------------------------------------------------------

@router.get("/runs", summary="Recent runs across all playbooks")
async def recent_runs(
    status_filter: Optional[str] = Query(None, alias="status"),
    alert_id: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
) -> list:
    q = select(PlaybookRun).order_by(PlaybookRun.started_at.desc()).limit(limit)
    if status_filter:
        q = q.where(PlaybookRun.status == status_filter)
    if alert_id:
        q = q.where(PlaybookRun.alert_id == alert_id)
    return [_run_to_dict(r, brief=True) for r in (await db.execute(q)).scalars()]


@router.get("/runs/{run_id}", summary="One run with its full per-step audit trail")
async def get_run(run_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    run = await db.get(PlaybookRun, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Run not found")
    approvals = (await db.execute(select(PlaybookApproval).where(PlaybookApproval.run_id == run_id)
                                  .order_by(PlaybookApproval.requested_at))).scalars()
    return {**_run_to_dict(run), "approvals": [_approval_to_dict(a) for a in approvals]}


@router.get("/approvals", summary="Playbook approval requests")
async def list_approvals(
    status_filter: Optional[str] = Query("pending", alias="status"),
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
) -> list:
    q = select(PlaybookApproval).order_by(PlaybookApproval.requested_at.desc()).limit(limit)
    if status_filter and status_filter != "all":
        q = q.where(PlaybookApproval.status == status_filter)
    return [_approval_to_dict(a) for a in (await db.execute(q)).scalars()]


class DecisionIn(BaseModel):
    note: Optional[str] = Field(None, max_length=5000)


@router.post("/approvals/{approval_id}/{decision}", summary="Approve or reject a paused playbook step (human only)")
async def decide_approval(
    approval_id: str,
    decision: Literal["approve", "reject"],
    body: DecisionIn = DecisionIn(),
    db: AsyncSession = Depends(get_db),
    username: str = Depends(require_human),
) -> dict:
    appr = await db.get(PlaybookApproval, approval_id)
    if appr is None:
        raise HTTPException(status_code=404, detail="Approval not found")
    result = await playbook_engine.decide(db, approval_id, decision, username, body.note)
    await db.refresh(result)
    if result.decided_by != username or result.status not in ("approved", "rejected"):
        raise HTTPException(status_code=409, detail=f"Approval is {result.status}")
    run = await db.get(PlaybookRun, result.run_id)
    if run is not None:
        await db.refresh(run)
    return {"approval": _approval_to_dict(result), "run": _run_to_dict(run) if run else None}


# ---------------------------------------------------------------------------
# CRUD
# ---------------------------------------------------------------------------

class PlaybookIn(BaseModel):
    name: str = Field(..., min_length=3, max_length=255)
    description: Optional[str] = Field(None, max_length=20000)
    trigger_type: Literal["detection", "alert_severity", "alert_rule", "manual"] = "manual"
    trigger_config: dict = Field(default_factory=dict)
    steps: list = Field(default_factory=list, max_length=100)
    enabled: bool = True
    meta: Optional[dict] = None


@router.post("", status_code=status.HTTP_201_CREATED, summary="Create a playbook (starts in dry_run)")
async def create_playbook(
    payload: PlaybookIn,
    db: AsyncSession = Depends(get_db),
    username: str = Depends(require_human),
) -> dict:
    steps = _validate_steps(payload.steps)
    if (await db.execute(select(Playbook.id).where(Playbook.name == payload.name))).first():
        raise HTTPException(status_code=409, detail="A playbook with this name exists")
    pb = Playbook(id=str(uuid.uuid4()), name=payload.name, description=payload.description,
                  trigger_type=payload.trigger_type, trigger_config=payload.trigger_config, steps=steps,
                  enabled=payload.enabled, mode="dry_run", source="custom", meta=payload.meta,
                  updated_at=datetime.now(timezone.utc), updated_by=username)
    db.add(pb)
    await db.commit()
    await db.refresh(pb)
    return _pb_to_dict(pb)


@router.get("/{playbook_id}", summary="Get playbook")
async def get_playbook(playbook_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    from app.services.soar.library import graph

    pb = await db.get(Playbook, playbook_id)
    if pb is None:
        raise HTTPException(status_code=404, detail="Playbook not found")
    out = _pb_to_dict(pb)
    try:
        out["graph"] = graph(pb.steps or [])
    except Exception:
        logger.warning("Playbook %s graph could not be built", _log_safe(pb.name), exc_info=True)
        out["graph_error"] = "graph could not be built; run POST /playbooks/validate on the steps for details"
    return out


class PlaybookPatch(BaseModel):
    name: Optional[str] = Field(None, min_length=3, max_length=255)
    description: Optional[str] = Field(None, max_length=20000)
    trigger_type: Optional[Literal["detection", "alert_severity", "alert_rule", "manual"]] = None
    trigger_config: Optional[dict] = None
    steps: Optional[list] = Field(None, max_length=100)
    enabled: Optional[bool] = None


@router.patch("/{playbook_id}", summary="Update a playbook (mode changes use /mode)")
async def update_playbook(
    playbook_id: str,
    payload: PlaybookPatch,
    db: AsyncSession = Depends(get_db),
    username: str = Depends(require_human),
) -> dict:
    pb = await db.get(Playbook, playbook_id)
    if pb is None:
        raise HTTPException(status_code=404, detail="Playbook not found")
    data = payload.model_dump(exclude_unset=True)
    if "steps" in data:
        data["steps"] = _validate_steps(data["steps"])
        if pb.mode == "live":
            # Changed logic must be reviewed again before it acts on production.
            pb.mode = "dry_run"
    for k, v in data.items():
        setattr(pb, k, v)
    pb.updated_at = datetime.now(timezone.utc)
    pb.updated_by = username
    await db.commit()
    await db.refresh(pb)
    return _pb_to_dict(pb)


class ModeIn(BaseModel):
    mode: Literal["dry_run", "live"]


@router.post("/{playbook_id}/mode", summary="Switch dry_run / live (admin only)")
async def set_mode(
    playbook_id: str,
    body: ModeIn,
    db: AsyncSession = Depends(get_db),
    username: str = Depends(_require_admin),
) -> dict:
    pb = await db.get(Playbook, playbook_id)
    if pb is None:
        raise HTTPException(status_code=404, detail="Playbook not found")
    pb.mode = body.mode
    pb.updated_at = datetime.now(timezone.utc)
    pb.updated_by = username
    await db.commit()
    await db.refresh(pb)
    logger.warning("Playbook %s switched to %s by %s", _log_safe(pb.name), _log_safe(str(pb.mode)),
                   _log_safe(username))
    return _pb_to_dict(pb)


@router.delete("/{playbook_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_playbook(
    playbook_id: str,
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(require_human),
) -> None:
    pb = await db.get(Playbook, playbook_id)
    if pb is None:
        raise HTTPException(status_code=404, detail="Playbook not found")
    if pb.source == "builtin":
        raise HTTPException(status_code=409, detail="Library playbooks are disabled, not deleted (they re-sync on restart)")
    await db.delete(pb)
    await db.commit()


@router.get("/{playbook_id}/runs", summary="Get playbook run history")
async def get_runs(
    playbook_id: str,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
) -> dict:
    total = (await db.execute(select(func.count()).select_from(PlaybookRun)
                              .where(PlaybookRun.playbook_id == playbook_id))).scalar() or 0
    runs = (await db.execute(
        select(PlaybookRun).where(PlaybookRun.playbook_id == playbook_id)
        .order_by(PlaybookRun.started_at.desc()).offset((page - 1) * page_size).limit(page_size)
    )).scalars().all()
    return {"total": total, "items": [_run_to_dict(r) for r in runs]}


class SimulateIn(BaseModel):
    alert_id: Optional[str] = None
    steps: Optional[list] = Field(None, max_length=100, description="simulate unsaved edits instead of the stored steps")


@router.post("/{playbook_id}/simulate", summary="Dry-run the playbook against an alert (no side effects)")
async def simulate_playbook(playbook_id: str, body: SimulateIn, db: AsyncSession = Depends(get_db)) -> dict:
    pb = await db.get(Playbook, playbook_id)
    if pb is None:
        raise HTTPException(status_code=404, detail="Playbook not found")
    steps = _validate_steps(body.steps) if body.steps is not None else (pb.steps or [])
    alert = None
    if body.alert_id:
        try:
            alert = await db.get(Alert, uuid.UUID(body.alert_id))
        except ValueError:
            raise HTTPException(status_code=400, detail="alert_id must be a UUID")
        if alert is None:
            raise HTTPException(status_code=404, detail="Alert not found")
    meta = pb.meta or {}
    return await playbook_engine.simulate(db, steps, alert, playbook={"id": pb.id, "name": pb.name, **meta},
                                          vars_=meta.get("vars"))


class TriggerIn(BaseModel):
    alert_id: Optional[str] = None


@router.post("/{playbook_id}/trigger", status_code=status.HTTP_202_ACCEPTED, summary="Run the playbook now")
async def trigger_playbook(
    playbook_id: str,
    payload: TriggerIn = TriggerIn(),
    db: AsyncSession = Depends(get_db),
    username: str = Depends(require_human),
) -> dict:
    try:
        run_id = await playbook_engine.trigger_manual(db, playbook_id, payload.alert_id, username)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    pb = await db.get(Playbook, playbook_id)
    return {"run_id": run_id, "status": "triggered", "mode": pb.mode if pb else None}


# ---------------------------------------------------------------------------

def _pb_to_dict(pb: Playbook) -> dict:
    meta = pb.meta or {}
    steps = pb.steps or []
    phases = meta.get("phases") or list(dict.fromkeys(s.get("phase") for s in steps if s.get("phase")))
    return {
        "id": pb.id, "playbook_uid": pb.playbook_uid, "name": pb.name, "description": pb.description,
        "trigger_type": pb.trigger_type, "trigger_on": pb.trigger_type, "trigger_config": pb.trigger_config,
        "steps": steps, "enabled": pb.enabled, "mode": pb.mode, "source": pb.source,
        "severity": meta.get("severity"), "owner": meta.get("owner"), "attack": meta.get("attack") or [],
        "phases": phases, "version": meta.get("version"), "references": meta.get("references") or [],
        "vars": meta.get("vars") or {},
        "approval_steps": sum(1 for s in steps if s.get("action") == "approval"),
        "run_count": pb.run_count,
        "created_at": pb.created_at.isoformat() if pb.created_at else None,
        "updated_at": (pb.updated_at or pb.created_at).isoformat() if (pb.updated_at or pb.created_at) else None,
        "updated_by": pb.updated_by,
        "last_triggered_at": pb.last_triggered_at.isoformat() if pb.last_triggered_at else None,
        "last_run_at": pb.last_triggered_at.isoformat() if pb.last_triggered_at else None,
    }


def _run_to_dict(r: PlaybookRun, brief: bool = False) -> dict:
    records = r.step_results or []
    out = {
        "id": r.id, "playbook_id": r.playbook_id, "playbook_name": r.playbook_name, "alert_id": r.alert_id,
        "triggered_by": r.triggered_by, "mode": r.mode, "status": r.status,
        "started_at": r.started_at.isoformat() if r.started_at else None,
        "finished_at": r.finished_at.isoformat() if r.finished_at else None,
        "error_message": r.error_message, "error": r.error_message,
        "steps_total": len(r.playbook_snapshot or []),
        "steps_done": sum(1 for s in records if s.get("status") in ("ok", "planned", "approved")),
        "waiting": (r.state or {}).get("waiting"),
    }
    if not brief:
        out["step_results"] = records
        out["calls"] = (r.state or {}).get("calls") or []
        out["vars"] = (r.state or {}).get("vars") or {}
    return out


def _approval_to_dict(a: PlaybookApproval) -> dict:
    return {
        "id": a.id, "run_id": a.run_id, "playbook_id": a.playbook_id, "playbook_name": a.playbook_name,
        "step_id": a.step_id, "alert_id": a.alert_id, "mode": a.mode, "title": a.title, "summary": a.summary,
        "plan": a.plan or [], "status": a.status,
        "requested_at": a.requested_at.isoformat() if a.requested_at else None,
        "expires_at": a.expires_at.isoformat() if a.expires_at else None,
        "decided_by": a.decided_by, "decided_at": a.decided_at.isoformat() if a.decided_at else None,
        "decision_note": a.decision_note,
    }
