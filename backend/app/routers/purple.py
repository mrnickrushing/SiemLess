"""Purple-team validation API: the atomic catalog, runs, and live-validated ATT&CK coverage."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.deps import get_current_user, require_human
from app.models.endpoint import Endpoint
from app.models.purple import PurpleRun
from app.services import purple
from app.services.rbac import rbac_service

router = APIRouter(prefix="/purple", tags=["purple-team"], dependencies=[Depends(get_current_user)])


def run_dict(r: PurpleRun) -> dict:
    return {"id": r.id, "endpoint_id": r.endpoint_id, "hostname": r.hostname, "test_id": r.test_id,
            "technique": r.technique, "expected_rules": r.expected_rules, "status": r.status,
            "requested_by": r.requested_by, "created_at": r.created_at.isoformat() if r.created_at else None,
            "executed_at": r.executed_at.isoformat() if r.executed_at else None,
            "resolved_at": r.resolved_at.isoformat() if r.resolved_at else None,
            "alert_ids": r.alert_ids or [], "details": r.details or {}}


@router.get("/catalog", summary="Atomic tests the agent can run")
async def catalog() -> dict:
    return purple.CATALOG


class RunIn(BaseModel):
    endpoint_id: str = Field(..., min_length=36, max_length=36)
    test_id: str = Field(..., max_length=80)


@router.post("/runs", summary="Run an atomic test on a lab endpoint and track whether it is detected")
async def start(body: RunIn, db: AsyncSession = Depends(get_db), username: str = Depends(require_human)) -> dict:
    if not await rbac_service.has_role(db, username, "admin"):
        raise HTTPException(status_code=403, detail="admin role required")
    ep = await db.get(Endpoint, body.endpoint_id)
    if ep is None or ep.revoked:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    try:
        return run_dict(await purple.start_run(db, ep, body.test_id, username))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


@router.get("/runs", summary="Recent validation runs")
async def runs(db: AsyncSession = Depends(get_db)) -> list:
    rows = (await db.execute(select(PurpleRun).order_by(PurpleRun.created_at.desc()).limit(200))).scalars()
    return [run_dict(r) for r in rows]


@router.get("/coverage", summary="Latest live result per ATT&CK technique")
async def coverage(db: AsyncSession = Depends(get_db)) -> dict:
    rows = (await db.execute(select(PurpleRun).order_by(PurpleRun.created_at.desc()).limit(2000))).scalars().all()
    return purple.coverage(list(rows))
