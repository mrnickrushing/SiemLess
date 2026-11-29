"""Custom dashboards (pipe-query panels) and scheduled searches (alerts and emailed reports)."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.deps import get_current_user
from app.models.dashboard import Dashboard, ScheduledSearch
from app.services import scheduled

router = APIRouter(tags=["dashboards"], dependencies=[Depends(get_current_user)])

MAX_PANELS = 12


def _check_query(q: str) -> str:
    from app.services.query.parser import parse_query

    try:
        parse_query(q)
    except Exception as exc:
        raise ValueError(f"query does not parse: {exc}") from None
    return q


class Panel(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:8], max_length=40)
    title: str = Field(..., min_length=1, max_length=120)
    query: str = Field(..., min_length=1, max_length=2000)
    viz: Literal["table", "bar", "line", "number", "pie"] = "table"
    width: int = Field(1, ge=1, le=3)
    lookback: str = Field("-24h", pattern=r"^-\d{1,4}[mhdw]$")

    _q = field_validator("query")(lambda cls, v: _check_query(v))


class DashboardIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    description: Optional[str] = Field(None, max_length=2000)
    shared: bool = True
    panels: list[Panel] = Field(default_factory=list, max_length=MAX_PANELS)


def _dash(d: Dashboard) -> dict:
    return {"id": d.id, "name": d.name, "description": d.description, "owner": d.owner, "shared": d.shared,
            "panels": d.panels or [], "updated_at": (d.updated_at or d.created_at).isoformat() if d.created_at else None}


async def _visible(db: AsyncSession, dash_id: str, username: str) -> Dashboard:
    d = await db.get(Dashboard, dash_id)
    if d is None or not (d.shared or d.owner == username):
        raise HTTPException(status_code=404, detail="Dashboard not found")
    return d


@router.get("/dashboards", summary="Dashboards you can see")
async def list_dashboards(db: AsyncSession = Depends(get_db), username: str = Depends(get_current_user)) -> list:
    rows = (await db.execute(select(Dashboard).where(or_(Dashboard.shared == True, Dashboard.owner == username))  # noqa: E712
                             .order_by(Dashboard.name))).scalars()
    return [_dash(d) for d in rows]


@router.post("/dashboards", status_code=201, summary="Create a dashboard")
async def create_dashboard(body: DashboardIn, db: AsyncSession = Depends(get_db),
                           username: str = Depends(get_current_user)) -> dict:
    d = Dashboard(id=str(uuid.uuid4()), name=body.name, description=body.description, owner=username,
                  shared=body.shared, panels=[p.model_dump() for p in body.panels])
    db.add(d)
    await db.commit()
    return _dash(d)


@router.put("/dashboards/{dash_id}", summary="Replace a dashboard's panels and settings")
async def update_dashboard(dash_id: str, body: DashboardIn, db: AsyncSession = Depends(get_db),
                           username: str = Depends(get_current_user)) -> dict:
    d = await _visible(db, dash_id, username)
    if d.owner not in (username, "system"):
        raise HTTPException(status_code=403, detail="Only the owner can edit this dashboard")
    d.name, d.description, d.shared = body.name, body.description, body.shared
    d.panels, d.updated_at = [p.model_dump() for p in body.panels], datetime.now(timezone.utc)
    await db.commit()
    return _dash(d)


@router.delete("/dashboards/{dash_id}", status_code=204, summary="Delete a dashboard")
async def delete_dashboard(dash_id: str, db: AsyncSession = Depends(get_db), username: str = Depends(get_current_user)):
    d = await _visible(db, dash_id, username)
    if d.owner != username:
        raise HTTPException(status_code=403, detail="Only the owner can delete this dashboard")
    await db.delete(d)
    await db.commit()


@router.get("/dashboards/{dash_id}/data", summary="Run every panel's query")
async def dashboard_data(dash_id: str, db: AsyncSession = Depends(get_db),
                         username: str = Depends(get_current_user)) -> dict:
    from app.services.query.runner import execute

    d = await _visible(db, dash_id, username)
    out = {}
    for p in (d.panels or [])[:MAX_PANELS]:
        try:
            res = await execute(db, scheduled.with_lookback(p["query"], p.get("lookback", "-24h")), max_rows=500)
            out[p["id"]] = {"columns": res.get("columns"), "rows": res.get("rows"), "stats": res.get("stats")}
        except Exception as exc:
            out[p["id"]] = {"error": str(exc)[:300]}
    return out


# --- scheduled searches -----------------------------------------------------------------------

class ScheduleIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    query: str = Field(..., min_length=1, max_length=2000)
    mode: Literal["alert", "report"] = "alert"
    interval_minutes: int = Field(60, ge=5, le=7 * 24 * 60)
    lookback: str = Field("-1h", pattern=r"^-\d{1,4}[mhdw]$")
    comparator: Literal["gt", "gte", "lt", "lte", "eq"] = "gt"
    threshold: int = Field(0, ge=0, le=10_000_000)
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    mitre_technique: Optional[str] = Field(None, pattern=r"^T\d{4}(\.\d{3})?$")
    recipients: list[str] = Field(default_factory=list, max_length=20)
    enabled: bool = True

    _q = field_validator("query")(lambda cls, v: _check_query(v))

    @field_validator("recipients")
    @classmethod
    def _emails(cls, v):
        bad = [r for r in v if not scheduled.EMAIL.match(r)]
        if bad:
            raise ValueError(f"not email addresses: {bad}")
        return v


def _sched(s: ScheduledSearch) -> dict:
    return {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in {
        "id": s.id, "name": s.name, "query": s.query, "mode": s.mode, "interval_minutes": s.interval_minutes,
        "lookback": s.lookback, "comparator": s.comparator, "threshold": s.threshold, "severity": s.severity,
        "mitre_technique": s.mitre_technique, "recipients": s.recipients or [], "enabled": s.enabled,
        "owner": s.owner, "last_run_at": s.last_run_at, "last_result_rows": s.last_result_rows,
        "last_triggered_at": s.last_triggered_at, "last_error": s.last_error}.items()}


@router.get("/scheduled-searches", summary="Scheduled searches")
async def list_schedules(db: AsyncSession = Depends(get_db)) -> list:
    return [_sched(s) for s in (await db.execute(select(ScheduledSearch).order_by(ScheduledSearch.name))).scalars()]


@router.post("/scheduled-searches", status_code=201, summary="Create a scheduled search")
async def create_schedule(body: ScheduleIn, db: AsyncSession = Depends(get_db),
                          username: str = Depends(get_current_user)) -> dict:
    s = ScheduledSearch(id=str(uuid.uuid4()), owner=username, **body.model_dump())
    db.add(s)
    await db.commit()
    return _sched(s)


@router.put("/scheduled-searches/{sid}", summary="Update a scheduled search")
async def update_schedule(sid: str, body: ScheduleIn, db: AsyncSession = Depends(get_db)) -> dict:
    s = await db.get(ScheduledSearch, sid)
    if s is None:
        raise HTTPException(status_code=404, detail="Scheduled search not found")
    for k, v in body.model_dump().items():
        setattr(s, k, v)
    await db.commit()
    return _sched(s)


@router.delete("/scheduled-searches/{sid}", status_code=204, summary="Delete a scheduled search")
async def delete_schedule(sid: str, db: AsyncSession = Depends(get_db)):
    s = await db.get(ScheduledSearch, sid)
    if s is None:
        raise HTTPException(status_code=404, detail="Scheduled search not found")
    await db.delete(s)
    await db.commit()


@router.post("/scheduled-searches/{sid}/run", summary="Run it now")
async def run_now(sid: str, db: AsyncSession = Depends(get_db)) -> dict:
    s = await db.get(ScheduledSearch, sid)
    if s is None:
        raise HTTPException(status_code=404, detail="Scheduled search not found")
    return await scheduled.run_one(db, s)


# --- a starting point for new installs --------------------------------------------------------

DEFAULT_DASHBOARD = {
    "name": "SOC Overview",
    "description": "Starter dashboard: edit, duplicate or delete it.",
    "panels": [
        {"id": "events", "title": "Events (24h)", "viz": "number", "width": 1, "lookback": "-24h", "query": "* | stats count() as events"},
        {"id": "sev", "title": "Events by severity", "viz": "pie", "width": 1, "lookback": "-24h", "query": "* | stats count() as n by severity"},
        {"id": "types", "title": "Top log types", "viz": "bar", "width": 1, "lookback": "-24h", "query": "* | stats count() as n by log_type | sort -n | head 10"},
        {"id": "trend", "title": "Event volume", "viz": "line", "width": 3, "lookback": "-24h", "query": "* | timechart span=1h count()"},
        {"id": "fails", "title": "Top failed-auth sources", "viz": "table", "width": 2, "lookback": "-24h",
         "query": "category:authentication action:failed | stats count() as fails, dc(user) as users by source_ip | sort -fails | head 10"},
        {"id": "hosts", "title": "Noisiest hosts", "viz": "bar", "width": 1, "lookback": "-24h", "query": "* | stats count() as n by hostname | sort -n | head 8"},
    ],
}


async def seed_default_dashboard(db: AsyncSession) -> None:
    if (await db.execute(select(Dashboard.id).limit(1))).first() is None:
        db.add(Dashboard(id=str(uuid.uuid4()), owner="system", shared=True, **DEFAULT_DASHBOARD))
        await db.commit()
