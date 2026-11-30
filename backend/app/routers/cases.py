"""Case management router."""
import logging
import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.deps import get_current_user, require_analyst
from app.models.case import Case, CaseAlert, CaseArtifact, CaseComment, CaseEvent, CaseTask
from app.schemas.case import (
    CaseArtifactCreate,
    CaseArtifactRead,
    CaseCommentCreate,
    CaseCommentRead,
    CaseCreate,
    CaseList,
    CaseRead,
    CaseTimelineItem,
    CaseTaskCreate,
    CaseTaskRead,
    CaseTaskUpdate,
    CaseUpdate,
    LinkAlertsRequest,
    LinkEventsRequest,
)

router = APIRouter(prefix="/cases", tags=["cases"])
logger = logging.getLogger(__name__)


@router.get("", response_model=CaseList, summary="List cases")
async def list_cases(
    status: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    assigned_to: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(get_current_user),
) -> CaseList:
    query = select(Case)
    count_query = select(func.count()).select_from(Case)

    if status:
        query = query.where(Case.status == status)
        count_query = count_query.where(Case.status == status)
    if severity:
        query = query.where(Case.severity == severity)
        count_query = count_query.where(Case.severity == severity)
    if assigned_to:
        query = query.where(Case.assigned_to == assigned_to)
        count_query = count_query.where(Case.assigned_to == assigned_to)
    if search:
        like = f"%{search}%"
        query = query.where(Case.title.ilike(like))
        count_query = count_query.where(Case.title.ilike(like))

    total_result = await db.execute(count_query)
    total = total_result.scalar() or 0

    offset = (page - 1) * page_size
    query = query.order_by(Case.created_at.desc()).offset(offset).limit(page_size)
    result = await db.execute(query)
    cases = result.scalars().all()

    return CaseList(
        total=total,
        page=page,
        page_size=page_size,
        items=[CaseRead.model_validate(c) for c in cases],
    )


@router.post("", response_model=CaseRead, status_code=status.HTTP_201_CREATED, summary="Create case")
async def create_case(
    payload: CaseCreate,
    db: AsyncSession = Depends(get_db),
    username: str = Depends(require_analyst),
) -> CaseRead:
    case = Case(
        id=str(uuid.uuid4()),
        created_by=username,
        **payload.model_dump(),
    )
    db.add(case)
    await db.commit()
    await db.refresh(case)
    return CaseRead.model_validate(case)


@router.post(
    "/from-alert/{alert_id}",
    status_code=status.HTTP_201_CREATED,
    summary="Open a case from an alert and its related alerts",
)
async def create_case_from_alert(
    alert_id: str,
    payload: dict | None = None,
    db: AsyncSession = Depends(get_db),
    username: str = Depends(require_analyst),
) -> dict:
    """
    Groups the alert with every unresolved alert that shares a source IP or
    user within ``hours`` (default 24), links their events so the case
    timeline is reconstructed automatically, and records why they were grouped.
    """
    from app.models.alert import Alert
    from app.services.alert_grouping import create_case_from_alert as _create

    payload = payload or {}
    hours = max(1, min(int(payload.get("hours", 24)), 720))
    try:
        alert_uuid = uuid.UUID(alert_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="alert_id must be a UUID")
    alert = (await db.execute(select(Alert).where(Alert.id == alert_uuid))).scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    result = await _create(db, alert, username=username, hours=hours, title=payload.get("title"))
    await db.commit()
    return result


@router.get("/{case_id}", response_model=dict, summary="Get case with linked data")
async def get_case(
    case_id: str,
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(get_current_user),
) -> dict:
    result = await db.execute(select(Case).where(Case.id == case_id))
    case = result.scalar_one_or_none()
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")

    alerts_result = await db.execute(
        select(CaseAlert).where(CaseAlert.case_id == case_id)
    )
    linked_alerts = [{"alert_id": a.alert_id, "linked_at": a.linked_at.isoformat()} for a in alerts_result.scalars()]

    events_result = await db.execute(
        select(CaseEvent).where(CaseEvent.case_id == case_id)
    )
    linked_events = [{"event_id": e.event_id, "added_at": e.added_at.isoformat()} for e in events_result.scalars()]

    return {
        **CaseRead.model_validate(case).model_dump(),
        "linked_alerts": linked_alerts,
        "linked_events": linked_events,
    }


@router.patch("/{case_id}", response_model=CaseRead, summary="Update case")
async def update_case(
    case_id: str,
    payload: CaseUpdate,
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(require_analyst),
) -> CaseRead:
    result = await db.execute(select(Case).where(Case.id == case_id))
    case = result.scalar_one_or_none()
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")

    # Use exclude_unset=True (not exclude_none) so clients can explicitly clear
    # nullable fields like assigned_to by passing null in the request body.
    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(case, field, value)

    if payload.status in ("resolved", "contained", "closed"):
        if not case.resolution_reason or not case.resolution_reason.strip():
            raise HTTPException(status_code=422, detail="A resolution reason is required before closing a case")
        if case.closed_at is None:
            case.closed_at = datetime.now(timezone.utc)
    elif payload.status in ("open", "investigating"):
        case.closed_at = None
        if "resolution_reason" not in payload.model_fields_set:
            case.resolution_reason = None

    await db.commit()
    await db.refresh(case)
    return CaseRead.model_validate(case)


@router.get("/{case_id}/tasks", response_model=list[CaseTaskRead], summary="List case response tasks")
async def list_case_tasks(
    case_id: str,
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(get_current_user),
) -> list[CaseTaskRead]:
    case = await db.get(Case, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    result = await db.execute(select(CaseTask).where(CaseTask.case_id == case_id)
                              .order_by(CaseTask.completed, CaseTask.due_at, CaseTask.created_at))
    return [CaseTaskRead.model_validate(task) for task in result.scalars().all()]


@router.post("/{case_id}/tasks", response_model=CaseTaskRead, status_code=status.HTTP_201_CREATED,
             summary="Add a response task to a case")
async def create_case_task(
    case_id: str,
    payload: CaseTaskCreate,
    db: AsyncSession = Depends(get_db),
    username: str = Depends(require_analyst),
) -> CaseTaskRead:
    case = await db.get(Case, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    task = CaseTask(id=str(uuid.uuid4()), case_id=case_id, tenant_id=case.tenant_id,
                    title=payload.title.strip(), description=payload.description,
                    assigned_to=payload.assigned_to, due_at=payload.due_at, created_by=username)
    db.add(task)
    await db.commit()
    await db.refresh(task)
    return CaseTaskRead.model_validate(task)


@router.patch("/{case_id}/tasks/{task_id}", response_model=CaseTaskRead, summary="Update a case response task")
async def update_case_task(
    case_id: str,
    task_id: str,
    payload: CaseTaskUpdate,
    db: AsyncSession = Depends(get_db),
    username: str = Depends(require_analyst),
) -> CaseTaskRead:
    result = await db.execute(select(CaseTask).where(CaseTask.id == task_id, CaseTask.case_id == case_id))
    task = result.scalar_one_or_none()
    if task is None:
        raise HTTPException(status_code=404, detail="Case task not found")
    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(task, field, value)
    if payload.completed is True and task.completed_at is None:
        task.completed_at = datetime.now(timezone.utc)
        task.completed_by = username
    elif payload.completed is False:
        task.completed_at = None
        task.completed_by = None
    await db.commit()
    await db.refresh(task)
    return CaseTaskRead.model_validate(task)


@router.delete("/{case_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Delete case")
async def delete_case(
    case_id: str,
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(require_analyst),
) -> None:
    result = await db.execute(select(Case).where(Case.id == case_id))
    case = result.scalar_one_or_none()
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    await db.delete(case)
    await db.commit()


@router.post("/{case_id}/events", status_code=status.HTTP_201_CREATED, summary="Link events to case")
async def link_events(
    case_id: str,
    payload: LinkEventsRequest,
    db: AsyncSession = Depends(get_db),
    username: str = Depends(require_analyst),
) -> dict:
    result = await db.execute(select(Case).where(Case.id == case_id))
    if result.scalar_one_or_none() is None:
        raise HTTPException(status_code=404, detail="Case not found")

    # Batch-fetch all already-linked event IDs in a single query instead of N queries
    existing_result = await db.execute(
        select(CaseEvent.event_id).where(
            CaseEvent.case_id == case_id,
            CaseEvent.event_id.in_(payload.event_ids),
        )
    )
    already_linked = {row for row in existing_result.scalars()}

    linked = 0
    for event_id in payload.event_ids:
        if event_id not in already_linked:
            db.add(CaseEvent(
                id=str(uuid.uuid4()),
                case_id=case_id,
                event_id=event_id,
                added_by=username,
            ))
            linked += 1
    await db.commit()
    return {"linked": linked}


@router.post("/{case_id}/alerts", status_code=status.HTTP_201_CREATED, summary="Link alerts to case")
async def link_alerts(
    case_id: str,
    payload: LinkAlertsRequest,
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(require_analyst),
) -> dict:
    result = await db.execute(select(Case).where(Case.id == case_id))
    if result.scalar_one_or_none() is None:
        raise HTTPException(status_code=404, detail="Case not found")

    # Batch-fetch all already-linked alert IDs in a single query instead of N queries
    existing_result = await db.execute(
        select(CaseAlert.alert_id).where(
            CaseAlert.case_id == case_id,
            CaseAlert.alert_id.in_(payload.alert_ids),
        )
    )
    already_linked = {row for row in existing_result.scalars()}

    linked = 0
    for alert_id in payload.alert_ids:
        if alert_id not in already_linked:
            db.add(CaseAlert(
                id=str(uuid.uuid4()),
                case_id=case_id,
                alert_id=alert_id,
            ))
            linked += 1
    await db.commit()
    return {"linked": linked}


@router.get("/{case_id}/comments", response_model=list[CaseCommentRead], summary="List comments")
async def list_comments(
    case_id: str,
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(get_current_user),
) -> list[CaseCommentRead]:
    result = await db.execute(
        select(CaseComment).where(CaseComment.case_id == case_id).order_by(CaseComment.created_at)
    )
    return [CaseCommentRead.model_validate(c) for c in result.scalars()]


@router.post("/{case_id}/comments", response_model=CaseCommentRead, status_code=status.HTTP_201_CREATED)
async def add_comment(
    case_id: str,
    payload: CaseCommentCreate,
    db: AsyncSession = Depends(get_db),
    username: str = Depends(require_analyst),
) -> CaseCommentRead:
    result = await db.execute(select(Case).where(Case.id == case_id))
    if result.scalar_one_or_none() is None:
        raise HTTPException(status_code=404, detail="Case not found")

    comment = CaseComment(id=str(uuid.uuid4()), case_id=case_id, author=username, body=payload.body)
    db.add(comment)
    await db.commit()
    await db.refresh(comment)
    return CaseCommentRead.model_validate(comment)


@router.delete("/{case_id}/comments/{comment_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_comment(
    case_id: str,
    comment_id: str,
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(require_analyst),
) -> None:
    result = await db.execute(
        select(CaseComment).where(CaseComment.id == comment_id, CaseComment.case_id == case_id)
    )
    comment = result.scalar_one_or_none()
    if comment is None:
        raise HTTPException(status_code=404, detail="Comment not found")
    await db.delete(comment)
    await db.commit()


@router.get("/{case_id}/artifacts", response_model=list[CaseArtifactRead], summary="List artifacts")
async def list_artifacts(
    case_id: str,
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(get_current_user),
) -> list[CaseArtifactRead]:
    result = await db.execute(
        select(CaseArtifact).where(CaseArtifact.case_id == case_id).order_by(CaseArtifact.created_at)
    )
    return [CaseArtifactRead.model_validate(a) for a in result.scalars()]


@router.post("/{case_id}/artifacts", response_model=CaseArtifactRead, status_code=status.HTTP_201_CREATED)
async def add_artifact(
    case_id: str,
    payload: CaseArtifactCreate,
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(require_analyst),
) -> CaseArtifactRead:
    result = await db.execute(select(Case).where(Case.id == case_id))
    if result.scalar_one_or_none() is None:
        raise HTTPException(status_code=404, detail="Case not found")

    artifact = CaseArtifact(id=str(uuid.uuid4()), case_id=case_id, **payload.model_dump())
    db.add(artifact)
    await db.commit()
    await db.refresh(artifact)
    return CaseArtifactRead.model_validate(artifact)


@router.delete("/{case_id}/artifacts/{artifact_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_artifact(
    case_id: str,
    artifact_id: str,
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(require_analyst),
) -> None:
    result = await db.execute(
        select(CaseArtifact).where(
            CaseArtifact.id == artifact_id, CaseArtifact.case_id == case_id
        )
    )
    artifact = result.scalar_one_or_none()
    if artifact is None:
        raise HTTPException(status_code=404, detail="Artifact not found")
    await db.delete(artifact)
    await db.commit()


@router.get("/{case_id}/timeline", response_model=list[CaseTimelineItem], summary="Case timeline")
async def get_timeline(
    case_id: str,
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(get_current_user),
) -> list[CaseTimelineItem]:
    result = await db.execute(select(Case).where(Case.id == case_id))
    if result.scalar_one_or_none() is None:
        raise HTTPException(status_code=404, detail="Case not found")

    items: list[CaseTimelineItem] = []

    events_result = await db.execute(
        select(CaseEvent).where(CaseEvent.case_id == case_id)
    )
    for e in events_result.scalars():
        items.append(CaseTimelineItem(
            type="event",
            id=e.event_id,
            timestamp=e.added_at,
            summary=f"Event {e.event_id[:8]}\u2026 linked by {e.added_by}",
        ))

    alerts_result = await db.execute(
        select(CaseAlert).where(CaseAlert.case_id == case_id)
    )
    for a in alerts_result.scalars():
        items.append(CaseTimelineItem(
            type="alert",
            id=a.alert_id,
            timestamp=a.linked_at,
            summary=f"Alert {a.alert_id[:8]}\u2026 linked",
        ))

    comments_result = await db.execute(
        select(CaseComment).where(CaseComment.case_id == case_id)
    )
    for c in comments_result.scalars():
        items.append(CaseTimelineItem(
            type="comment",
            id=c.id,
            timestamp=c.created_at,
            summary=f"{c.author}: {c.body[:80]}",
        ))

    items.sort(key=lambda x: x.timestamp)
    return items


@router.post("/{case_id}/create-ticket", summary="Create Jira/ServiceNow ticket from case")
async def create_ticket_from_case(
    case_id: str,
    payload: dict,
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(require_analyst),
) -> dict:
    result = await db.execute(select(Case).where(Case.id == case_id))
    case = result.scalar_one_or_none()
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")

    integration_id = payload.get("integration_id")
    if not integration_id:
        raise HTTPException(status_code=400, detail="integration_id is required")

    try:
        from app.services.integrations.manager import integration_manager
        ticket_id = await integration_manager.create_ticket(
            db=db,
            integration_id=integration_id,
            title=f"[SiemLess Case] {case.title}",
            description=case.description or f"Case {case.id} - {case.severity} severity",
            priority=case.severity.capitalize(),
        )
        return {"ticket_id": ticket_id}
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc))
