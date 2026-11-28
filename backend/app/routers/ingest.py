"""
Ingest router: accepts events via JSON, batch, raw log string, or file upload.

All endpoints require authentication via get_current_user.
"""
import logging
from typing import Optional

from fastapi import APIRouter, Body, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.deps import get_current_user
from app.models.event import SecurityEvent
from app.schemas.event import BatchIngest, RawLogIngest, SecurityEventCreate, SecurityEventRead
from app.services.event_store import store_event
from app.services.log_parser import LogParser

router = APIRouter(prefix="/ingest", tags=["ingest"])
logger = logging.getLogger(__name__)

_parser = LogParser()


async def _store_event(db: AsyncSession, event_data: SecurityEventCreate, log_source: str = "api") -> SecurityEvent:
    """
    Store a normalized security event and return the persisted event record.
    Note: store_event commits internally; callers must NOT commit after calling this.
    """
    return await store_event(db, event_data, log_source)


@router.post(
    "/event",
    response_model=SecurityEventRead,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest a single structured event",
)
async def ingest_event(
    event_data: SecurityEventCreate,
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(get_current_user),
) -> SecurityEvent:
    """Ingest a single pre-parsed security event."""
    # store_event commits internally; do not commit again here
    event = await _store_event(db, event_data)
    await db.refresh(event)
    return event


@router.post(
    "/batch",
    status_code=status.HTTP_201_CREATED,
    summary="Ingest a batch of structured events (max 1000)",
)
async def ingest_batch(
    batch: BatchIngest,
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(get_current_user),
) -> dict:
    """Ingest up to 1000 security events in a single request."""
    if len(batch.events) > 1000:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Maximum batch size is 1000 events",
        )

    stored = 0
    errors = 0
    for event_data in batch.events:
        try:
            # store_event commits internally per event
            await _store_event(db, event_data)
            stored += 1
        except Exception as exc:
            logger.warning("Failed to store batch event: %s", exc)
            errors += 1

    return {"stored": stored, "errors": errors, "total": len(batch.events)}


@router.post(
    "/raw",
    response_model=SecurityEventRead,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest a raw log line",
)
async def ingest_raw(
    payload: RawLogIngest,
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(get_current_user),
) -> SecurityEvent:
    """
    Ingest a raw log string. The parser auto-detects format (syslog, JSON, CEF)
    and normalises it before storage.
    """
    records = _parser.parse_records(payload.raw_log, log_source=payload.log_source)
    if len(records) > 1000:
        raise HTTPException(status_code=400, detail="Maximum 1000 records per request")
    event = None
    for parsed in records:
        if payload.hint and parsed.get("log_type") in (None, "generic"):
            parsed["log_type"] = payload.hint
        event_schema = _parser.normalize(parsed)
        # store_event commits internally; do not commit again here
        event = await _store_event(db, event_schema, log_source=payload.log_source)
    if event is None:
        raise HTTPException(status_code=400, detail="No records found in payload")
    # Multi-record payloads (CloudTrail log files, EventLists) return the last event
    await db.refresh(event)
    return event


@router.post(
    "/file",
    status_code=status.HTTP_202_ACCEPTED,
    summary="Upload a log file for bulk ingestion",
)
async def ingest_file(
    file: UploadFile = File(...),
    log_source: str = Form(default="file"),
    log_type_hint: Optional[str] = Form(default=None),
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(get_current_user),
) -> dict:
    """
    Upload a plain-text log file (one log entry per line).
    Lines are parsed and stored. store_event commits per-event internally;
    no additional commit is needed here.
    """
    if file.content_type and not (
        file.content_type.startswith("text/")
        or file.content_type in ("application/octet-stream", "application/json")
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only text files are supported",
        )

    MAX_SIZE = 50 * 1024 * 1024  # 50 MB
    content = await file.read(MAX_SIZE + 1)
    if len(content) > MAX_SIZE:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="File exceeds 50 MB limit",
        )

    text = content.decode("utf-8", errors="replace")
    stripped = text.lstrip()
    # A CloudTrail log file, Kubernetes EventList or JSON array is one document,
    # not one record per line.
    doc = None
    if stripped.startswith(("{", "[")) and "\n" in stripped.strip():
        import json as _json
        try:
            doc = _json.loads(stripped)
        except ValueError:
            doc = None
    # auditd writes one event as several lines sharing msg=audit(ts:serial);
    # group the whole file instead of storing each record line separately.
    from app.services.parsers.auditd import is_auditd_text
    is_audit_log = doc is None and is_auditd_text(text[:4096])
    if doc is not None or is_audit_log:
        stored = errors = 0
        records = _parser.parse_records(doc if doc is not None else text, log_source=log_source)
        for parsed in records:
            try:
                await _store_event(db, _parser.normalize(parsed), log_source=log_source)
                stored += 1
            except Exception as exc:
                logger.debug("Error storing record: %s", exc)
                errors += 1
        return {"filename": file.filename, "total_records": len(records),
                "stored": stored, "errors": errors}

    lines = text.splitlines()
    stored = 0
    errors = 0
    batch_size = 200

    for i in range(0, len(lines), batch_size):
        chunk = lines[i : i + batch_size]
        for line in chunk:
            line = line.strip()
            if not line:
                continue
            try:
                for parsed in _parser.parse_records(line, log_source=log_source):
                    if log_type_hint and parsed.get("log_type") in (None, "generic"):
                        parsed["log_type"] = log_type_hint
                    event_schema = _parser.normalize(parsed)
                    # store_event handles its own commit internally
                    await _store_event(db, event_schema, log_source=log_source)
                    stored += 1
            except Exception as exc:
                logger.debug("Error parsing line: %s | %s", line[:80], exc)
                errors += 1

    return {
        "filename": file.filename,
        "total_lines": len(lines),
        "stored": stored,
        "errors": errors,
    }


@router.post(
    "/k8s-audit",
    summary="Kubernetes API-server audit webhook",
)
async def ingest_k8s_audit(
    payload: dict = Body(...),
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(get_current_user),
) -> dict:
    """
    Point the kube-apiserver audit webhook backend here
    (``--audit-webhook-config-file``). Accepts an ``audit.k8s.io/v1``
    EventList (what the webhook sends) or a single Event. Authenticate with an
    ``ingest``-scoped API token in the webhook kubeconfig. See deploy/kind.
    """
    kind = payload.get("kind")
    if kind not in ("EventList", "Event"):
        raise HTTPException(status_code=400, detail="Expected an audit.k8s.io EventList or Event")
    records = _parser.parse_records(payload, log_source="k8s_audit_webhook")
    if len(records) > 5000:
        raise HTTPException(status_code=413, detail="Too many audit events in one batch")
    stored = errors = 0
    for parsed in records:
        try:
            await _store_event(db, _parser.normalize(parsed), log_source="k8s_audit_webhook")
            stored += 1
        except Exception as exc:
            logger.warning("Failed to store k8s audit event: %s", exc)
            errors += 1
    return {"stored": stored, "errors": errors, "total": len(records)}
