"""
Ingest router: accepts events via JSON, batch, raw log string, or file upload.

All endpoints require authentication via get_current_user.
"""
import json
import logging
from typing import Optional

from fastapi import APIRouter, Body, Depends, File, Form, HTTPException, Query, Request, UploadFile, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.deps import get_current_user
from app.models.event import SecurityEvent
from app.schemas.event import BatchIngest, RawLogIngest, SecurityEventCreate, SecurityEventRead
from app.services.event_store import store_event, store_events, store_events_resilient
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

    # One transaction per chunk; a failing chunk is retried event by event.
    stored, errors = await store_events_resilient(db, batch.events)
    return {"stored": len(stored), "errors": errors, "total": len(batch.events)}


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
    if not records:
        raise HTTPException(status_code=400, detail="No records found in payload")
    schemas = []
    for parsed in records:
        if payload.hint and parsed.get("log_type") in (None, "generic"):
            parsed["log_type"] = payload.hint
        schemas.append(_parser.normalize(parsed))
    # store_events commits; multi-record payloads (CloudTrail log files,
    # EventLists) are one transaction and return the last event
    events = await store_events(db, schemas, log_source=payload.log_source)
    event = events[-1]
    await db.refresh(event)
    return event


# Keys a log shipper adds around the original line (Vector, Fluent Bit, Docker, journald, Filebeat).
_ENVELOPE_KEYS = {
    "message", "log", "host", "hostname", "timestamp", "@timestamp", "date", "time", "source_type",
    "file", "path", "stream", "source", "kubernetes", "container_id", "container_name", "tag",
    "agent", "ecs", "input", "log.file.path", "fields", "pid", "appname", "facility", "severity",
}


def _unwrap_shipper_envelope(line: str) -> tuple[str, Optional[str]]:
    """``{"message": "<original line>", "host": "web01", ...}`` -> ("<original line>", "web01").

    Only unwraps when every key is a known shipper envelope key, so a real JSON log record
    (CloudTrail, Okta, a JSON app log with its own fields) is never mistaken for an envelope.
    """
    if not line.startswith("{"):
        return line, None
    try:
        obj = json.loads(line)
    except ValueError:
        return line, None
    if not isinstance(obj, dict):
        return line, None
    inner = obj.get("message", obj.get("log"))
    if not isinstance(inner, str) or not inner.strip() or not set(obj) <= _ENVELOPE_KEYS:
        return line, None
    host = obj.get("host") or obj.get("hostname")
    if isinstance(host, dict):
        host = host.get("name") or host.get("hostname")
    return inner.strip(), host if isinstance(host, str) else None


async def _ingest_text(db: AsyncSession, text: str, log_source: str, log_type_hint: Optional[str]) -> dict:
    """Parse and store a blob of log text: a JSON document (CloudTrail file, k8s EventList, array),
    an auditd log (multi-line events), or one record per line (syslog, JSON lines, CEF...)."""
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
        records = _parser.parse_records(doc if doc is not None else text, log_source=log_source)
        stored, errors = await store_events_resilient(
            db, [_parser.normalize(p) for p in records], log_source=log_source)
        return {"total_records": len(records), "stored": len(stored), "errors": errors}

    lines = text.splitlines()
    stored = 0
    errors = 0
    batch_size = 200

    for i in range(0, len(lines), batch_size):
        schemas = []
        for line in lines[i : i + batch_size]:
            line = line.strip()
            if not line:
                continue
            try:
                line, shipper_host = _unwrap_shipper_envelope(line)
                for parsed in _parser.parse_records(line, log_source=log_source):
                    if log_type_hint and parsed.get("log_type") in (None, "generic"):
                        parsed["log_type"] = log_type_hint
                    if shipper_host and not parsed.get("hostname"):
                        parsed["hostname"] = shipper_host
                    schemas.append(_parser.normalize(parsed))
            except Exception as exc:
                logger.debug("Error parsing line: %s | %s",
                             line[:80].replace("\r", "\\r").replace("\n", "\\n"), exc)
                errors += 1
        # one transaction per 200-line chunk; a failing chunk is retried event by event
        chunk_stored, chunk_errors = await store_events_resilient(db, schemas, log_source=log_source)
        stored += len(chunk_stored)
        errors += chunk_errors

    return {"total_lines": len(lines), "stored": stored, "errors": errors}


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
    return {"filename": file.filename, **(await _ingest_text(db, text, log_source, log_type_hint))}


MAX_LINES_BODY = 10 * 1024 * 1024  # 10 MB per request


@router.post(
    "/lines",
    status_code=status.HTTP_202_ACCEPTED,
    summary="Newline-delimited logs from a shipper (Vector, Fluent Bit, Logstash, rsyslog omhttp)",
)
async def ingest_lines(
    request: Request,
    log_source: str = Query(default="shipper", max_length=100),
    log_type_hint: Optional[str] = Query(default=None, max_length=50),
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(get_current_user),
) -> dict:
    """
    The body is raw log text: one record per line (syslog, JSON lines/NDJSON, CEF, Windows
    event JSON...), or one JSON document (a CloudTrail file, a JSON array). Every line is
    parsed with the same auto-detection as file upload. Use an ``ingest``-scoped API token.
    """
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > MAX_LINES_BODY:
            raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                                detail="Body exceeds 10 MB; send smaller batches")
        chunks.append(chunk)
    text = b"".join(chunks).decode("utf-8", errors="replace")
    if not text.strip():
        return {"total_lines": 0, "stored": 0, "errors": 0}
    return await _ingest_text(db, text, log_source, log_type_hint)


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
    stored, errors = await store_events_resilient(
        db, [_parser.normalize(p) for p in records], log_source="k8s_audit_webhook")
    return {"stored": len(stored), "errors": errors, "total": len(records)}
