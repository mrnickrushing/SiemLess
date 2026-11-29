"""
ClickHouse event store: long, cheap retention and fast aggregations.

When ``CLICKHOUSE_URL`` is set, every stored event is also written to
ClickHouse. A background flusher batches the inserts; a full buffer drops the
oldest rows and counts them in ``siemless_clickhouse_rows_total{result="dropped"}``.
PostgreSQL stays the system of record for alerts, cases and correlation.
ClickHouse holds the event history (``CLICKHOUSE_TTL_DAYS``, default a year)
and answers pipe queries sent with ``backend=clickhouse``, or every pipe query
when ``QUERY_BACKEND=clickhouse``.

Values always travel as typed query parameters (``{p0:String}``), never
spliced into SQL. Only the database name, which is checked against an
identifier pattern, is interpolated.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import threading
import uuid
import weakref
from collections import deque
from datetime import date, datetime, timezone
from typing import Any, Optional

import httpx

from app.config import settings

logger = logging.getLogger(__name__)

TABLE = "security_events"
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
TS_FMT = "%Y-%m-%d %H:%M:%S.%f"
JSON_COLUMNS = ("parsed_fields", "tags", "normalized_fields")
COLUMNS = ("id", "timestamp", "received_at", "source_ip", "destination_ip", "source_port", "destination_port",
           "hostname", "log_source", "log_type", "severity", "category", "message", "raw_log", "parsed_fields",
           "tags", "country", "user", "process", "action", "risk_score", "normalized_fields", "tenant_id")


class ClickHouseError(RuntimeError):
    pass


def database() -> str:
    db = settings.CLICKHOUSE_DATABASE or "siemless"
    if not _IDENT.match(db):
        raise ClickHouseError(f"CLICKHOUSE_DATABASE {db!r} is not a valid identifier")
    return db


def ddl(db: str, ttl_days: int) -> list[str]:
    ttl = f"\nTTL toDateTime(timestamp) + INTERVAL {int(ttl_days)} DAY DELETE" if ttl_days > 0 else ""
    return [
        f"CREATE DATABASE IF NOT EXISTS {db}",
        f"""CREATE TABLE IF NOT EXISTS {db}.{TABLE} (
    id UUID,
    timestamp DateTime64(6, 'UTC'),
    received_at DateTime64(6, 'UTC'),
    source_ip Nullable(String),
    destination_ip Nullable(String),
    source_port Nullable(Int32),
    destination_port Nullable(Int32),
    hostname Nullable(String),
    log_source String,
    log_type String,
    severity String,
    category String,
    message Nullable(String),
    raw_log Nullable(String),
    parsed_fields Nullable(String),
    tags Nullable(String),
    country Nullable(String),
    user Nullable(String),
    process Nullable(String),
    action Nullable(String),
    risk_score Nullable(Float64),
    normalized_fields Nullable(String),
    tenant_id LowCardinality(String) DEFAULT 'default',
    INDEX ix_source_ip source_ip TYPE bloom_filter GRANULARITY 4,
    INDEX ix_destination_ip destination_ip TYPE bloom_filter GRANULARITY 4,
    INDEX ix_user user TYPE bloom_filter GRANULARITY 4,
    INDEX ix_hostname hostname TYPE bloom_filter GRANULARITY 4
) ENGINE = MergeTree
PARTITION BY toYYYYMMDD(timestamp)
ORDER BY (tenant_id, log_type, timestamp){ttl}""",
    ]


def escape_param(value: str) -> str:
    """Query parameters are parsed in ClickHouse's escaped (TSV) format."""
    return (value.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n")
            .replace("\r", "\\r").replace("\0", "\\0"))


def _ts(v: Any) -> Optional[str]:
    if v is None:
        return None
    if isinstance(v, datetime):
        if v.tzinfo is not None:
            v = v.astimezone(timezone.utc)
        return v.strftime(TS_FMT)
    return str(v)


def event_row(ev: Any) -> dict:
    """A SecurityEvent (or dict with the same keys) as a JSONEachRow object."""
    get = ev.get if isinstance(ev, dict) else (lambda k: getattr(ev, k, None))
    row: dict = {}
    for col in COLUMNS:
        v = get(col)
        if col in ("timestamp", "received_at"):
            v = _ts(v or datetime.now(timezone.utc))
        elif col == "id":
            v = str(v or uuid.uuid4())
        elif col in JSON_COLUMNS:
            v = None if v is None else json.dumps(v, default=str)
        row[col] = v
    for col in ("log_source", "log_type", "severity", "category"):
        row[col] = row[col] or ""
    row["tenant_id"] = row["tenant_id"] or "default"
    return row


def parse_row(row: dict) -> dict:
    """ClickHouse output back into the shapes PostgreSQL returns."""
    for k in ("timestamp", "received_at", "_ts", "_bucket"):
        v = row.get(k)
        if isinstance(v, str) and v:
            row[k] = datetime.fromisoformat(v.replace(" ", "T")).replace(tzinfo=timezone.utc)
    for k in JSON_COLUMNS:
        v = row.get(k)
        if isinstance(v, str):
            try:
                row[k] = json.loads(v)
            except ValueError:
                pass
    return row


def _lines(text: str) -> list[dict]:
    return [json.loads(line) for line in text.splitlines() if line.strip()]


class HTTPClient:
    """ClickHouse over its HTTP interface (port 8123 / 8443)."""

    def __init__(self, url: str, user: str = "default", password: Optional[str] = None,
                 transport: Optional[httpx.AsyncBaseTransport] = None, timeout: float = 60.0):
        self.url = url.rstrip("/") + "/"
        self.headers = {"X-ClickHouse-User": user or "default"}
        if password:
            self.headers["X-ClickHouse-Key"] = password
        self._transport, self._timeout = transport, timeout
        # A pooled connection belongs to the event loop that opened it, so keep one pool per loop
        # (the sink, request handlers and CLI tools may each run their own).
        self._clients: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, httpx.AsyncClient]" = \
            weakref.WeakKeyDictionary()

    def _client(self) -> httpx.AsyncClient:
        loop = asyncio.get_running_loop()
        client = self._clients.get(loop)
        if client is None or client.is_closed:
            client = httpx.AsyncClient(timeout=self._timeout, transport=self._transport, follow_redirects=False)
            self._clients[loop] = client
        return client

    async def _post(self, params: dict, body: bytes | str) -> str:
        resp = await self._client().post(self.url, params=params, content=body, headers=self.headers)
        if resp.status_code >= 400:
            raise ClickHouseError(f"ClickHouse HTTP {resp.status_code}: {resp.text[:500]}")
        return resp.text

    async def query(self, sql: str, params: Optional[dict] = None) -> list[dict]:
        qp = {f"param_{k}": v for k, v in (params or {}).items()}
        return _lines(await self._post(qp, sql + " FORMAT JSONEachRow"))

    async def command(self, sql: str) -> None:
        await self._post({}, sql)

    async def insert(self, table: str, rows: list[dict]) -> None:
        if rows:
            body = "\n".join(json.dumps(r, default=str) for r in rows)
            await self._post({"query": f"INSERT INTO {table} FORMAT JSONEachRow",
                              "input_format_skip_unknown_fields": "1"}, body)

    async def close(self) -> None:
        client = self._clients.pop(asyncio.get_running_loop(), None)
        if client is not None:
            await client.aclose()


class EmbeddedClient:
    """chdb (in-process ClickHouse). Used by the test suite; same SQL and parameters."""

    def __init__(self, path: str = ""):
        from chdb import session
        self._s = session.Session(path) if path else session.Session()
        self._lock = threading.Lock()  # not asyncio.Lock: callers may run on different event loops

    def _query(self, sql: str, fmt: str, params: Optional[dict]):
        with self._lock:
            return self._s.query(sql, fmt, params=params or None)

    async def _run(self, sql: str, fmt: str = "CSV", params: Optional[dict] = None) -> str:
        res = await asyncio.to_thread(self._query, sql, fmt, params)
        return res.bytes().decode() if hasattr(res, "bytes") else str(res)

    async def query(self, sql: str, params: Optional[dict] = None) -> list[dict]:
        return _lines(await self._run(sql, "JSONEachRow", params))

    async def command(self, sql: str) -> None:
        await self._run(sql)

    async def insert(self, table: str, rows: list[dict]) -> None:
        if rows:
            await self._run(f"INSERT INTO {table} SETTINGS input_format_skip_unknown_fields=1 FORMAT JSONEachRow\n"
                            + "\n".join(json.dumps(r, default=str) for r in rows))

    async def close(self) -> None:
        pass


_client: Any = None


def enabled() -> bool:
    return _client is not None or bool(settings.CLICKHOUSE_URL)


def get_client():
    global _client
    if _client is None:
        if not settings.CLICKHOUSE_URL:
            raise ClickHouseError("ClickHouse is not configured (set CLICKHOUSE_URL)")
        _client = HTTPClient(settings.CLICKHOUSE_URL, settings.CLICKHOUSE_USER, settings.CLICKHOUSE_PASSWORD)
    return _client


def set_client(client) -> None:
    """Tests (and embedded deployments) swap the client."""
    global _client
    _client = client


async def ensure_schema(client=None) -> None:
    client = client or get_client()
    for stmt in ddl(database(), settings.CLICKHOUSE_TTL_DAYS):
        await client.command(stmt)


# ---------------------------------------------------------------------------
# Sink: batched, bounded, retried
# ---------------------------------------------------------------------------

class Sink:
    def __init__(self, max_rows: int = 200_000, batch: int = 10_000):
        self.buffer: deque = deque()
        self.max_rows, self.batch = max_rows, batch
        self.dropped = self.written = self.failures = 0
        self.last_error: Optional[str] = None
        self.last_flush: Optional[date] = None

    def enqueue(self, events: list) -> None:
        from app.services.metrics import CLICKHOUSE_ROWS
        for ev in events:
            if len(self.buffer) >= self.max_rows:
                self.buffer.popleft()
                self.dropped += 1
                CLICKHOUSE_ROWS.labels("dropped").inc()
            self.buffer.append(event_row(ev))

    async def flush(self, client=None) -> int:
        from app.services.metrics import CLICKHOUSE_ROWS
        client = client or get_client()
        sent = 0
        while self.buffer:
            rows = [self.buffer.popleft() for _ in range(min(self.batch, len(self.buffer)))]
            try:
                await client.insert(f"{database()}.{TABLE}", rows)
            except Exception as exc:
                self.buffer.extendleft(reversed(rows))   # keep order; retried next flush
                self.failures += 1
                self.last_error = str(exc)[:300]
                CLICKHOUSE_ROWS.labels("failed").inc(len(rows))
                raise
            sent += len(rows)
            self.written += len(rows)
            CLICKHOUSE_ROWS.labels("written").inc(len(rows))
        self.last_error = None
        return sent

    def status(self) -> dict:
        return {"buffered": len(self.buffer), "written": self.written, "dropped": self.dropped,
                "failures": self.failures, "last_error": self.last_error}


sink = Sink()


async def sink_loop(interval: float = 2.0) -> None:
    try:
        await ensure_schema()
    except Exception as exc:
        logger.error("ClickHouse schema setup failed (will retry on flush): %s", exc)
    delay = interval
    schema_ok = False
    while True:
        await asyncio.sleep(delay)
        try:
            if not schema_ok:
                await ensure_schema()
                schema_ok = True
            await sink.flush()
            delay = interval
        except Exception as exc:
            delay = min(delay * 2, 60.0)
            logger.warning("ClickHouse flush failed (%d rows buffered, retry in %.0fs): %s",
                           len(sink.buffer), delay, exc)
