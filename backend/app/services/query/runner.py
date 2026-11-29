"""Execute a pipe query: SQL for what can be pushed down, Python for the rest."""
from __future__ import annotations

import asyncio
import time
import uuid
from datetime import date, datetime
from decimal import Decimal
from typing import Any, Optional

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.event import SecurityEvent
from app.services.query import engine, sql
from app.services.query.parser import (
    Eval, Head, ParsedQuery, QueryError, Rename, Stats, Table, Timechart, Top, Where, parse_query,
    referenced_fields,
)

ROW_CAP = 50_000          # events pulled into Python for hybrid evaluation
DEFAULT_ROWS = 100        # rows returned when the query has no head/stats
MAX_OUTPUT_ROWS = 1_000
STATEMENT_TIMEOUT_MS = 10_000
OVERALL_TIMEOUT_S = 15.0

# Event columns fetched for in-Python evaluation (raw_log only when referenced)
_BASE_FIELDS = [c for c in sql.COLUMNS if c not in ("raw_log",)]


def _jsonable(v: Any) -> Any:
    if isinstance(v, (datetime, date)):
        return v.isoformat()
    if isinstance(v, uuid.UUID):
        return str(v)
    if isinstance(v, Decimal):
        f = float(v)
        return int(f) if f.is_integer() else round(f, 6)
    if isinstance(v, float):
        return int(v) if v.is_integer() and abs(v) < 2**53 else round(v, 6)
    if isinstance(v, (list, tuple)):
        return [_jsonable(x) for x in v]
    if isinstance(v, dict):
        return {k: _jsonable(x) for k, x in v.items()}
    return v


def _stage_fields(stages: list) -> set[str]:
    out: set[str] = set()
    for st in stages:
        if isinstance(st, Where):
            out |= referenced_fields(st.expr)
        elif isinstance(st, Eval):
            for _, e in st.assignments:
                out |= referenced_fields(e)
        elif isinstance(st, Stats):
            out |= set(st.by) | {a.arg for a in st.aggs if a.arg}
        elif isinstance(st, Timechart):
            out |= {a.arg for a in st.aggs if a.arg} | ({st.by} if st.by else set())
        elif hasattr(st, "fields"):
            out |= set(st.fields)
        elif hasattr(st, "keys"):
            out |= {f for f, _ in st.keys}
        elif hasattr(st, "pairs"):
            out |= {old for old, _ in st.pairs}
    return out


def _redact_row(row: dict) -> dict:
    from app.routers.search import _redact

    for k in ("message", "raw_log"):
        if isinstance(row.get(k), str):
            row[k] = _redact(row[k])
    return row


async def execute(
    db: AsyncSession,
    query: str,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    max_rows: int = MAX_OUTPUT_ROWS,
    pushdown: bool = True,
    backend: Optional[str] = None,
) -> dict:
    """
    ``pushdown=False`` evaluates every stage in Python (used to test SQL parity).
    ``backend`` is ``postgres`` or ``clickhouse`` (default: QUERY_BACKEND).
    """
    started = time.perf_counter()
    parsed = parse_query(query.strip())
    max_rows = max(1, min(max_rows, MAX_OUTPUT_ROWS))
    name = (backend or settings.QUERY_BACKEND or "postgres").lower()
    if name == "clickhouse":
        from app.services import clickhouse as ch
        from app.services.query.clickhouse import ClickHouseBackend
        if not ch.enabled():
            raise QueryError("the ClickHouse backend is not configured (CLICKHOUSE_URL)", 0, "")
        store: Any = ClickHouseBackend()
    elif name == "postgres":
        store = _Postgres(db)
    else:
        raise QueryError(f"unknown query backend {name!r} (postgres or clickhouse)", 0, "")
    try:
        result = await asyncio.wait_for(_execute(store, parsed, start_time, end_time, max_rows, pushdown),
                                        timeout=OVERALL_TIMEOUT_S)
    except Exception as exc:
        if store.name == "clickhouse" and type(exc).__name__ in ("Unsupported", "ClickHouseError"):
            raise QueryError(f"ClickHouse: {exc}", 0, "") from exc
        raise
    result["stats"]["backend"] = store.name
    result["stats"]["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 1)
    result["query"] = query
    return result


class _Postgres:
    name = "postgres"

    def __init__(self, db: AsyncSession):
        self.db = db

    async def prepare(self) -> None:
        if self.db.bind is not None and self.db.bind.dialect.name == "postgresql":
            # SET does not take bind parameters; the value is our own constant
            await self.db.execute(text(f"SET LOCAL statement_timeout = {int(STATEMENT_TIMEOUT_MS)}"))

    async def agg(self, p, conditions: list, group_cap: int):
        q, by, aggs = sql.build_agg_query(p, conditions, group_cap)
        return (await self.db.execute(q)).mappings().all(), by, aggs

    async def events(self, p, conditions: list, select_fields: list[str], limit: int):
        q = sql.build_events_query(p, conditions, select_fields, limit)
        return (await self.db.execute(q)).mappings().all()


async def _execute(store, parsed: ParsedQuery, start_time, end_time, max_rows: int,
                   pushdown: bool = True) -> dict:
    from app.routers.search import _build_search_clause

    conditions: list = []
    earliest = parsed.earliest or start_time
    latest = parsed.latest or end_time
    if earliest:
        conditions.append(SecurityEvent.timestamp >= earliest)
    if latest:
        conditions.append(SecurityEvent.timestamp <= latest)
    if parsed.filter_text:
        try:
            clause, _ = _build_search_clause(parsed.filter_text)
        except ValueError as exc:
            raise QueryError(f"filter: {exc}", 0, parsed.filter_text[:40])
        conditions.append(clause)

    if hasattr(store, "prepare"):
        await store.prepare()

    stages = parsed.stages
    p = sql.plan(stages) if pushdown else sql.SqlPlan(kind="events")
    truncated = False
    scanned: Optional[int] = None
    chart = None

    if p.kind == "agg":
        rows_raw, by, aggs = await store.agg(p, conditions, engine.MAX_GROUPS)
        scanned = int(rows_raw[0]["_matched"]) if rows_raw and rows_raw[0]["_matched"] is not None else 0
        stage = p.agg_stage
        if isinstance(stage, Timechart):
            cells: dict = {}
            for r in rows_raw:
                b = r["_bucket"]
                if stage.by:
                    v = r["g0"]
                    cells[(b, engine.to_text(v) if v not in (None, "") else "NULL")] = _jsonable(r["a0"])
                else:
                    for i, a in enumerate(aggs):
                        cells[(b, a.alias)] = _jsonable(r[f"a{i}"])
            rows, columns, chart = engine.pivot_timechart(stage, cells)
        else:
            if not isinstance(stage, Top) and len(rows_raw) > engine.MAX_GROUPS and p.limit is None:
                truncated = True
                rows_raw = rows_raw[:engine.MAX_GROUPS]
            rows = []
            for r in rows_raw:
                row = {f: _jsonable(r[f"g{i}"]) for i, f in enumerate(by)}
                for i, a in enumerate(aggs):
                    v = _jsonable(r[f"a{i}"])
                    if a.func == "values" and isinstance(v, list):
                        v = sorted((engine.to_text(x) for x in v if x is not None), key=str.lower)[:engine.MAX_VALUES]
                    row[a.alias] = v
                rows.append(row)
            if isinstance(stage, Top):
                total = scanned or 1
                for row in rows:
                    row["percent"] = round(100.0 * row["count"] / total, 2)
                columns = [*stage.fields, "count", "percent"]
                chart = {"type": "bar", "x": stage.fields[0], "y": ["count"]}
            else:
                columns = [*stage.by, *(a.alias for a in stage.aggs)]
                chart = engine.stats_chart(stage.by, stage.aggs)
        res = engine.Result(rows, columns)
        res.chart = chart
        res.truncated = truncated
        # Stages after the aggregation run in Python over the (small) aggregated rows
        for st in stages[p.rest_start:]:
            res = engine.run_stage(st, res)
        truncated = res.truncated
        compiled = "sql"
    else:
        rest = stages[p.rest_start:]
        needs = _stage_fields(rest) | {f for f, _ in p.order}
        select_fields = list(_BASE_FIELDS)
        if any(f.startswith("parsed_fields") for f in needs) or not rest:
            select_fields.append("parsed_fields")
        elif any(f not in sql.COLUMNS for f in needs):
            select_fields.append("parsed_fields")  # unknown names may be parsed_fields keys
        if "raw_log" in needs:
            select_fields.append("raw_log")
        if "tags" in needs:
            select_fields.append("tags")
        # Projection/renaming stages and a trailing head don't change which rows
        # come back, so the row limit can still be applied in SQL.
        output_only = pushdown and all(
            isinstance(st, (Table, Rename)) or (isinstance(st, Head) and not st.tail) for st in rest)
        if output_only:
            heads = [st.n for st in rest if isinstance(st, Head)]
            if p.limit is not None:
                heads.append(p.limit)
            limit = min(heads) if heads else min(DEFAULT_ROWS, max_rows)
            limit = min(limit, max_rows)
            compiled = "sql"
        else:
            # A head that was pushed into SQL (p.limit) must still bound the
            # fetch, or later stages (stats, where, dedup) see too many rows.
            limit = ROW_CAP + 1 if p.limit is None else min(p.limit, ROW_CAP + 1)
            compiled = "hybrid"
        rows_raw = await store.events(p, conditions, select_fields, limit)
        scanned = int(rows_raw[0]["_matched"]) if rows_raw else 0
        rows = [{k: v for k, v in r.items() if k != "_matched"} for r in rows_raw]
        if compiled == "hybrid" and len(rows) > ROW_CAP:
            rows = rows[:ROW_CAP]
            truncated = True
        res = engine.Result(rows, list(engine.DEFAULT_COLUMNS))
        res.truncated = truncated
        for st in rest:
            res = engine.run_stage(st, res)
        truncated = res.truncated
        if compiled == "sql" and scanned > len(rows) and p.limit is None and \
                not any(isinstance(st, Head) for st in rest):
            truncated = True

    out_rows = res.rows
    if len(out_rows) > max_rows:
        out_rows = out_rows[:max_rows]
        truncated = True
    rows_json = [_redact_row({c: _jsonable(engine.get_value(r, c)) for c in res.columns}) for r in out_rows]
    pushed = [type(stages[i]).__name__.lower() for i in p.pushed]
    return {
        "columns": res.columns,
        "rows": rows_json,
        "chart": _jsonable(res.chart) if res.chart else None,
        "stats": {
            "scanned": scanned,
            "returned": len(rows_json),
            "truncated": truncated,
            "compiled": compiled,
            "pushed_down": pushed,
            "earliest": parsed.earliest.isoformat() if parsed.earliest else None,
            "latest": parsed.latest.isoformat() if parsed.latest else None,
        },
    }
