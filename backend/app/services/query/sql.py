"""
Push pipe-query work down to PostgreSQL where the semantics are exact.

* Leading ``where`` stages whose expressions only use comparisons, in(),
  like/contains, isnull/isnotnull and and/or/not over event fields become
  part of the SQL WHERE clause.
* A following ``stats`` / ``top`` / ``rare`` / ``timechart`` whose fields are
  event columns or ``parsed_fields`` JSON paths, and whose aggregations SQL
  supports, becomes a GROUP BY over a subquery. An immediately following
  ``sort`` on its output columns and ``head`` become ORDER BY / LIMIT.
* With no aggregation, a leading ``sort`` on event fields and ``head``
  become ORDER BY / LIMIT.

User values only ever travel as bound parameters; JSON paths are bound as a
text[] path for ``#>>``. Anything else is evaluated in Python (engine.py).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import Float, String, and_, bindparam, case, cast, distinct, false, func, not_, or_, select
from sqlalchemy.dialects.postgresql import ARRAY, aggregate_order_by

from app.models.event import SecurityEvent
from app.services.query.parser import (
    Agg, Binary, Call, Expr, Field, Head, InList, Lit, Sort, Stats, Timechart, Top, Unary, Where,
)

E = SecurityEvent

COLUMNS = {
    "id": E.id, "timestamp": E.timestamp, "received_at": E.received_at,
    "source_ip": E.source_ip, "destination_ip": E.destination_ip,
    "source_port": E.source_port, "destination_port": E.destination_port,
    "hostname": E.hostname, "log_source": E.log_source, "log_type": E.log_type,
    "severity": E.severity, "category": E.category, "message": E.message,
    "raw_log": E.raw_log, "country": E.country, "user": E.user, "process": E.process,
    "action": E.action, "risk_score": E.risk_score,
}
NUMERIC_COLUMNS = {"source_port", "destination_port", "risk_score"}
TEXT_COLUMNS = {k for k in COLUMNS if k not in NUMERIC_COLUMNS and k not in ("timestamp", "received_at", "id")}
SQL_AGGS = {"count", "dc", "sum", "avg", "min", "max", "values", "earliest", "latest"}
_NUMERIC_RE = r"^\s*-?[0-9]+(\.[0-9]+)?([eE][-+]?[0-9]+)?\s*$"
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def json_path(path: str) -> Optional[list[str]]:
    if not path.startswith("parsed_fields."):
        return None
    parts = path.split(".")[1:]
    if not parts or any(p == "" for p in parts):
        return None
    return parts


def field_expr(path: str):
    """SQL expression for a field, or None if it can't be addressed in SQL."""
    if path in COLUMNS:
        return COLUMNS[path]
    parts = json_path(path)
    if parts:
        return E.parsed_fields[tuple(parts)].as_string()
    return None


def is_sql_field(path: str) -> bool:
    return field_expr(path) is not None


def _numeric(expr, path: str):
    if path in NUMERIC_COLUMNS:
        return expr
    # Only cast values that look like numbers; anything else is NULL
    return case((expr.op("~")(bindparam(None, _NUMERIC_RE)), cast(expr, Float)), else_=None)


def _escape_like(v: str) -> str:
    return v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


# ---------------------------------------------------------------------------
# WHERE expressions
# ---------------------------------------------------------------------------

def _literal(e: Expr):
    return e.value if isinstance(e, Lit) else _NO


_NO = object()


def where_clause(e: Expr):
    """Compile a where-expression to SQL, or return None if it can't be exact."""
    if isinstance(e, Unary) and e.op == "not":
        inner = where_clause(e.operand)
        # SQL: NOT NULL is NULL (row dropped). The Python engine treats a
        # comparison on a missing field as false, so `not` makes it true.
        # COALESCE keeps both engines returning the same rows.
        return None if inner is None else not_(func.coalesce(inner, false()))
    if isinstance(e, Binary) and e.op in ("and", "or"):
        left, right = where_clause(e.left), where_clause(e.right)
        if left is None or right is None:
            return None
        return and_(left, right) if e.op == "and" else or_(left, right)
    if isinstance(e, Call) and e.name in ("isnull", "isnotnull") and isinstance(e.args[0], Field):
        col = field_expr(e.args[0].path)
        if col is None:
            return None
        empty = col.is_(None)
        if e.args[0].path in TEXT_COLUMNS or json_path(e.args[0].path):
            empty = or_(col.is_(None), col == "")
        return empty if e.name == "isnull" else not_(empty)
    if isinstance(e, InList) and isinstance(e.operand, Field):
        col = field_expr(e.operand.path)
        values = [_literal(i) for i in e.items]
        if col is None or any(v is _NO or v is None for v in values):
            return None
        clause = _eq_any(col, e.operand.path, values)
        if clause is None:
            return None
        return not_(clause) if e.negate else clause
    if isinstance(e, Binary) and isinstance(e.left, Field):
        col = field_expr(e.left.path)
        value = _literal(e.right)
        if col is None or value is _NO:
            return None
        path = e.left.path
        if e.op in ("like", "contains"):
            if value is None or path not in TEXT_COLUMNS and not json_path(path):
                return None
            pattern = str(value) if e.op == "like" else f"%{_escape_like(str(value))}%"
            return col.ilike(bindparam(None, pattern), escape="\\") if e.op == "contains" \
                else col.ilike(bindparam(None, pattern))
        if e.op in ("=", "!="):
            if value is None:
                return col.is_(None) if e.op == "=" else col.isnot(None)
            clause = _eq_any(col, path, [value])
            if clause is None:
                return None
            # Python semantics: != is true for missing values too
            return clause if e.op == "=" else or_(not_(clause), col.is_(None))
        if e.op in ("<", "<=", ">", ">="):
            return _ordered(col, path, e.op, value)
    return None


def _eq_any(col, path: str, values: list):
    if path in NUMERIC_COLUMNS:
        nums = []
        for v in values:
            try:
                nums.append(float(v))
            except (TypeError, ValueError):
                return None
        return col.in_([bindparam(None, n) for n in nums]) if len(nums) > 1 else col == bindparam(None, nums[0])
    if path in ("timestamp", "received_at", "id"):
        return None
    texts = []
    for v in values:
        if isinstance(v, bool):
            texts.append("true" if v else "false")
        elif isinstance(v, float) and v.is_integer():
            texts.append(str(int(v)))
        else:
            texts.append(str(v))
    if any(_looks_numeric(t) for t in texts):
        return None  # Python compares numerically ("007" = 7); keep that exact
    lowered = [t.lower() for t in texts]
    return func.lower(col).in_([bindparam(None, t) for t in lowered]) if len(lowered) > 1 \
        else func.lower(col) == bindparam(None, lowered[0])


def _looks_numeric(t: str) -> bool:
    try:
        float(t)
        return True
    except ValueError:
        return False


def _ordered(col, path: str, op: str, value):
    if value is None or isinstance(value, bool):
        return None
    if path in ("timestamp", "received_at"):
        if isinstance(value, (int, float)):
            return None
        try:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        target, rhs = col, bindparam(None, dt)
    elif isinstance(value, (int, float)):
        target, rhs = _numeric(col, path), bindparam(None, float(value))
    else:
        return None  # string ordering differs (case folding) — leave to Python
    return {"<": target < rhs, "<=": target <= rhs, ">": target > rhs, ">=": target >= rhs}[op]


# ---------------------------------------------------------------------------
# Plans
# ---------------------------------------------------------------------------

@dataclass
class SqlPlan:
    kind: str                     # "events" | "agg"
    where: list = field(default_factory=list)
    pushed: list = field(default_factory=list)   # stage indexes executed in SQL
    rest_start: int = 0           # first stage to run in Python
    agg_stage: Any = None
    order: list = field(default_factory=list)    # [(column_name, desc)]
    limit: Optional[int] = None


def plan(stages: list) -> SqlPlan:
    p = SqlPlan(kind="events")
    i = 0
    while i < len(stages) and isinstance(stages[i], Where):
        clause = where_clause(stages[i].expr)
        if clause is None:
            break
        p.where.append(clause)
        p.pushed.append(i)
        i += 1
    if i < len(stages) and _agg_pushable(stages[i]):
        p.kind = "agg"
        p.agg_stage = stages[i]
        p.pushed.append(i)
        i += 1
        out_cols = _agg_output_columns(p.agg_stage)
        if i < len(stages) and isinstance(stages[i], Sort) and not isinstance(p.agg_stage, Timechart) \
                and all(f in out_cols for f, _ in stages[i].keys):
            p.order = list(stages[i].keys)
            p.pushed.append(i)
            i += 1
            if i < len(stages) and isinstance(stages[i], Head) and not stages[i].tail:
                p.limit = stages[i].n
                p.pushed.append(i)
                i += 1
    elif i < len(stages) and isinstance(stages[i], Sort) and all(is_sql_field(f) for f, _ in stages[i].keys):
        p.order = list(stages[i].keys)
        p.pushed.append(i)
        i += 1
        if i < len(stages) and isinstance(stages[i], Head) and not stages[i].tail:
            p.limit = stages[i].n
            p.pushed.append(i)
            i += 1
    elif i < len(stages) and isinstance(stages[i], Head) and not stages[i].tail:
        p.limit = stages[i].n
        p.pushed.append(i)
        i += 1
    p.rest_start = i
    return p


def _agg_ok(a: Agg) -> bool:
    if a.func not in SQL_AGGS:
        return False
    if a.arg is None:
        return a.func == "count"
    if not is_sql_field(a.arg):
        return False
    if a.func in ("min", "max") and json_path(a.arg):
        return False  # text vs numeric ordering differs from Python
    if a.func in ("sum", "avg") and a.arg not in NUMERIC_COLUMNS and not json_path(a.arg):
        return False
    return True


def _agg_pushable(stage) -> bool:
    if isinstance(stage, Stats):
        return all(is_sql_field(f) for f in stage.by) and all(_agg_ok(a) for a in stage.aggs)
    if isinstance(stage, Top):
        return all(is_sql_field(f) for f in stage.fields)
    if isinstance(stage, Timechart):
        return (stage.by is None or is_sql_field(stage.by)) and all(_agg_ok(a) for a in stage.aggs)
    return False


def _agg_output_columns(stage) -> set[str]:
    if isinstance(stage, Stats):
        return {*stage.by, *(a.alias for a in stage.aggs)}
    if isinstance(stage, Top):
        return {*stage.fields, "count", "percent"}
    return set()


def _agg_sql(a: Agg, sub, col_for):
    if a.func == "count" and a.arg is None:
        return func.count()
    c = col_for(a.arg)
    if a.func == "count":
        return func.count(c)
    if a.func == "dc":
        return func.count(distinct(c))
    if a.func == "sum":
        return func.sum(_numeric(c, a.arg) if a.arg not in NUMERIC_COLUMNS else c)
    if a.func == "avg":
        return func.avg(_numeric(c, a.arg) if a.arg not in NUMERIC_COLUMNS else c)
    if a.func == "min":
        return func.min(c)
    if a.func == "max":
        return func.max(c)
    if a.func == "values":
        return func.array_agg(distinct(c), type_=ARRAY(String))
    if a.func in ("earliest", "latest"):
        order = sub.c._ts.asc() if a.func == "earliest" else sub.c._ts.desc()
        return func.array_agg(aggregate_order_by(c, order), type_=ARRAY(c.type))[1]
    raise ValueError(a.func)


def build_agg_query(p: SqlPlan, base_conditions: list, group_cap: int):
    """Two-level query: inner projects the needed fields, outer aggregates."""
    stage = p.agg_stage
    if isinstance(stage, Stats):
        by, aggs = list(stage.by), list(stage.aggs)
    elif isinstance(stage, Top):
        by, aggs = list(stage.fields), [Agg("count", None, "count")]
    else:
        by = [stage.by] if stage.by else []
        aggs = list(stage.aggs)

    needed: list[str] = list(dict.fromkeys([*by, *(a.arg for a in aggs if a.arg)]))
    names = {f: f"f{i}" for i, f in enumerate(needed)}
    inner_cols = [field_expr(f).label(names[f]) for f in needed]
    inner_cols.append(E.timestamp.label("_ts"))
    conditions = list(base_conditions) + list(p.where)
    for f in by:  # rows missing a by-field are dropped (SPL semantics)
        expr = field_expr(f)
        conditions.append(expr.isnot(None))
        if f in TEXT_COLUMNS or json_path(f):
            conditions.append(expr != "")
    sub = select(*inner_cols).where(*conditions).subquery("ev")

    def col_for(f: str):
        return sub.c[names[f]]

    group_cols = [col_for(f).label(f"g{i}") for i, f in enumerate(by)]
    if isinstance(stage, Timechart):
        bucket = func.date_bin(bindparam("span", timedelta(seconds=stage.span_seconds)), sub.c._ts,
                               bindparam("origin", _EPOCH)).label("_bucket")
        group_cols.insert(0, bucket)
    agg_cols = [_agg_sql(a, sub, col_for).label(f"a{i}") for i, a in enumerate(aggs)]
    extra = [func.sum(func.count()).over().label("_matched")]
    q = select(*group_cols, *agg_cols, *extra).select_from(sub)
    if group_cols:
        q = q.group_by(*[c.element if hasattr(c, "element") else c for c in group_cols])

    out_name = {}
    for i, f in enumerate(by):
        out_name[f] = f"g{i}"
    for i, a in enumerate(aggs):
        out_name[a.alias] = f"a{i}"
    if isinstance(stage, Top):
        q = q.order_by(agg_cols[0].asc() if stage.rare else agg_cols[0].desc(),
                       *[c.asc() for c in group_cols])
        q = q.limit(stage.n)
    elif p.order:
        cols_by_label = {c.name: c for c in [*group_cols, *agg_cols]}
        order = []
        for f, desc in p.order:
            c = cols_by_label[out_name[f]]
            order.append(c.desc().nulls_last() if desc else c.asc().nulls_last())
        q = q.order_by(*order).limit(min(p.limit, group_cap + 1) if p.limit is not None else group_cap + 1)
    else:
        q = q.order_by(*[c.asc() for c in group_cols]).limit(group_cap + 1)
    return q, by, aggs


def build_events_query(p: SqlPlan, base_conditions: list, select_fields: list[str], limit: int):
    cols = []
    for f in select_fields:
        expr = COLUMNS.get(f)
        if expr is not None:
            cols.append(expr.label(f))
    if "parsed_fields" in select_fields:
        cols.append(E.parsed_fields.label("parsed_fields"))
    if "tags" in select_fields:
        cols.append(E.tags.label("tags"))
    cols.append(func.count().over().label("_matched"))
    q = select(*cols).where(*base_conditions, *p.where)
    if p.order:
        order = []
        for f, desc in p.order:
            c = field_expr(f)
            order.append(c.desc().nulls_last() if desc else c.asc().nulls_last())
        q = q.order_by(*order, E.timestamp.desc())
    else:
        q = q.order_by(E.timestamp.desc())
    return q.limit(limit)
