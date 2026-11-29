"""
Run pipe queries against ClickHouse.

The PostgreSQL path builds SQLAlchemy expressions for everything it pushes
down (time range, search filter, leading ``where`` stages, field access).
This module translates those same expressions into ClickHouse SQL, so both
backends push down the same work with the same semantics: case-insensitive
equality and ``contains``, ``parsed_fields`` paths read as text (strings
unquoted, other JSON values as their JSON text, JSON null as NULL), numeric
casts only for values that look like numbers.

Stages that are not pushed down run in Python (engine.py), exactly as they do
for PostgreSQL. One difference remains: with no ``sort``, ClickHouse orders
grouped text values bytewise, while PostgreSQL uses the database collation.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.sql import elements, functions, operators
from sqlalchemy.types import Float

from app.services import clickhouse as ch
from app.services.query import sql
from app.services.query.parser import Agg, Stats, Timechart, Top

SETTINGS = " SETTINGS output_format_json_quote_64bit_integers=0, max_execution_time=30"


class Unsupported(ValueError):
    pass


class Compiler:
    def __init__(self):
        self.params: dict[str, str] = {}

    def bind(self, value: Any) -> str:
        name = f"p{len(self.params)}"
        if isinstance(value, bool):
            typ, text = "Bool", "true" if value else "false"
        elif isinstance(value, int):
            typ, text = "Int64", str(value)
        elif isinstance(value, float):
            typ, text = "Float64", repr(value)
        elif isinstance(value, datetime):
            dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
            typ, text = "DateTime64(6, 'UTC')", dt.astimezone(timezone.utc).strftime(ch.TS_FMT)
        elif isinstance(value, uuid.UUID):
            typ, text = "UUID", str(value)
        elif isinstance(value, str):
            typ, text = "String", ch.escape_param(value)
        else:
            raise Unsupported(f"parameter of type {type(value).__name__}")
        self.params[name] = text
        return f"{{{name}:{typ}}}"

    def json_text(self, keys: tuple) -> str:
        path = ", ".join(self.bind(str(k)) for k in keys)
        return (f"if(JSONType(parsed_fields, {path}) = 'String', JSONExtractString(parsed_fields, {path}), "
                f"if(JSONType(parsed_fields, {path}) = 'Null', NULL, JSONExtractRaw(parsed_fields, {path})))")

    def expr(self, e: Any) -> str:  # noqa: C901 - one branch per SQL construct
        if hasattr(e, "__clause_element__"):  # ORM attribute, e.g. SecurityEvent.user
            e = e.__clause_element__()
        if isinstance(e, elements.BooleanClauseList):
            parts = [f"({self.expr(c)})" for c in e.clauses]
            if e.operator is operators.and_:
                return " AND ".join(parts) or "true"
            if e.operator is operators.or_:
                return " OR ".join(parts) or "false"
            raise Unsupported(f"boolean operator {e.operator}")
        if isinstance(e, elements.AsBoolean):
            inner = self.expr(e.element)
            if e.operator is operators.is_false:
                return f"NOT ({inner})"
            if e.operator is operators.is_true:
                return f"({inner})"
            raise Unsupported("boolean coercion")
        if isinstance(e, elements.UnaryExpression):
            if e.operator is operators.inv:
                return f"NOT ({self.expr(e.element)})"
            raise Unsupported(f"unary {e.operator or e.modifier}")
        if isinstance(e, elements.Grouping):
            return f"({self.expr(e.element)})"
        if isinstance(e, elements.ClauseList):
            return ", ".join(self.expr(c) for c in e.clauses)
        if isinstance(e, elements.BinaryExpression):
            return self.binary(e)
        if isinstance(e, elements.Cast):
            if isinstance(e.type, Float):
                return f"toFloat64OrNull({self.expr(e.clause)})"
            raise Unsupported(f"cast to {e.type}")
        if isinstance(e, elements.Case):
            whens = " ".join(f"WHEN {self.expr(c)} THEN {self.expr(v)}" for c, v in e.whens)
            other = self.expr(e.else_) if e.else_ is not None else "NULL"
            return f"CASE {whens} ELSE {other} END"
        if isinstance(e, functions.Function):
            name = e.name.lower()
            args = ", ".join(self.expr(c) for c in e.clauses)
            if name in ("lower", "coalesce", "count"):
                return f"{name}({args})"
            raise Unsupported(f"function {name}")
        if isinstance(e, elements.False_):
            return "false"
        if isinstance(e, elements.True_):
            return "true"
        if isinstance(e, elements.Null):
            return "NULL"
        if isinstance(e, elements.BindParameter):
            if e.expanding:
                return "(" + ", ".join(self.bind(v) for v in e.value) + ")"
            return self.bind(e.value)
        if isinstance(e, elements.ColumnClause):
            if e.name not in ch.COLUMNS:
                raise Unsupported(f"column {e.name}")
            return f"`{e.name}`"
        raise Unsupported(type(e).__name__)

    def binary(self, e: elements.BinaryExpression) -> str:
        op = e.operator
        if op is operators.json_path_getitem_op:
            if getattr(e.left, "name", None) != "parsed_fields":
                raise Unsupported("JSON path on a column other than parsed_fields")
            return self.json_text(tuple(e.right.value))
        left = self.expr(e.left)
        if op in (operators.ilike_op, operators.not_ilike_op, operators.like_op, operators.not_like_op):
            if e.modifiers.get("escape") not in (None, "\\"):
                raise Unsupported("LIKE escape character")
            fn = "ilike" if op in (operators.ilike_op, operators.not_ilike_op) else "like"
            out = f"{fn}({left}, {self.expr(e.right)})"
            return f"NOT {out}" if op in (operators.not_ilike_op, operators.not_like_op) else out
        if op in (operators.is_, operators.is_not):
            if not isinstance(e.right, elements.Null):
                raise Unsupported("IS with a non-NULL value")
            return f"{left} IS NULL" if op is operators.is_ else f"{left} IS NOT NULL"
        if op in (operators.in_op, operators.not_in_op):
            return f"{left} {'IN' if op is operators.in_op else 'NOT IN'} {self.expr(e.right)}"
        symbol = {operators.eq: "=", operators.ne: "!=", operators.lt: "<", operators.le: "<=",
                  operators.gt: ">", operators.ge: ">="}.get(op)
        if symbol:
            return f"{left} {symbol} {self.expr(e.right)}"
        if isinstance(op, operators.custom_op) and op.opstring == "~":
            return f"match({left}, {self.expr(e.right)})"
        raise Unsupported(f"operator {op}")


def _field(c: Compiler, path: str) -> str:
    expr = sql.field_expr(path)
    if expr is None:
        raise Unsupported(f"field {path}")
    return c.expr(expr)


def _numeric(c: Compiler, inner: str, path: str) -> str:
    if path in sql.NUMERIC_COLUMNS:
        return inner
    return f"CASE WHEN match({inner}, {c.bind(sql._NUMERIC_RE)}) THEN toFloat64OrNull({inner}) ELSE NULL END"


def _agg(c: Compiler, a: Agg, col: str) -> str:
    if a.func == "count":
        return "count()" if a.arg is None else f"count({col})"
    if a.func == "dc":
        return f"uniqExact({col})"
    if a.func in ("sum", "avg"):
        return f"{a.func}({_numeric(c, col, a.arg)})"
    if a.func in ("min", "max"):
        return f"{a.func}({col})"
    if a.func == "values":
        return f"groupUniqArray({col})"
    if a.func == "earliest":
        return f"tupleElement(argMin(tuple({col}), _ts), 1)"
    if a.func == "latest":
        return f"tupleElement(argMax(tuple({col}), _ts), 1)"
    raise Unsupported(a.func)


def _where(c: Compiler, conditions: list) -> str:
    from app.models.event import SecurityEvent
    from app.services import tenancy

    conditions = list(conditions)
    tenant = tenancy.current()
    if tenant not in (None, tenancy.ALL):
        # ClickHouse has no row-level security: the tenant filter is always added here.
        conditions.append(SecurityEvent.tenant_id == tenant)
    return " AND ".join(f"({c.expr(cond)})" for cond in conditions) or "true"


class ClickHouseBackend:
    name = "clickhouse"

    def __init__(self, client=None):
        self.client = client or ch.get_client()
        self.table = f"{ch.database()}.{ch.TABLE}"

    async def agg(self, p: sql.SqlPlan, conditions: list, group_cap: int):
        stage = p.agg_stage
        if isinstance(stage, Stats):
            by, aggs = list(stage.by), list(stage.aggs)
        elif isinstance(stage, Top):
            by, aggs = list(stage.fields), [Agg("count", None, "count")]
        else:
            by, aggs = ([stage.by] if stage.by else []), list(stage.aggs)
        c = Compiler()
        needed = list(dict.fromkeys([*by, *(a.arg for a in aggs if a.arg)]))
        names = {f: f"f{i}" for i, f in enumerate(needed)}
        inner_cols = [f"{_field(c, f)} AS {names[f]}" for f in needed] + ["`timestamp` AS _ts"]
        conds = [_where(c, list(conditions) + list(p.where))]
        for f in by:
            fe = _field(c, f)
            conds.append(f"{fe} IS NOT NULL")
            if f in sql.TEXT_COLUMNS or sql.json_path(f):
                conds.append(f"{fe} != ''")
        inner = f"SELECT {', '.join(inner_cols)} FROM {self.table} WHERE {' AND '.join(conds)}"

        groups = [f"{names[f]} AS g{i}" for i, f in enumerate(by)]
        group_keys = [f"g{i}" for i in range(len(by))]
        if isinstance(stage, Timechart):
            span = int(stage.span_seconds)
            groups.insert(0, f"toDateTime64(intDiv(toUnixTimestamp(_ts), {span}) * {span}, 6, 'UTC') AS _bucket")
            group_keys.insert(0, "_bucket")
        aggs_sql = [f"{_agg(c, a, names.get(a.arg, ''))} AS a{i}" for i, a in enumerate(aggs)]
        q = f"SELECT {', '.join([*groups, *aggs_sql, 'sum(count()) OVER () AS _matched'])} FROM ({inner})"
        if group_keys:
            q += f" GROUP BY {', '.join(group_keys)}"
        out_name = {f: f"g{i}" for i, f in enumerate(by)} | {a.alias: f"a{i}" for i, a in enumerate(aggs)}
        if isinstance(stage, Top):
            q += f" ORDER BY a0 {'ASC' if stage.rare else 'DESC'}" + "".join(f", {k} ASC" for k in group_keys)
            q += f" LIMIT {int(stage.n)}"
        elif p.order:
            q += " ORDER BY " + ", ".join(f"{out_name[f]} {'DESC' if d else 'ASC'} NULLS LAST" for f, d in p.order)
            q += f" LIMIT {int(min(p.limit, group_cap + 1) if p.limit is not None else group_cap + 1)}"
        else:
            if group_keys:
                q += " ORDER BY " + ", ".join(f"{k} ASC" for k in group_keys)
            q += f" LIMIT {int(group_cap + 1)}"
        rows = [ch.parse_row(r) for r in await self.client.query(q + SETTINGS, c.params)]
        for r in rows:
            for i, a in enumerate(aggs):
                if a.func in ("earliest", "latest", "min", "max") and a.arg in ("timestamp", "received_at") \
                        and isinstance(r.get(f"a{i}"), str):
                    r[f"a{i}"] = datetime.fromisoformat(r[f"a{i}"].replace(" ", "T")).replace(tzinfo=timezone.utc)
        return rows, by, aggs

    async def events(self, p: sql.SqlPlan, conditions: list, select_fields: list[str], limit: int):
        c = Compiler()
        cols = [f"`{f}`" for f in select_fields if f in sql.COLUMNS]
        if "parsed_fields" in select_fields:
            cols.append("parsed_fields")
        if "tags" in select_fields:
            cols.append("tags")
        cols.append("count() OVER () AS _matched")
        q = f"SELECT {', '.join(cols)} FROM {self.table} WHERE {_where(c, list(conditions) + list(p.where))}"
        order = [f"{_field(c, f)} {'DESC' if d else 'ASC'} NULLS LAST" for f, d in p.order]
        q += " ORDER BY " + ", ".join([*order, "`timestamp` DESC"]) + f" LIMIT {int(limit)}"
        return [ch.parse_row(r) for r in await self.client.query(q + SETTINGS, c.params)]
