"""
In-Python evaluation of pipe-query expressions and stages.

Used for everything the SQL compiler cannot push down, and for
post-aggregation stages (which run over small result sets). Rows are plain
dicts; event rows carry the SecurityEvent columns plus ``parsed_fields``.
"""
from __future__ import annotations

import math
import re
from collections import Counter, OrderedDict
from datetime import datetime, timezone
from typing import Any, Iterable, Optional

from app.services.detection.evaluator import resolve_field
from app.services.query.parser import (
    Agg, Binary, Call, Dedup, Eval, Expr, Field, Head, InList, Lit, QueryError, Rename,
    Sort, Stats, Table, Timechart, Top, Unary, Where,
)

MAX_VALUES = 100          # values() keeps at most this many distinct values
MAX_STRING = 10_000       # strings are truncated before like/contains matching
MAX_GROUPS = 10_000
MAX_BUCKETS = 2_000
MAX_SERIES = 10

DEFAULT_COLUMNS = ["timestamp", "log_type", "severity", "source_ip", "user", "action", "message"]


# ---------------------------------------------------------------------------
# Value helpers
# ---------------------------------------------------------------------------

def get_value(row: dict, path: str) -> Any:
    if path in row:
        return row[path]
    values = resolve_field(row, path)
    if not values:
        return None
    return values[0] if len(values) == 1 else values


def to_number(v: Any) -> Optional[float]:
    if isinstance(v, bool):
        return float(v)
    if isinstance(v, (int, float)):
        return None if isinstance(v, float) and math.isnan(v) else float(v)
    if isinstance(v, str):
        s = v.strip()
        if not s:
            return None
        try:
            return float(s)
        except ValueError:
            return None
    return None


def _to_datetime(v: Any) -> Optional[datetime]:
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    if isinstance(v, str):
        try:
            dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
        except ValueError:
            return None
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return None


def to_text(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    if isinstance(v, datetime):
        return v.isoformat()
    return str(v)


def _like_regex(pattern: str) -> re.Pattern:
    out = []
    for ch in pattern:
        if ch == "%":
            out.append(".*")
        elif ch == "_":
            out.append(".")
        else:
            out.append(re.escape(ch))
    return re.compile("^" + "".join(out) + "$", re.IGNORECASE | re.DOTALL)


def _compare(op: str, a: Any, b: Any) -> bool:
    if isinstance(a, list):
        return any(_compare(op, x, b) for x in a)
    if a is None or b is None:
        if op == "=":
            return a is None and b is None
        if op == "!=":
            return not (a is None and b is None)
        return False
    if isinstance(a, datetime) or isinstance(b, datetime):
        da, db = _to_datetime(a), _to_datetime(b)
        if da is not None and db is not None:
            return _ordered(op, da, db)
    na, nb = to_number(a), to_number(b)
    if na is not None and nb is not None:
        return _ordered(op, na, nb)
    if op not in ("=", "!=") and (na is None) != (nb is None):
        return False  # ordering a number against a non-number is never true
    # Strings compare case-insensitively (user=Alice matches alice)
    return _ordered(op, to_text(a).lower(), to_text(b).lower())


def _ordered(op: str, a: Any, b: Any) -> bool:
    if op == "=":
        return a == b
    if op == "!=":
        return a != b
    if op == "<":
        return a < b
    if op == "<=":
        return a <= b
    if op == ">":
        return a > b
    if op == ">=":
        return a >= b
    raise QueryError(f"unsupported comparison {op}")


def truthy(v: Any) -> bool:
    if isinstance(v, list):
        return any(truthy(x) for x in v)
    if v is None:
        return False
    if isinstance(v, str):
        return v != "" and v.lower() != "false"
    return bool(v)


# ---------------------------------------------------------------------------
# Expression evaluation
# ---------------------------------------------------------------------------

def evaluate(e: Expr, row: dict) -> Any:
    if isinstance(e, Lit):
        return e.value
    if isinstance(e, Field):
        return get_value(row, e.path)
    if isinstance(e, Unary):
        v = evaluate(e.operand, row)
        if e.op == "not":
            return not truthy(v)
        n = to_number(v)
        return None if n is None else -n
    if isinstance(e, InList):
        v = evaluate(e.operand, row)
        hit = any(_compare("=", v, evaluate(it, row)) for it in e.items)
        return not hit if e.negate else hit
    if isinstance(e, Call):
        return _call(e, row)
    assert isinstance(e, Binary)
    op = e.op
    if op == "and":
        return truthy(evaluate(e.left, row)) and truthy(evaluate(e.right, row))
    if op == "or":
        return truthy(evaluate(e.left, row)) or truthy(evaluate(e.right, row))
    a = evaluate(e.left, row)
    b = evaluate(e.right, row)
    if op in ("=", "!=", "<", "<=", ">", ">="):
        return _compare(op, a, b)
    if op == "like":
        pat = _like_regex(to_text(b))
        vals = a if isinstance(a, list) else [a]
        return any(v is not None and pat.match(to_text(v)[:MAX_STRING]) for v in vals)
    if op == "contains":
        needle = to_text(b).lower()
        vals = a if isinstance(a, list) else [a]
        return any(v is not None and needle in to_text(v)[:MAX_STRING].lower() for v in vals)
    if a is None or b is None:
        return None
    if op == "+":
        na, nb = to_number(a), to_number(b)
        if na is not None and nb is not None and not isinstance(a, str) and not isinstance(b, str):
            return _num_out(na + nb)
        return (to_text(a) + to_text(b))[:MAX_STRING]
    na, nb = to_number(a), to_number(b)
    if na is None or nb is None:
        return None
    if op == "-":
        return _num_out(na - nb)
    if op == "*":
        return _num_out(na * nb)
    if op == "/":
        return None if nb == 0 else _num_out(na / nb)
    raise QueryError(f"unsupported operator {op}")


def _num_out(x: float) -> Any:
    return int(x) if x.is_integer() and abs(x) < 2**53 else round(x, 6)


def _call(e: Call, row: dict) -> Any:
    name = e.name
    if name == "if":
        return evaluate(e.args[1], row) if truthy(evaluate(e.args[0], row)) else evaluate(e.args[2], row)
    if name == "coalesce":
        for a in e.args:
            v = evaluate(a, row)
            if v not in (None, ""):
                return v
        return None
    args = [evaluate(a, row) for a in e.args]
    v = args[0]
    if name == "isnull":
        return v is None or v == ""
    if name == "isnotnull":
        return not (v is None or v == "")
    if name == "concat":
        return "".join(to_text(a) for a in args)[:MAX_STRING]
    if v is None:
        return None
    if name == "lower":
        return to_text(v).lower()
    if name == "upper":
        return to_text(v).upper()
    if name == "len":
        return len(v) if isinstance(v, list) else len(to_text(v))
    if name == "tostring":
        return to_text(v)
    if name == "tonumber":
        n = to_number(v)
        return None if n is None else _num_out(n)
    if name == "round":
        n = to_number(v)
        digits = int(to_number(args[1]) or 0) if len(args) > 1 else 0
        return None if n is None else _num_out(round(n, max(0, min(digits, 10))))
    if name == "substr":
        s = to_text(v)
        start = int(to_number(args[1]) or 1)
        length = int(to_number(args[2])) if len(args) > 2 and to_number(args[2]) is not None else None
        begin = max(start - 1, 0)  # 1-based like SPL
        return s[begin:] if length is None else s[begin:begin + max(length, 0)]
    raise QueryError(f"unknown function {name}")


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------

def _sort_key(v: Any):
    """Total ordering across mixed types: None last, numbers before strings."""
    if v is None:
        return (2, 0, "")
    if isinstance(v, datetime):
        return (0, _to_datetime(v).timestamp(), "")
    n = to_number(v)
    if n is not None and not isinstance(v, (list, dict)):
        return (0, n, "")
    return (1, 0, to_text(v).lower())


def aggregate(agg: Agg, rows: list[dict]) -> Any:
    f = agg.func
    if f == "count" and agg.arg is None:
        return len(rows)
    vals = [get_value(r, agg.arg) for r in rows]
    flat: list = []
    for v in vals:
        if isinstance(v, list):
            flat.extend(x for x in v if x is not None)
        elif v is not None and v != "":
            flat.append(v)
    if f == "count":
        return len(flat)
    if f == "dc":
        return len({to_text(v) for v in flat})
    if f == "values":
        return sorted({to_text(v) for v in flat}, key=str.lower)[:MAX_VALUES]
    if f in ("sum", "avg"):
        nums = [n for n in (to_number(v) for v in flat) if n is not None]
        if not nums:
            return None
        total = sum(nums)
        return _num_out(total) if f == "sum" else _num_out(total / len(nums))
    if f in ("min", "max"):
        if not flat:
            return None
        pick = min if f == "min" else max
        return pick(flat, key=_sort_key)
    if f in ("earliest", "latest"):
        timed = [(r.get("timestamp"), get_value(r, agg.arg)) for r in rows]
        timed = [(t, v) for t, v in timed if t is not None and v not in (None, "")]
        if not timed:
            return None
        timed.sort(key=lambda tv: _sort_key(tv[0]))
        return timed[0][1] if f == "earliest" else timed[-1][1]
    raise QueryError(f"unknown aggregation {f}")


def _group_key(row: dict, by: list[str]) -> Optional[tuple]:
    key = []
    for f in by:
        v = get_value(row, f)
        if v is None or v == "":
            return None  # rows missing a by-field are dropped, as in SPL
        key.append(to_text(v) if isinstance(v, (list, dict)) else v)
    return tuple(key)


# ---------------------------------------------------------------------------
# Stage execution
# ---------------------------------------------------------------------------

class Result:
    def __init__(self, rows: list[dict], columns: list[str]):
        self.rows = rows
        self.columns = columns
        self.truncated = False
        self.chart: Optional[dict] = None


def _dedupe_cols(cols: Iterable[str]) -> list[str]:
    return list(OrderedDict.fromkeys(cols))


def run_stage(stage, res: Result) -> Result:
    rows, cols = res.rows, res.columns
    if isinstance(stage, Where):
        res.rows = [r for r in rows if truthy(evaluate(stage.expr, r))]
        return res
    if isinstance(stage, Eval):
        for r in rows:
            for name, expr in stage.assignments:
                r[name] = evaluate(expr, r)
        res.columns = _dedupe_cols([*cols, *(n for n, _ in stage.assignments)])
        return res
    if isinstance(stage, Stats):
        res.rows, res.truncated = stats_rows(stage.aggs, stage.by, rows, res.truncated)
        res.columns = [*stage.by, *(a.alias for a in stage.aggs)]
        res.chart = stats_chart(stage.by, stage.aggs)
        return res
    if isinstance(stage, Top):
        res.rows = top_rows(stage, rows)
        res.columns = [*stage.fields, "count", "percent"]
        res.chart = {"type": "bar", "x": stage.fields[0], "y": ["count"]}
        return res
    if isinstance(stage, Timechart):
        out = timechart_rows(stage, rows)
        res.rows, res.columns, res.chart = out
        return res
    if isinstance(stage, Sort):
        for f, desc in reversed(stage.keys):
            present = [r for r in rows if get_value(r, f) is not None]
            missing = [r for r in rows if get_value(r, f) is None]
            present.sort(key=lambda r: _sort_key(get_value(r, f)), reverse=desc)
            rows = present + missing
        res.rows = rows
        return res
    if isinstance(stage, Head):
        res.rows = rows[-stage.n:] if stage.tail and stage.n else ([] if stage.tail else rows[:stage.n])
        return res
    if isinstance(stage, Table):
        if stage.exclude:
            drop = set(stage.fields)
            res.columns = [c for c in cols if c not in drop]
        else:
            for r in rows:
                for f in stage.fields:
                    if f not in r:
                        r[f] = get_value(r, f)
            res.columns = _dedupe_cols(stage.fields)
        return res
    if isinstance(stage, Rename):
        mapping = dict(stage.pairs)
        for r in rows:
            for old, new in stage.pairs:
                if old in r or "." in old:
                    r[new] = r.pop(old) if old in r else get_value(r, old)
        res.columns = _dedupe_cols(mapping.get(c, c) for c in cols)
        if res.chart:
            res.chart = _rename_chart(res.chart, mapping)
        return res
    if isinstance(stage, Dedup):
        seen = set()
        out = []
        for r in rows:
            key = tuple(to_text(get_value(r, f)) for f in stage.fields)
            if key in seen:
                continue
            seen.add(key)
            out.append(r)
        res.rows = out
        return res
    raise QueryError(f"unsupported stage {type(stage).__name__}")


def stats_rows(aggs: list[Agg], by: list[str], rows: list[dict], truncated: bool = False):
    if not by:
        return [{a.alias: aggregate(a, rows) for a in aggs}], truncated
    groups: "OrderedDict[tuple, list]" = OrderedDict()
    for r in rows:
        key = _group_key(r, by)
        if key is None:
            continue
        if key not in groups and len(groups) >= MAX_GROUPS:
            truncated = True
            continue
        groups.setdefault(key, []).append(r)
    out = []
    for key in sorted(groups, key=lambda k: tuple(_sort_key(x) for x in k)):
        row = dict(zip(by, key))
        for a in aggs:
            row[a.alias] = aggregate(a, groups[key])
        out.append(row)
    return out, truncated


def stats_chart(by: list[str], aggs: list[Agg]) -> Optional[dict]:
    numeric = [a.alias for a in aggs if a.func in ("count", "dc", "sum", "avg", "min", "max")]
    if not numeric:
        return None
    if not by:
        return {"type": "bar", "x": None, "y": numeric}
    return {"type": "bar", "x": by[0], "y": numeric}


def _rename_chart(chart: dict, mapping: dict) -> dict:
    chart = dict(chart)
    if chart.get("x") in mapping:
        chart["x"] = mapping[chart["x"]]
    if chart.get("y"):
        chart["y"] = [mapping.get(y, y) for y in chart["y"]]
    if chart.get("series"):
        chart["series"] = [mapping.get(y, y) for y in chart["series"]]
    return chart


def top_rows(stage: Top, rows: list[dict]) -> list[dict]:
    counts: Counter = Counter()
    for r in rows:
        key = _group_key(r, stage.fields)
        if key is not None:
            counts[key] += 1
    total = sum(counts.values()) or 1
    # most (top) or least (rare) frequent first; ties broken by value
    sign = 1 if stage.rare else -1
    items = sorted(counts.items(), key=lambda kv: (sign * kv[1], tuple(_sort_key(x) for x in kv[0])))
    out = []
    for key, n in items[:stage.n]:
        row = dict(zip(stage.fields, key))
        row["count"] = n
        row["percent"] = round(100.0 * n / total, 2)
        out.append(row)
    return out


def bucket_start(ts: datetime, span: int) -> datetime:
    epoch = int(_to_datetime(ts).timestamp())
    return datetime.fromtimestamp(epoch - epoch % span, tz=timezone.utc)


def timechart_rows(stage: Timechart, rows: list[dict]):
    buckets: dict[datetime, list] = {}
    for r in rows:
        ts = r.get("timestamp")
        if ts is None:
            continue
        buckets.setdefault(bucket_start(ts, stage.span_seconds), []).append(r)
    cells: dict[tuple, Any] = {}
    if stage.by:
        agg = stage.aggs[0]
        for b, brs in buckets.items():
            per: dict[str, list] = {}
            for r in brs:
                v = get_value(r, stage.by)
                per.setdefault(to_text(v) if v not in (None, "") else "NULL", []).append(r)
            for series, srs in per.items():
                cells[(b, series)] = aggregate(agg, srs)
        return pivot_timechart(stage, cells)
    for b, brs in buckets.items():
        for a in stage.aggs:
            cells[(b, a.alias)] = aggregate(a, brs)
    return pivot_timechart(stage, cells)


def pivot_timechart(stage: Timechart, cells: dict[tuple, Any]):
    """cells: {(bucket_datetime, series_name): value} → (rows, columns, chart)."""
    if stage.by:
        totals: Counter = Counter()
        for (_, s), v in cells.items():
            totals[s] += to_number(v) or 0
        top = [s for s, _ in totals.most_common(MAX_SERIES)]
        other = set(totals) - set(top)
        series = sorted(top, key=str.lower) + (["OTHER"] if other else [])
        merged: dict[tuple, Any] = {}
        for (b, s), v in cells.items():
            name = s if s in top else "OTHER"
            if name == "OTHER":
                merged[(b, name)] = (to_number(merged.get((b, name))) or 0) + (to_number(v) or 0)
            else:
                merged[(b, name)] = v
        cells = merged
    else:
        series = [a.alias for a in stage.aggs]
    times = sorted({b for b, _ in cells})
    if times:
        span = stage.span_seconds
        start, end = times[0].timestamp(), times[-1].timestamp()
        n = int((end - start) // span) + 1
        if n <= MAX_BUCKETS:
            times = [datetime.fromtimestamp(start + i * span, tz=timezone.utc) for i in range(n)]
    zero_fill = stage.aggs[0].func in ("count", "dc", "sum")
    rows = []
    for t in times:
        row = {"_time": t}
        for s in series:
            v = cells.get((t, s))
            row[s] = (0 if zero_fill else None) if v is None else v
        rows.append(row)
    chart = {"type": "timechart", "x": "_time", "series": series, "span_seconds": stage.span_seconds}
    return rows, ["_time", *series], chart
