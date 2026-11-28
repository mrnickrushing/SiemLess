"""
Pipe query language parser.

    <filter> [| <command> ...]*

The filter is the existing /search syntax (``field:value``, free text,
AND/OR/NOT, parentheses) plus inline ``earliest=-24h`` / ``latest=...``.
Commands after each ``|``:

    where <expr>
    eval <name> = <expr> [, <name> = <expr>]*
    stats <agg> [as <alias>] [, <agg> [as <alias>]]* [by <field>[, <field>]*]
    timechart [span=<n><s|m|h|d>] <agg> [as <alias>] [by <field>]
    sort [+|-]<field>[, ...]        (or "<field> desc")
    head [<n>]  /  tail [<n>]
    table <field>[, ...]  /  fields [-] <field>[, ...]
    rename <field> as <name>[, ...]
    dedup <field>[, ...]
    top [<n>] <field>[, <field>]  /  rare [<n>] <field>[, <field>]

Aggregations: count() count(f) dc(f) sum(f) avg(f) min(f) max(f) values(f)
earliest(f) latest(f).

Expressions: literals ("str", 'str', 12, 1.5, true, false, null), field refs
(``user``, ``parsed_fields.userIdentity.type``), ``+ - * /`` (``+`` also
concatenates strings), comparisons ``= == != < <= > >=``, ``like``,
``contains``, ``in (...)``, ``and or not``, parentheses and functions
``if lower upper len coalesce concat round substr tostring tonumber isnull
isnotnull``.

Every error is a :class:`QueryError` carrying the character position of the
offending token in the original query, so the API can point at it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Optional, Union

MAX_QUERY_LEN = 2000
MAX_STAGES = 15
MAX_EXPR_DEPTH = 32
MAX_HEAD = 10_000

AGG_FUNCS = {"count", "dc", "sum", "avg", "min", "max", "values", "earliest", "latest"}
SCALAR_FUNCS = {
    "if": (3, 3), "lower": (1, 1), "upper": (1, 1), "len": (1, 1), "coalesce": (1, 8),
    "concat": (1, 16), "round": (1, 2), "substr": (2, 3), "tostring": (1, 1),
    "tonumber": (1, 1), "isnull": (1, 1), "isnotnull": (1, 1),
}
COMMANDS = {"where", "eval", "stats", "timechart", "sort", "head", "tail", "table",
            "fields", "rename", "dedup", "top", "rare"}
_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SPAN_RE = re.compile(r"^(\d+)([smhdw])$")
_REL_TIME_RE = re.compile(r"^-(\d+)([smhdw])$")
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


class QueryError(ValueError):
    """A query the user can fix. ``position`` is a 0-based offset into the query."""

    def __init__(self, message: str, position: int = 0, token: str = "") -> None:
        super().__init__(message)
        self.message = message
        self.position = position
        self.token = token

    def as_dict(self) -> dict:
        return {"error": self.message, "position": self.position, "token": self.token}


# ---------------------------------------------------------------------------
# AST
# ---------------------------------------------------------------------------

@dataclass
class Lit:
    value: Any


@dataclass
class Field:
    path: str


@dataclass
class Unary:
    op: str  # "not" | "-"
    operand: "Expr"


@dataclass
class Binary:
    op: str  # and or = != < <= > >= + - * / like contains
    left: "Expr"
    right: "Expr"


@dataclass
class InList:
    operand: "Expr"
    items: list
    negate: bool = False


@dataclass
class Call:
    name: str
    args: list


Expr = Union[Lit, Field, Unary, Binary, InList, Call]


@dataclass
class Agg:
    func: str
    arg: Optional[str]  # field path, None for count()
    alias: str


@dataclass
class Where:
    expr: Expr
    pos: int = 0


@dataclass
class Eval:
    assignments: list  # [(name, Expr)]
    pos: int = 0


@dataclass
class Stats:
    aggs: list
    by: list
    pos: int = 0


@dataclass
class Timechart:
    span_seconds: int
    aggs: list
    by: Optional[str]
    pos: int = 0


@dataclass
class Sort:
    keys: list  # [(field, descending)]
    pos: int = 0


@dataclass
class Head:
    n: int
    tail: bool = False
    pos: int = 0


@dataclass
class Table:
    fields: list
    exclude: bool = False
    pos: int = 0


@dataclass
class Rename:
    pairs: list  # [(old, new)]
    pos: int = 0


@dataclass
class Dedup:
    fields: list
    pos: int = 0


@dataclass
class Top:
    fields: list
    n: int = 10
    rare: bool = False
    pos: int = 0


Stage = Union[Where, Eval, Stats, Timechart, Sort, Head, Table, Rename, Dedup, Top]


@dataclass
class ParsedQuery:
    filter_text: str
    stages: list = field(default_factory=list)
    earliest: Optional[datetime] = None
    latest: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Lexer
# ---------------------------------------------------------------------------

@dataclass
class Tok:
    kind: str  # IDENT NUMBER STRING OP EOF
    value: str
    pos: int


_OPS = ("==", "!=", "<=", ">=", "<", ">", "=", "+", "-", "*", "/", ",", "(", ")")


def tokenize(text: str, base: int = 0) -> list[Tok]:
    toks: list[Tok] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch in "\"'":
            j = i + 1
            buf = []
            while j < n and text[j] != ch:
                if text[j] == "\\" and j + 1 < n:
                    buf.append(text[j + 1])
                    j += 2
                    continue
                buf.append(text[j])
                j += 1
            if j >= n:
                raise QueryError("unterminated string", base + i, text[i:i + 20])
            toks.append(Tok("STRING", "".join(buf), base + i))
            i = j + 1
            continue
        if ch.isdigit() or (ch == "." and i + 1 < n and text[i + 1].isdigit()):
            m = re.match(r"\d*\.?\d+(?:[eE][+-]?\d+)?", text[i:])
            assert m is not None
            end = i + m.end()
            # a number glued to letters is an identifier-ish token like 1h
            m2 = re.match(r"[A-Za-z_]+", text[end:])
            if m2:
                toks.append(Tok("IDENT", text[i:end + m2.end()], base + i))
                i = end + m2.end()
                continue
            toks.append(Tok("NUMBER", m.group(0), base + i))
            i = end
            continue
        if ch.isalpha() or ch in "_@":
            # Field names may contain '.', '/', '-' and '@' (e.g. Kubernetes
            # annotation keys), so write subtraction with spaces: "a - b".
            m = re.match(r"[A-Za-z_@][A-Za-z0-9_.@/\-]*", text[i:])
            assert m is not None
            word = m.group(0).rstrip("-./")
            toks.append(Tok("IDENT", word, base + i))
            i += len(word)
            continue
        for op in _OPS:
            if text.startswith(op, i):
                toks.append(Tok("OP", op, base + i))
                i += len(op)
                break
        else:
            raise QueryError(f"unexpected character {ch!r}", base + i, ch)
    toks.append(Tok("EOF", "", base + n))
    return toks


# ---------------------------------------------------------------------------
# Pipeline splitting
# ---------------------------------------------------------------------------

def split_pipeline(q: str) -> list[tuple[str, int]]:
    """Split on ``|`` outside quotes. Returns [(segment, start_offset)]."""
    segments = []
    start = 0
    quote = None
    for i, ch in enumerate(q):
        if quote:
            if ch == "\\":
                continue
            if ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
        elif ch == "|":
            segments.append((q[start:i], start))
            start = i + 1
    if quote:
        raise QueryError("unterminated string", q.find(quote), quote)
    segments.append((q[start:], start))
    return segments


def _parse_time(value: str, pos: int, now: datetime) -> datetime:
    if value.lower() == "now":
        return now
    m = _REL_TIME_RE.match(value)
    if m:
        return now - timedelta(seconds=int(m.group(1)) * _UNIT_SECONDS[m.group(2)])
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise QueryError(f"cannot parse time {value!r} (use -24h, -7d, now or ISO-8601)", pos, value)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


_TIME_TERM_RE = re.compile(r"(?<![\w:])(earliest|latest)\s*=\s*(\S+)", re.IGNORECASE)


def _extract_time(filter_text: str, base: int, now: datetime):
    earliest = latest = None
    for m in _TIME_TERM_RE.finditer(filter_text):
        when = _parse_time(m.group(2), base + m.start(2), now)
        if m.group(1).lower() == "earliest":
            earliest = when
        else:
            latest = when
    cleaned = _TIME_TERM_RE.sub(" ", filter_text).strip()
    return cleaned, earliest, latest


# ---------------------------------------------------------------------------
# Stage parser
# ---------------------------------------------------------------------------

class _StageParser:
    def __init__(self, toks: list[Tok]):
        self.toks = toks
        self.i = 0
        self.depth = 0

    # -- helpers --------------------------------------------------------
    @property
    def tok(self) -> Tok:
        return self.toks[self.i]

    def at(self, kind: str, value: Optional[str] = None) -> bool:
        t = self.tok
        if t.kind != kind:
            return False
        if value is None:
            return True
        return t.value.lower() == value if kind == "IDENT" else t.value == value

    def take(self) -> Tok:
        t = self.tok
        self.i += 1
        return t

    def expect(self, kind: str, value: Optional[str] = None, what: str = "") -> Tok:
        if not self.at(kind, value):
            want = what or (repr(value) if value else kind.lower())
            got = self.tok.value or "end of stage"
            raise QueryError(f"expected {want}, got {got!r}", self.tok.pos, self.tok.value)
        return self.take()

    def end(self) -> None:
        if not self.at("EOF"):
            raise QueryError(f"unexpected {self.tok.value!r}", self.tok.pos, self.tok.value)

    def name(self, what: str = "field name") -> str:
        t = self.expect("IDENT", what=what)
        return t.value

    def int_value(self, what: str) -> int:
        t = self.expect("NUMBER", what=what)
        try:
            v = int(float(t.value))
        except ValueError:
            raise QueryError(f"{what} must be an integer", t.pos, t.value)
        if v < 0 or v > MAX_HEAD:
            raise QueryError(f"{what} must be between 0 and {MAX_HEAD}", t.pos, t.value)
        return v

    def field_list(self) -> list[str]:
        out = [self.name()]
        while self.at("OP", ","):
            self.take()
            out.append(self.name())
        return out

    # -- expressions ----------------------------------------------------
    def expr(self) -> Expr:
        self.depth += 1
        if self.depth > MAX_EXPR_DEPTH:
            raise QueryError("expression nested too deeply", self.tok.pos, self.tok.value)
        try:
            return self.or_expr()
        finally:
            self.depth -= 1

    def or_expr(self) -> Expr:
        left = self.and_expr()
        while self.at("IDENT", "or"):
            self.take()
            left = Binary("or", left, self.and_expr())
        return left

    def and_expr(self) -> Expr:
        left = self.not_expr()
        while self.at("IDENT", "and"):
            self.take()
            left = Binary("and", left, self.not_expr())
        return left

    def not_expr(self) -> Expr:
        if self.at("IDENT", "not"):
            self.take()
            return Unary("not", self.not_expr())
        return self.comparison()

    def comparison(self) -> Expr:
        left = self.additive()
        if self.tok.kind == "OP" and self.tok.value in ("=", "==", "!=", "<", "<=", ">", ">="):
            op = self.take().value
            return Binary("=" if op == "==" else op, left, self.additive())
        negate = False
        if self.at("IDENT", "not") and self.toks[self.i + 1].kind == "IDENT" and \
                self.toks[self.i + 1].value.lower() in ("in", "like", "contains"):
            self.take()
            negate = True
        if self.at("IDENT", "like") or self.at("IDENT", "contains"):
            op = self.take().value.lower()
            node: Expr = Binary(op, left, self.additive())
            return Unary("not", node) if negate else node
        if self.at("IDENT", "in"):
            self.take()
            self.expect("OP", "(")
            items = [self.additive()]
            while self.at("OP", ","):
                self.take()
                items.append(self.additive())
            self.expect("OP", ")")
            if len(items) > 200:
                raise QueryError("in() accepts at most 200 values", self.tok.pos)
            return InList(left, items, negate)
        if negate:
            raise QueryError("expected in, like or contains after not", self.tok.pos, self.tok.value)
        return left

    def additive(self) -> Expr:
        left = self.multiplicative()
        while self.tok.kind == "OP" and self.tok.value in ("+", "-"):
            op = self.take().value
            left = Binary(op, left, self.multiplicative())
        return left

    def multiplicative(self) -> Expr:
        left = self.unary()
        while self.tok.kind == "OP" and self.tok.value in ("*", "/"):
            op = self.take().value
            left = Binary(op, left, self.unary())
        return left

    def unary(self) -> Expr:
        if self.at("OP", "-"):
            self.take()
            return Unary("-", self.unary())
        return self.atom()

    def atom(self) -> Expr:
        t = self.tok
        if t.kind == "NUMBER":
            self.take()
            return Lit(float(t.value) if any(c in t.value for c in ".eE") else int(t.value))
        if t.kind == "STRING":
            self.take()
            return Lit(t.value)
        if self.at("OP", "("):
            self.take()
            e = self.expr()
            self.expect("OP", ")")
            return e
        if t.kind == "IDENT":
            self.take()
            low = t.value.lower()
            if low in ("true", "false"):
                return Lit(low == "true")
            if low == "null":
                return Lit(None)
            if self.at("OP", "("):
                if low not in SCALAR_FUNCS:
                    hint = " (aggregations belong in stats/timechart)" if low in AGG_FUNCS else ""
                    raise QueryError(f"unknown function {t.value!r}{hint}", t.pos, t.value)
                self.take()
                args: list = []
                if not self.at("OP", ")"):
                    args.append(self.expr())
                    while self.at("OP", ","):
                        self.take()
                        args.append(self.expr())
                self.expect("OP", ")")
                lo, hi = SCALAR_FUNCS[low]
                if not lo <= len(args) <= hi:
                    raise QueryError(f"{low}() takes {lo}-{hi} arguments, got {len(args)}", t.pos, t.value)
                return Call(low, args)
            return Field(t.value)
        raise QueryError(f"expected a value, got {t.value or 'end of stage'!r}", t.pos, t.value)

    # -- aggregations -----------------------------------------------------
    def agg(self) -> Agg:
        t = self.expect("IDENT", what="aggregation such as count() or dc(field)")
        func = t.value.lower()
        if func not in AGG_FUNCS:
            raise QueryError(f"unknown aggregation {t.value!r}; use one of {', '.join(sorted(AGG_FUNCS))}",
                             t.pos, t.value)
        arg = None
        if self.at("OP", "("):
            self.take()
            if not self.at("OP", ")"):
                arg = self.name()
            self.expect("OP", ")")
        if arg is None and func != "count":
            raise QueryError(f"{func}() needs a field, e.g. {func}(user)", t.pos, t.value)
        alias = func if arg is None else f"{func}({arg})"
        if self.at("IDENT", "as"):
            self.take()
            alias = self.name("alias")
            if not _NAME_RE.match(alias):
                raise QueryError("alias must be a simple name", self.toks[self.i - 1].pos, alias)
        return Agg(func, arg, alias)

    def aggs(self) -> list[Agg]:
        out = [self.agg()]
        while self.at("OP", ","):
            self.take()
            out.append(self.agg())
        aliases = [a.alias for a in out]
        if len(set(aliases)) != len(aliases):
            raise QueryError("duplicate output column; use 'as' to name aggregations", self.tok.pos)
        return out

    # -- commands -----------------------------------------------------------
    def stage(self) -> Stage:
        t = self.expect("IDENT", what="a command")
        cmd = t.value.lower()
        pos = t.pos
        if cmd not in COMMANDS:
            raise QueryError(f"unknown command {t.value!r}; available: {', '.join(sorted(COMMANDS))}",
                             t.pos, t.value)
        if cmd == "where":
            if self.at("EOF"):
                raise QueryError("where needs an expression", self.tok.pos)
            st: Stage = Where(self.expr(), pos)
        elif cmd == "eval":
            assignments = []
            while True:
                nt = self.expect("IDENT", what="field name to assign")
                if not _NAME_RE.match(nt.value):
                    raise QueryError("eval target must be a simple name (letters, digits, _)", nt.pos, nt.value)
                self.expect("OP", "=")
                assignments.append((nt.value, self.expr()))
                if not self.at("OP", ","):
                    break
                self.take()
            st = Eval(assignments, pos)
        elif cmd == "stats":
            aggs = self.aggs()
            by = []
            if self.at("IDENT", "by"):
                self.take()
                by = self.field_list()
            if len(by) > 5:
                raise QueryError("stats supports at most 5 by-fields", pos)
            st = Stats(aggs, by, pos)
        elif cmd == "timechart":
            span = 3600
            if self.at("IDENT", "span"):
                self.take()
                self.expect("OP", "=")
                vt = self.take()
                m = _SPAN_RE.match(vt.value)
                if not m:
                    raise QueryError("span must look like 5m, 1h or 1d", vt.pos, vt.value)
                span = int(m.group(1)) * _UNIT_SECONDS[m.group(2)]
                if span < 60:
                    raise QueryError("span must be at least 1m", vt.pos, vt.value)
            aggs = self.aggs() if not self.at("EOF") and not self.at("IDENT", "by") else [Agg("count", None, "count")]
            by = None
            if self.at("IDENT", "by"):
                self.take()
                by = self.name()
            if by and len(aggs) > 1:
                raise QueryError("timechart ... by <field> takes a single aggregation", pos)
            st = Timechart(span, aggs, by, pos)
        elif cmd == "sort":
            keys = []
            while True:
                desc = False
                if self.at("OP", "-") or self.at("OP", "+"):
                    desc = self.take().value == "-"
                f = self.name()
                if self.at("IDENT", "desc") or self.at("IDENT", "asc"):
                    desc = self.take().value.lower() == "desc"
                keys.append((f, desc))
                if not self.at("OP", ","):
                    break
                self.take()
            st = Sort(keys, pos)
        elif cmd in ("head", "tail"):
            n = 10
            if self.at("NUMBER"):
                n = self.int_value(f"{cmd} count")
            st = Head(n, cmd == "tail", pos)
        elif cmd in ("table", "fields"):
            exclude = False
            if cmd == "fields" and self.at("OP", "-"):
                self.take()
                exclude = True
            elif cmd == "fields" and self.at("OP", "+"):
                self.take()
            st = Table(self.field_list(), exclude, pos)
        elif cmd == "rename":
            pairs = []
            while True:
                old = self.name()
                self.expect("IDENT", "as")
                new = self.name("new name")
                pairs.append((old, new))
                if not self.at("OP", ","):
                    break
                self.take()
            st = Rename(pairs, pos)
        elif cmd == "dedup":
            st = Dedup(self.field_list(), pos)
        else:  # top / rare
            n = 10
            if self.at("NUMBER"):
                n = self.int_value(f"{cmd} count")
            elif self.at("IDENT", "limit"):
                self.take()
                self.expect("OP", "=")
                n = self.int_value("limit")
            fields = self.field_list()
            if len(fields) > 3:
                raise QueryError(f"{cmd} supports at most 3 fields", pos)
            st = Top(fields, n, cmd == "rare", pos)
        self.end()
        return st


def parse_expression(text: str) -> Expr:
    p = _StageParser(tokenize(text))
    e = p.expr()
    p.end()
    return e


def parse_query(q: str, now: Optional[datetime] = None) -> ParsedQuery:
    if len(q) > MAX_QUERY_LEN:
        raise QueryError(f"query too long (max {MAX_QUERY_LEN} characters)", MAX_QUERY_LEN)
    now = now or datetime.now(timezone.utc)
    segments = split_pipeline(q)
    if len(segments) - 1 > MAX_STAGES:
        raise QueryError(f"too many pipeline stages (max {MAX_STAGES})", segments[MAX_STAGES + 1][1])
    filter_text, base = segments[0]
    filter_text, earliest, latest = _extract_time(filter_text, base, now)
    if filter_text.strip() == "*":
        filter_text = ""
    stages = []
    for text, start in segments[1:]:
        toks = tokenize(text, start)
        if toks[0].kind == "EOF":
            raise QueryError("empty pipeline stage", start)
        stages.append(_StageParser(toks).stage())
    return ParsedQuery(filter_text.strip(), stages, earliest, latest)


def referenced_fields(e: Expr) -> set[str]:
    if isinstance(e, Field):
        return {e.path}
    if isinstance(e, Unary):
        return referenced_fields(e.operand)
    if isinstance(e, Binary):
        return referenced_fields(e.left) | referenced_fields(e.right)
    if isinstance(e, InList):
        out = referenced_fields(e.operand)
        for it in e.items:
            out |= referenced_fields(it)
        return out
    if isinstance(e, Call):
        out = set()
        for a in e.args:
            out |= referenced_fields(a)
        return out
    return set()
