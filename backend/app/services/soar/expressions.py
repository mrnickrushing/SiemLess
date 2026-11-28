"""
Safe expression and template evaluation for playbooks.

Playbooks are data, often written by someone other than the operator, and
they run with cloud credentials, so conditions and templates must never be
able to execute code. Expressions are parsed with :mod:`ast` and evaluated by
a small interpreter that only knows a whitelist of node types, operators and
functions; anything else raises :class:`ExpressionError`.

Syntax (Python-like)::

    alert.severity in ['high', 'critical'] and steps.ti.output.verdict == 'malicious'
    not is_private(item) and len(alert.source_ips) > 0
    default(steps.lookup.output.user_id, first(alert.affected_users))

* names resolve against the run context (``alert``, ``rule``, ``steps``,
  ``vars``, ``item``, ``events``, ``run``) plus ``true``/``false``/``null``
* ``a.b`` and ``a['b']`` read dict keys (never Python attributes); a missing
  key or index yields ``None`` instead of an error, so conditions over
  optional enrichment are easy to write
* operators: ``and or not``, ``== != < <= > >=``, ``in`` / ``not in``,
  ``+ -`` (numbers; ``+`` also joins strings and lists), unary ``-``,
  ``x if cond else y``
* functions: see :data:`FUNCTIONS`. No keyword arguments, no attribute
  calls, no comprehensions, lambdas, ``**``, ``*`` or slicing steps.

Templates: ``"{{ expr }}"`` returns the expression's value unchanged (lists
stay lists); text with embedded ``{{ }}`` is rendered as a string.
"""
from __future__ import annotations

import ast
import ipaddress
import re
from datetime import datetime, timezone
from typing import Any, Callable

MAX_EXPR_LEN = 1000
MAX_NODES = 300
MAX_STR = 100_000
MAX_LIST = 10_000


class ExpressionError(ValueError):
    """Invalid or disallowed expression."""


# ---------------------------------------------------------------------------
# Whitelisted functions
# ---------------------------------------------------------------------------

def _ip(value: Any):
    try:
        return ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None


# Internal / non-routable ranges. Deliberately explicit: Python's is_private
# also covers the RFC 5737 documentation ranges, which are fine to block.
INTERNAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
))


def _is_private(value: Any) -> bool:
    ip = _ip(value)
    return bool(ip and any(ip.version == n.version and ip in n for n in INTERNAL_NETWORKS))


def _cidr_match(value: Any, cidrs: Any) -> bool:
    ip = _ip(value)
    if ip is None:
        return False
    for c in cidrs if isinstance(cidrs, (list, tuple)) else [cidrs]:
        try:
            if ip in ipaddress.ip_network(str(c), strict=False):
                return True
        except ValueError:
            continue
    return False


# A quantified group that itself contains a quantifier ("(a+)+", "(\\w*)*") is the
# classic catastrophic-backtracking shape; refuse it rather than run it on log data.
_NESTED_QUANTIFIER = re.compile(r"\([^()]*[+*}][^()]*\)[+*{]")


def _regex(value: Any, pattern: Any) -> bool:
    pattern = str(pattern)
    if len(pattern) > 200:
        raise ExpressionError("regex pattern too long")
    if _NESTED_QUANTIFIER.search(pattern):
        raise ExpressionError("regex pattern has nested quantifiers (catastrophic backtracking)")
    return re.search(pattern, "" if value is None else str(value)[:MAX_STR]) is not None


def _first(value: Any, default: Any = None) -> Any:
    if isinstance(value, (list, tuple)):
        return value[0] if value else default
    return default if value is None else value


def _join(value: Any, sep: Any = ", ") -> str:
    if not isinstance(value, (list, tuple)):
        return "" if value is None else str(value)
    return str(sep).join("" if v is None else str(v) for v in value[:MAX_LIST])


def _unique(value: Any) -> list:
    out: list = []
    for v in value if isinstance(value, (list, tuple)) else []:
        if v not in out:
            out.append(v)
    return out


def _flatten(value: Any) -> list:
    out: list = []
    for v in value if isinstance(value, (list, tuple)) else []:
        out.extend(v if isinstance(v, (list, tuple)) else [v])
    return out[:MAX_LIST]


def _pluck(value: Any, key: Any) -> list:
    return [v.get(key) if isinstance(v, dict) else None for v in (value or [])][:MAX_LIST]


def _filter_public(value: Any) -> list:
    return [v for v in (value or []) if _ip(v) is not None and not _is_private(v)][:MAX_LIST]


def _num(v: Any) -> float:
    if isinstance(v, bool):
        raise ValueError("expected a number")
    return float(v)


FUNCTIONS: dict[str, Callable[..., Any]] = {
    "len": lambda v: len(v) if isinstance(v, (str, list, tuple, dict)) else 0,
    "lower": lambda v: "" if v is None else str(v).lower(),
    "upper": lambda v: "" if v is None else str(v).upper(),
    "str": lambda v: "" if v is None else str(v)[:MAX_STR],
    "int": lambda v: int(_num(v)),
    "float": lambda v: _num(v),
    "bool": lambda v: bool(v),
    "contains": lambda a, b: (b in a) if isinstance(a, (str, list, tuple, dict)) and (
        not isinstance(a, str) or isinstance(b, str)) else False,
    "startswith": lambda a, b: str(a or "").startswith(str(b)),
    "endswith": lambda a, b: str(a or "").endswith(str(b)),
    "regex": _regex,
    "default": lambda v, d: d if v in (None, "", [], {}) else v,
    "first": _first,
    "join": _join,
    "unique": _unique,
    "flatten": _flatten,
    "pluck": _pluck,
    "public_ips": _filter_public,
    "any": lambda v: any(v) if isinstance(v, (list, tuple)) else bool(v),
    "all": lambda v: all(v) if isinstance(v, (list, tuple)) else bool(v),
    "min": lambda v: min(v) if isinstance(v, (list, tuple)) and v else None,
    "max": lambda v: max(v) if isinstance(v, (list, tuple)) and v else None,
    "sum": lambda v: sum(x for x in v if isinstance(x, (int, float)) and not isinstance(x, bool))
    if isinstance(v, (list, tuple)) else 0,
    "is_ip": lambda v: _ip(v) is not None,
    "is_private": _is_private,
    "is_public": lambda v: _ip(v) is not None and not _is_private(v),
    "cidr_match": _cidr_match,
    "split": lambda v, sep=",": [] if v is None else str(v).split(str(sep))[:MAX_LIST],
    "replace": lambda v, a, b: "" if v is None else str(v).replace(str(a), str(b))[:MAX_STR],
    "now_iso": lambda: datetime.now(timezone.utc).isoformat(),
}

_CONSTANTS = {"true": True, "false": False, "null": None, "none": None,
              "True": True, "False": False, "None": None}

_ALLOWED_NODES = (
    ast.Expression, ast.BoolOp, ast.And, ast.Or, ast.UnaryOp, ast.Not, ast.USub, ast.UAdd,
    ast.BinOp, ast.Add, ast.Sub, ast.Compare, ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE,
    ast.In, ast.NotIn, ast.Is, ast.IsNot, ast.Name, ast.Load, ast.Constant, ast.List, ast.Tuple,
    ast.Attribute, ast.Subscript, ast.Slice, ast.Call, ast.IfExp,
)

_parse_cache: dict[str, ast.Expression] = {}


def compile_expression(expr: str) -> ast.Expression:
    """Parse and validate an expression (raises ExpressionError)."""
    if not isinstance(expr, str):
        raise ExpressionError("expression must be a string")
    expr = expr.strip()
    if not expr:
        raise ExpressionError("empty expression")
    if len(expr) > MAX_EXPR_LEN:
        raise ExpressionError(f"expression longer than {MAX_EXPR_LEN} characters")
    cached = _parse_cache.get(expr)
    if cached is not None:
        return cached
    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError as exc:
        raise ExpressionError(f"syntax error at column {exc.offset}: {exc.msg}") from None
    count = 0
    for node in ast.walk(tree):
        count += 1
        if count > MAX_NODES:
            raise ExpressionError("expression too complex")
        if not isinstance(node, _ALLOWED_NODES):
            raise ExpressionError(f"'{type(node).__name__}' is not allowed in expressions")
        if isinstance(node, ast.Attribute) and node.attr.startswith("_"):
            raise ExpressionError("names starting with '_' are not allowed")
        if isinstance(node, ast.Name) and node.id.startswith("_"):
            raise ExpressionError("names starting with '_' are not allowed")
        if isinstance(node, ast.Call):
            if not isinstance(node.func, ast.Name) or node.func.id not in FUNCTIONS:
                fname = node.func.id if isinstance(node.func, ast.Name) else "<attribute call>"
                raise ExpressionError(f"unknown function '{fname}'")
            if node.keywords:
                raise ExpressionError("keyword arguments are not allowed")
        if isinstance(node, ast.Constant) and not isinstance(node.value, (str, int, float, bool, type(None))):
            raise ExpressionError("unsupported literal")
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) > MAX_EXPR_LEN:
            raise ExpressionError("string literal too long")
    if len(_parse_cache) < 5000:
        _parse_cache[expr] = tree
    return tree


def _get(container: Any, key: Any) -> Any:
    if isinstance(container, dict):
        try:
            return container.get(key)
        except TypeError:  # unhashable key
            return None
    if isinstance(container, (list, tuple, str)) and isinstance(key, int) and not isinstance(key, bool):
        try:
            return container[key]
        except IndexError:
            return None
    return None


def _cap(value: Any) -> Any:
    if isinstance(value, str) and len(value) > MAX_STR:
        raise ExpressionError("string result too long")
    if isinstance(value, (list, tuple)) and len(value) > MAX_LIST:
        raise ExpressionError("list result too long")
    return value


def _compare(op: ast.cmpop, a: Any, b: Any) -> bool:
    try:
        if isinstance(op, ast.Eq):
            return a == b
        if isinstance(op, ast.NotEq):
            return a != b
        if isinstance(op, ast.Is):
            return a is b
        if isinstance(op, ast.IsNot):
            return a is not b
        if isinstance(op, (ast.In, ast.NotIn)):
            if b is None:
                hit = False
            elif isinstance(b, (list, tuple)):
                hit = a in b
            elif isinstance(b, dict):
                hit = isinstance(a, (str, int, float, bool, type(None))) and a in b
            else:
                hit = str(a) in str(b)
            return hit if isinstance(op, ast.In) else not hit
        if a is None or b is None:
            return False
        if isinstance(op, ast.Lt):
            return a < b
        if isinstance(op, ast.LtE):
            return a <= b
        if isinstance(op, ast.Gt):
            return a > b
        if isinstance(op, ast.GtE):
            return a >= b
    except TypeError:
        return False
    raise ExpressionError("unsupported comparison")


def _eval(node: ast.AST, ctx: dict) -> Any:
    if isinstance(node, ast.Expression):
        return _eval(node.body, ctx)
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        if node.id in ctx:
            return ctx[node.id]
        return _CONSTANTS.get(node.id)
    if isinstance(node, (ast.List, ast.Tuple)):
        return _cap([_eval(e, ctx) for e in node.elts])
    if isinstance(node, ast.Attribute):
        return _get(_eval(node.value, ctx), node.attr)
    if isinstance(node, ast.Subscript):
        base = _eval(node.value, ctx)
        if isinstance(node.slice, ast.Slice):
            if node.slice.step is not None:
                raise ExpressionError("slice steps are not allowed")
            if not isinstance(base, (list, tuple, str)):
                return None
            lo = _eval(node.slice.lower, ctx) if node.slice.lower else None
            hi = _eval(node.slice.upper, ctx) if node.slice.upper else None
            if any(x is not None and (not isinstance(x, int) or isinstance(x, bool)) for x in (lo, hi)):
                raise ExpressionError("slice bounds must be integers")
            return base[lo:hi]
        return _get(base, _eval(node.slice, ctx))
    if isinstance(node, ast.BoolOp):
        is_and = isinstance(node.op, ast.And)
        result: Any = is_and
        for v in node.values:
            result = _eval(v, ctx)
            if is_and and not result:
                return result
            if not is_and and result:
                return result
        return result
    if isinstance(node, ast.UnaryOp):
        v = _eval(node.operand, ctx)
        if isinstance(node.op, ast.Not):
            return not v
        if not isinstance(v, (int, float)) or isinstance(v, bool):
            raise ExpressionError("unary +/- needs a number")
        return -v if isinstance(node.op, ast.USub) else v
    if isinstance(node, ast.BinOp):
        a, b = _eval(node.left, ctx), _eval(node.right, ctx)
        a_num = isinstance(a, (int, float)) and not isinstance(a, bool)
        b_num = isinstance(b, (int, float)) and not isinstance(b, bool)
        if isinstance(node.op, ast.Add):
            if isinstance(a, str) or isinstance(b, str):
                return _cap(("" if a is None else str(a)) + ("" if b is None else str(b)))
            if isinstance(a, list) and isinstance(b, list):
                return _cap(a + b)
            if a_num and b_num:
                return a + b
            raise ExpressionError("'+' needs two numbers, two lists, or a string")
        if isinstance(node.op, ast.Sub):
            if a_num and b_num:
                return a - b
            raise ExpressionError("'-' needs two numbers")
    if isinstance(node, ast.Compare):
        left = _eval(node.left, ctx)
        for op, comp in zip(node.ops, node.comparators):
            right = _eval(comp, ctx)
            if not _compare(op, left, right):
                return False
            left = right
        return True
    if isinstance(node, ast.IfExp):
        return _eval(node.body, ctx) if _eval(node.test, ctx) else _eval(node.orelse, ctx)
    if isinstance(node, ast.Call):
        fn = FUNCTIONS[node.func.id]  # validated at compile time
        args = [_eval(a, ctx) for a in node.args]
        try:
            return _cap(fn(*args))
        except ExpressionError:
            raise
        except (TypeError, ValueError, OverflowError) as exc:
            raise ExpressionError(f"{node.func.id}(): {exc}") from None
    raise ExpressionError(f"unsupported expression node {type(node).__name__}")


def evaluate(expr: str, ctx: dict) -> Any:
    """Evaluate a validated expression against a context of plain data."""
    return _eval(compile_expression(expr), ctx)


def truthy(expr: Any, ctx: dict) -> bool:
    if expr is None:
        return True
    if isinstance(expr, bool):
        return expr
    return bool(evaluate(str(expr), ctx))


def _templates(text: str):
    """Yield (start, end, inner) for every ``{{ ... }}`` in text. A linear scan instead of a lazy regex,
    which backtracks polynomially on inputs like ``{{{{a{{{{a...``."""
    pos = 0
    while True:
        start = text.find("{{", pos)
        if start < 0:
            return
        end = text.find("}}", start + 2)
        if end < 0:
            return
        yield start, end + 2, text[start + 2:end]
        pos = end + 2


def _substitute(text: str, fn) -> str:
    parts, last = [], 0
    for start, end, inner in _templates(text):
        parts.append(text[last:start])
        parts.append(fn(inner))
        last = end
    parts.append(text[last:])
    return "".join(parts)


def render(value: Any, ctx: dict) -> Any:
    """Render ``{{ expr }}`` templates inside strings, lists and dicts."""
    if isinstance(value, str):
        if "{{" not in value:
            return value
        stripped = value.strip()
        found = list(_templates(stripped))
        if len(found) == 1 and stripped.count("{{") == 1 and found[0][0] == 0 and found[0][1] == len(stripped):
            return evaluate(found[0][2], ctx)
        return _cap(_substitute(value, lambda inner: _to_text(evaluate(inner, ctx))))
    if isinstance(value, list):
        return [render(v, ctx) for v in value]
    if isinstance(value, dict):
        return {k: render(v, ctx) for k, v in value.items()}
    return value


def _to_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return ", ".join(_to_text(v) for v in value)
    return str(value)


def template_expressions(value: Any) -> list[str]:
    """All ``{{ }}`` expressions inside a value (for linting)."""
    out: list[str] = []
    if isinstance(value, str):
        out.extend(inner for _s, _e, inner in _templates(value))
    elif isinstance(value, list):
        for v in value:
            out.extend(template_expressions(v))
    elif isinstance(value, dict):
        for v in value.values():
            out.extend(template_expressions(v))
    return out
