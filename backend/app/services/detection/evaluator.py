"""
Pure (DB-free) detection logic shared by the live correlation engine, the
rule test harness and the Sigma round-trip tests.

Condition format
----------------
A condition is a *group*::

    {
      "operator": "AND" | "OR",      # default AND
      "negate": false,               # optional: NOT the whole group
      "filters": [ <leaf or group>, ... ],
      # rule-level options (only read on the top-level group):
      "group_by": "source_ip",       # threshold grouping key
      "distinct": "destination_port",# count distinct values instead of events
      "correlation": {...}           # stateful detector, see below
    }

or a single *leaf*::

    {"field": "parsed_fields.eventName", "op": "equals", "value": "ConsoleLogin"}

Leaf options: ``negate`` (bool), ``all`` (bool — every value in a list
``value`` must match, Sigma's ``|all`` modifier), ``value_field`` (compare
against another field of the same event instead of ``value``, Sigma's
``|fieldref`` modifier).  ``value`` may be a list for
most operators, meaning "any of".

Field paths
-----------
* top-level SecurityEvent attributes: ``source_ip``, ``user``, ``log_type``…
* ``parsed_fields.a.b.c`` — arbitrary depth; lists are traversed so
  ``parsed_fields.spec.containers.securityContext.privileged`` matches if any
  container is privileged.
* ``normalized_fields.source.ip`` — flat ECS keys.
* ``_text`` — raw_log and message (used for Sigma keyword searches).

Stateful detectors (``condition.correlation.type``)
---------------------------------------------------
* ``threshold`` (default): ``rule.threshold`` matching events (or distinct
  values of ``condition.distinct``) per ``group_by`` value inside
  ``rule.time_window`` seconds.
* ``impossible_travel``: two matching events for the same ``group_by`` value
  whose geo coordinates imply a speed above ``max_speed_kmh``.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import math
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

LEAF_OPS = {
    "equals", "not_equals", "contains", "not_contains", "startswith", "endswith",
    "regex", "in", "not_in", "exists", "gt", "gte", "lt", "lte", "cidr", "wildcard",
}
# Operators that are the logical negation of another operator.
_NEGATED_OPS = {"not_equals": "equals", "not_contains": "contains", "not_in": "in"}

_TOP_LEVEL_TEXT_FIELDS = ("raw_log", "message")


# ---------------------------------------------------------------------------
# Field resolution
# ---------------------------------------------------------------------------

def _attr(event: Any, name: str) -> Any:
    if isinstance(event, dict):
        return event.get(name)
    return getattr(event, name, None)


def _walk(value: Any, parts: list[str]) -> list[Any]:
    """Traverse nested dicts/lists, returning every value reached."""
    if not parts:
        if isinstance(value, list):
            out: list[Any] = []
            for v in value:
                out.extend(_walk(v, []))
            return out
        return [] if value is None else [value]
    if isinstance(value, list):
        out = []
        for v in value:
            out.extend(_walk(v, parts))
        return out
    if isinstance(value, dict):
        head = parts[0]
        if head in value:
            return _walk(value[head], parts[1:])
        # Allow keys that themselves contain dots, e.g. {"user.name": ...}
        for i in range(len(parts), 1, -1):
            joined = ".".join(parts[:i])
            if joined in value:
                return _walk(value[joined], parts[i:])
        # Case-insensitive fallback: Sigma rules spell fields inconsistently
        # (``eventtype`` vs Okta's ``eventType``, ``ResultType`` vs ``resultType``).
        lowered = head.lower()
        for key in value:
            if isinstance(key, str) and key.lower() == lowered:
                return _walk(value[key], parts[1:])
        return []
    return []


def resolve_field(event: Any, path: str) -> list[Any]:
    """Return all values for ``path`` on ``event`` (empty list = missing)."""
    if not path:
        return []
    if path == "_text":
        return [v for v in (_attr(event, f) for f in _TOP_LEVEL_TEXT_FIELDS) if v]
    head, _, rest = path.partition(".")
    if rest and head in ("parsed_fields", "normalized_fields"):
        container = _attr(event, head) or {}
        if not isinstance(container, dict):
            return []
        if rest in container:  # flat dotted key (ECS style)
            return _walk(container[rest], [])
        return _walk(container, rest.split("."))
    value = _attr(event, path)
    return _walk(value, [])


def get_field(event: Any, path: str) -> Any:
    """Backward-compatible single-value accessor (first value or None)."""
    values = resolve_field(event, path)
    if not values:
        return None
    return values[0] if len(values) == 1 else values


# ---------------------------------------------------------------------------
# Leaf operators
# ---------------------------------------------------------------------------

def _as_list(value: Any) -> list[Any]:
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _num(v: Any) -> Optional[float]:
    try:
        return float(str(v))
    except (TypeError, ValueError):
        return None


_regex_cache: dict[str, re.Pattern] = {}


def _regex(pattern: str) -> Optional[re.Pattern]:
    if pattern not in _regex_cache:
        try:
            _regex_cache[pattern] = re.compile(pattern, re.IGNORECASE)
        except re.error:
            return None
    return _regex_cache[pattern]


def _match_one(op: str, actual: Any, expected: Any) -> bool:
    """Does a single event value satisfy a single expected value?"""
    a = str(actual).lower() if not isinstance(actual, bool) else str(actual).lower()
    e = "" if expected is None else str(expected).lower()
    if op == "equals":
        return a == e
    if op == "contains":
        return e in a
    if op == "startswith":
        return a.startswith(e)
    if op == "endswith":
        return a.endswith(e)
    if op == "wildcard":
        return fnmatch.fnmatchcase(a, e)
    if op == "regex":
        pat = _regex(str(expected))
        return bool(pat and pat.search(str(actual)))
    if op in ("gt", "gte", "lt", "lte"):
        x, y = _num(actual), _num(expected)
        if x is None or y is None:
            return False
        return {"gt": x > y, "gte": x >= y, "lt": x < y, "lte": x <= y}[op]
    if op == "cidr":
        try:
            return ipaddress.ip_address(str(actual)) in ipaddress.ip_network(str(expected), strict=False)
        except ValueError:
            return False
    return False


def eval_leaf(event: Any, leaf: dict) -> bool:
    op = leaf.get("op", "equals")
    path = leaf.get("field", "")
    expected = leaf.get("value")
    negate = bool(leaf.get("negate", False))

    if op not in LEAF_OPS:
        return False  # unknown operators never match (fail closed)

    positive_op = _NEGATED_OPS.get(op, op)
    inverted = op in _NEGATED_OPS
    values = resolve_field(event, path)
    if leaf.get("value_field"):
        # Compare against another field of the same event (Sigma |fieldref)
        expected = resolve_field(event, leaf["value_field"])
        if not expected:
            result = False
            if inverted:
                result = not result
            return not result if negate else result

    if positive_op == "exists":
        want = True if expected is None else bool(expected) and str(expected).lower() != "false"
        result = bool(values) == want
    else:
        if positive_op == "in":
            positive_op = "equals"
        expected_list = _as_list(expected)
        if not values:
            result = False
        elif leaf.get("all"):
            result = all(any(_match_one(positive_op, v, e) for v in values) for e in expected_list)
        else:
            result = any(_match_one(positive_op, v, e) for v in values for e in expected_list)

    if inverted:
        result = not result
    return not result if negate else result


def is_group(node: dict) -> bool:
    return "filters" in node or ("operator" in node and "field" not in node)


def matches_condition(event: Any, condition: Optional[dict]) -> bool:
    """Evaluate a (possibly nested) condition against an event."""
    if not condition:
        return True
    if "field" in condition and "filters" not in condition:
        return eval_leaf(event, condition)

    op = str(condition.get("operator", "AND")).upper()
    filters = condition.get("filters") or []
    if not filters:
        result = True
    else:
        results = (
            matches_condition(event, f) if is_group(f) else eval_leaf(event, f)
            for f in filters
        )
        if op == "AND":
            result = all(results)
        elif op == "OR":
            result = any(results)
        else:
            result = False
    return not result if condition.get("negate") else result


def iter_leaves(condition: Optional[dict]) -> Iterable[dict]:
    if not condition:
        return
    if "field" in condition and "filters" not in condition:
        yield condition
        return
    for f in condition.get("filters") or []:
        yield from iter_leaves(f)


# ---------------------------------------------------------------------------
# Stateful evaluation
# ---------------------------------------------------------------------------

class WindowCounter:
    """Sliding-window event tracker for a single (rule_id, group_key)."""

    def __init__(self, window_seconds: int):
        self.window_seconds = window_seconds
        # (timestamp_epoch, event_id, distinct_value)
        self.events: list[tuple[float, str, Any]] = []

    def add(self, event_id: str, ts: float, value: Any = None) -> None:
        self.events.append((ts, event_id, value))
        self._purge(ts)

    def count(self, now: float, distinct: bool = False) -> int:
        self._purge(now)
        if distinct:
            return len({str(v) for _, _, v in self.events if v is not None})
        return len(self.events)

    def event_ids(self) -> list[str]:
        return [eid for _, eid, _ in self.events]

    def _purge(self, now: float) -> None:
        cutoff = now - self.window_seconds
        self.events = [e for e in self.events if e[0] >= cutoff]


@dataclass
class Trigger:
    count: int
    event_ids: list[str]
    group_value: str
    extra: dict = field(default_factory=dict)


@dataclass
class _LastSeen:
    ts: float
    lat: float
    lon: float
    event_id: str
    place: str


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0088
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = p2 - p1
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def _first_float(event: Any, path: str) -> Optional[float]:
    for v in resolve_field(event, path):
        n = _num(v)
        if n is not None:
            return n
    return None


def state_scope(rule: Any, event: Any) -> str:
    """Correlation state is per tenant: the same rule never counts two customers' events together."""
    tenant = get_field(event, "tenant_id")
    return str(rule.id) if tenant in (None, "", "default") else f"{tenant}/{rule.id}"


def travel_point(rule: Any, corr: dict, event: Any, ts: float, event_id: str) -> Optional[tuple[str, "_LastSeen"]]:
    """(group value, location sample) for an impossible-travel event, or None if unusable."""
    lat = _first_float(event, corr.get("lat_field", "parsed_fields.geo_lat"))
    lon = _first_float(event, corr.get("lon_field", "parsed_fields.geo_lon"))
    if lat is None or lon is None:
        return None
    condition = rule.condition or {}
    group_value = DetectionState.group_value(event, {"group_by": condition.get("group_by", "user")})
    if group_value == "__all__":
        return None
    place_val = get_field(event, corr.get("place_field", "country"))
    place = str(place_val[0] if isinstance(place_val, list) and place_val else place_val or f"{lat:.2f},{lon:.2f}")
    return group_value, _LastSeen(ts, lat, lon, event_id, place)


def travel_trigger(prev: Optional["_LastSeen"], cur: "_LastSeen", corr: dict, window: int,
                   group_value: str) -> Optional[Trigger]:
    """Fire when the previous and current sign-in imply an impossible speed."""
    if prev is None:
        return None
    dt = abs(cur.ts - prev.ts)
    if dt > window:
        return None
    distance = haversine_km(prev.lat, prev.lon, cur.lat, cur.lon)
    if distance < float(corr.get("min_distance_km", 500)):
        return None
    hours = dt / 3600.0
    speed = math.inf if hours == 0 else distance / hours
    if speed <= float(corr.get("max_speed_kmh", 900)):
        return None
    return Trigger(
        count=2,
        event_ids=[prev.event_id, cur.event_id],
        group_value=group_value,
        extra={
            "distance_km": round(distance),
            "speed_kmh": "inf" if math.isinf(speed) else round(speed),
            "minutes": round(dt / 60, 1),
            "from_place": prev.place,
            "to_place": cur.place,
        },
    )


def required_log_types(condition: Optional[dict]) -> Optional[frozenset[str]]:
    """
    The set of log_type values an event MUST have to match ``condition``, or
    None when the condition does not pin log_type (then every event is a
    candidate). Only a non-negated top-level AND with plain equals/in leaves
    on ``log_type`` counts, so the answer is always a safe over-approximation:
    a rule outside the returned set can never match. Used by the correlation
    engine to skip irrelevant rules per event.
    """
    if not condition:
        return None
    if "field" in condition and "filters" not in condition:
        leaves = [condition]
    else:
        if condition.get("negate") or str(condition.get("operator", "AND")).upper() != "AND":
            return None
        leaves = [f for f in condition.get("filters") or [] if not is_group(f)]
    allowed: Optional[set[str]] = None
    for leaf in leaves:
        if (leaf.get("field") != "log_type" or leaf.get("negate") or leaf.get("all")
                or leaf.get("value_field") or leaf.get("op", "equals") not in ("equals", "in")):
            continue
        values = {str(v).lower() for v in _as_list(leaf.get("value")) if v is not None}
        allowed = values if allowed is None else allowed & values
    return frozenset(allowed) if allowed is not None else None


class DetectionState:
    """
    Holds sliding-window and stateful-detector memory for any number of rules.

    The live engine keeps one instance for the process; the test harness
    creates a fresh one per test case so cases are independent.
    """

    def __init__(self) -> None:
        self.counters: dict[tuple[str, str], WindowCounter] = {}
        self.last_seen: dict[tuple[str, str], _LastSeen] = {}

    @staticmethod
    def group_value(event: Any, condition: dict) -> str:
        group_by = condition.get("group_by", "source_ip")
        if not group_by:
            return "__all__"
        value = get_field(event, group_by)
        if isinstance(value, list):
            value = value[0] if value else None
        return str(value) if value not in (None, "") else "__all__"

    def observe(self, rule: Any, event: Any, ts: float, event_id: str) -> Optional[Trigger]:
        """Feed an event that already matched ``rule.condition``."""
        condition = rule.condition or {}
        corr = condition.get("correlation") or {}
        kind = corr.get("type", "threshold")
        if kind == "impossible_travel":
            return self._observe_travel(rule, corr, event, ts, event_id)
        return self._observe_threshold(rule, condition, event, ts, event_id)

    def _observe_threshold(self, rule, condition, event, ts, event_id) -> Optional[Trigger]:
        group_value = self.group_value(event, condition)
        key = (state_scope(rule, event), group_value)
        window = int(rule.time_window or 300)
        counter = self.counters.get(key)
        if counter is None:
            counter = self.counters[key] = WindowCounter(window)
        counter.window_seconds = window

        distinct_field = condition.get("distinct")
        distinct_value = None
        if distinct_field:
            distinct_value = get_field(event, distinct_field)
            if isinstance(distinct_value, list):
                distinct_value = distinct_value[0] if distinct_value else None
        counter.add(event_id, ts, distinct_value)
        count = counter.count(ts, distinct=bool(distinct_field))
        if count >= int(rule.threshold or 1):
            ids = counter.event_ids()
            # Reset so the next window starts fresh (no duplicate alerts).
            self.counters[key] = WindowCounter(window)
            extra = {"distinct_field": distinct_field} if distinct_field else {}
            return Trigger(count=count, event_ids=ids, group_value=group_value, extra=extra)
        return None

    def _observe_travel(self, rule, corr, event, ts, event_id) -> Optional[Trigger]:
        point = travel_point(rule, corr, event, ts, event_id)
        if point is None:
            return None
        group_value, current = point
        key = (state_scope(rule, event), group_value)
        prev = self.last_seen.get(key)
        self.last_seen[key] = current
        return travel_trigger(prev, current, corr, int(rule.time_window or 86400), group_value)

    def purge(self, now: float, max_travel_age: int = 7 * 86400) -> int:
        stale = [k for k, c in self.counters.items() if c.count(now) == 0]
        for k in stale:
            del self.counters[k]
        old = [k for k, v in self.last_seen.items() if now - v.ts > max_travel_age]
        for k in old:
            del self.last_seen[k]
        return len(stale) + len(old)


# ---------------------------------------------------------------------------
# Suppressions
# ---------------------------------------------------------------------------

def suppression_matches(event: Any, suppression: Any) -> bool:
    """A suppression is a leaf filter (field/op/value) or a full condition group."""
    cond = getattr(suppression, "condition", None) if not isinstance(suppression, dict) else suppression.get("condition")
    if cond:
        return matches_condition(event, cond)
    get = (lambda k: suppression.get(k)) if isinstance(suppression, dict) else (lambda k: getattr(suppression, k, None))
    leaf = {"field": get("field"), "op": get("op") or "equals", "value": get("value")}
    if not leaf["field"]:
        return False
    return eval_leaf(event, leaf)


class SafeFormatDict(dict):
    """dict for str.format_map that leaves unknown placeholders intact."""

    def __missing__(self, key: str) -> str:  # pragma: no cover - trivial
        return "{" + key + "}"


def render_template(template: str, **values: Any) -> str:
    try:
        return (template or "").format_map(SafeFormatDict(values))
    except (ValueError, IndexError):
        return template or ""
