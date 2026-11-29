"""
Where the correlation engine keeps sliding-window and stateful-detector state.

* ``memory`` (default) — a :class:`DetectionState` in this process. Correct
  for a single API process; with several processes each one only sees its
  share of the events, so thresholds are under-counted.
* ``redis`` — shared state in Redis, so any number of API workers / replicas
  count the same windows. Every update is a single Lua script, which Redis
  runs atomically: add the event, trim the window, count, and — when the
  threshold is met — read the contributing ids and reset the window, all in
  one step. Two workers therefore cannot both see "threshold reached" for the
  same window, so a rule fires exactly once per window across the cluster.

Select with ``CORRELATION_STATE_BACKEND=memory|redis`` (and optionally
``CORRELATION_REDIS_URL``; defaults to ``REDIS_URL``). Requires Redis ≥ 6.2.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any, Optional

from app.services.detection.evaluator import (
    DetectionState,
    Trigger,
    _LastSeen,
    get_field,
    travel_point,
    travel_trigger,
)

logger = logging.getLogger(__name__)


class MemoryStateBackend:
    name = "memory"

    def __init__(self) -> None:
        self.state = DetectionState()
        self._lock = asyncio.Lock()

    @property
    def counters(self) -> dict:
        return self.state.counters

    async def observe(self, rule: Any, event: Any, ts: float, event_id: str) -> Optional[Trigger]:
        # add + check + reset happen under one lock acquisition so concurrent
        # coroutines in this process cannot double-fire a window.
        async with self._lock:
            return self.state.observe(rule, event, ts, event_id)

    async def purge(self, now: float) -> int:
        async with self._lock:
            return self.state.purge(now)

    async def close(self) -> None:
        return None


# KEYS[1] events zset (member = event id, score = event ts)
# KEYS[2] distinct-values zset (member = value, score = latest ts seen)
# ARGV: ts, event_id, window_s, threshold, distinct(0/1), distinct_value, ttl_s
_THRESHOLD_LUA = """
local ts = tonumber(ARGV[1])
local cutoff = ts - tonumber(ARGV[3])
local threshold = tonumber(ARGV[4])
local ttl = tonumber(ARGV[7])
redis.call('ZADD', KEYS[1], ts, ARGV[2])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', '(' .. cutoff)
local count
if ARGV[5] == '1' then
  if ARGV[6] ~= '' then
    redis.call('ZADD', KEYS[2], 'GT', ts, ARGV[6])
  end
  redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', '(' .. cutoff)
  count = redis.call('ZCARD', KEYS[2])
else
  count = redis.call('ZCARD', KEYS[1])
end
if count >= threshold then
  local ids = redis.call('ZRANGE', KEYS[1], 0, -1)
  redis.call('DEL', KEYS[1], KEYS[2])
  return {1, count, ids}
end
redis.call('EXPIRE', KEYS[1], ttl)
if ARGV[5] == '1' then
  redis.call('EXPIRE', KEYS[2], ttl)
end
return {0, count}
"""

# KEYS[1] hash with the previous sign-in for (rule, user)
# ARGV: ts, lat, lon, event_id, place, ttl_s  -> returns previous fields (flat list)
_TRAVEL_LUA = """
local prev = redis.call('HGETALL', KEYS[1])
redis.call('HSET', KEYS[1], 'ts', ARGV[1], 'lat', ARGV[2], 'lon', ARGV[3], 'id', ARGV[4], 'place', ARGV[5])
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[6]))
return prev
"""

TRAVEL_TTL = 7 * 86400


class RedisStateBackend:
    name = "redis"

    def __init__(self, url: str, prefix: str = "siemless:corr:", client: Any = None) -> None:
        if client is None:
            import redis.asyncio as aioredis

            client = aioredis.from_url(url, decode_responses=True)
        self.redis = client
        self.prefix = prefix
        self._threshold = self.redis.register_script(_THRESHOLD_LUA)
        self._travel = self.redis.register_script(_TRAVEL_LUA)

    @property
    def counters(self) -> dict:  # no local state to expose
        return {}

    def _key(self, rule: Any, group: str, kind: str, event: Any = None) -> str:
        from app.services.detection.evaluator import state_scope
        return f"{self.prefix}{state_scope(rule, event)}:{group}:{kind}"

    async def observe(self, rule: Any, event: Any, ts: float, event_id: str) -> Optional[Trigger]:
        condition = rule.condition or {}
        corr = condition.get("correlation") or {}
        if corr.get("type") == "impossible_travel":
            return await self._observe_travel(rule, corr, event, ts, event_id)
        return await self._observe_threshold(rule, condition, event, ts, event_id)

    async def _observe_threshold(self, rule, condition, event, ts, event_id) -> Optional[Trigger]:
        group = DetectionState.group_value(event, condition)
        window = int(rule.time_window or 300)
        distinct_field = condition.get("distinct")
        distinct_value = ""
        if distinct_field:
            v = get_field(event, distinct_field)
            if isinstance(v, list):
                v = v[0] if v else None
            distinct_value = "" if v is None else str(v)
        res = await self._threshold(
            keys=[self._key(rule, group, "ev", event), self._key(rule, group, "dv", event)],
            args=[repr(float(ts)), event_id, window, int(rule.threshold or 1),
                  "1" if distinct_field else "0", distinct_value, window + 300],
        )
        if int(res[0]) != 1:
            return None
        extra = {"distinct_field": distinct_field} if distinct_field else {}
        return Trigger(count=int(res[1]), event_ids=[str(i) for i in res[2]], group_value=group, extra=extra)

    async def _observe_travel(self, rule, corr, event, ts, event_id) -> Optional[Trigger]:
        point = travel_point(rule, corr, event, ts, event_id)
        if point is None:
            return None
        group, cur = point
        flat = await self._travel(
            keys=[self._key(rule, group, "geo", event)],
            args=[repr(cur.ts), repr(cur.lat), repr(cur.lon), cur.event_id, cur.place, TRAVEL_TTL],
        )
        prev = None
        if flat:
            d = dict(zip(flat[0::2], flat[1::2]))
            prev = _LastSeen(float(d["ts"]), float(d["lat"]), float(d["lon"]), d["id"], d["place"])
        return travel_trigger(prev, cur, corr, int(rule.time_window or 86400), group)

    async def purge(self, now: float) -> int:
        return 0  # keys expire on their own (window + 5 min; travel 7 days)

    async def close(self) -> None:
        try:
            await self.redis.aclose()
        except Exception:  # pragma: no cover
            pass


def make_backend(kind: Optional[str] = None, url: Optional[str] = None):
    """Build the backend named by settings (or the arguments)."""
    if kind is None or url is None:
        from app.config import settings

        kind = kind or getattr(settings, "CORRELATION_STATE_BACKEND", "memory")
        url = url or getattr(settings, "CORRELATION_REDIS_URL", None) or settings.REDIS_URL
    kind = (kind or "memory").lower()
    if kind == "redis":
        logger.info("Correlation state backend: redis (%s)", url.rsplit("@", 1)[-1])
        return RedisStateBackend(url)
    if kind != "memory":
        logger.warning("Unknown CORRELATION_STATE_BACKEND=%r, using memory", kind)
    return MemoryStateBackend()
