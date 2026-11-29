"""
Correlation state backends.

The Redis tests need a real Redis (Lua scripting, ZADD GT): set
SIEMLESS_TEST_REDIS_URL (e.g. redis://localhost:6379/15). They are skipped
otherwise. Each test uses a unique key prefix and deletes its keys.
"""
import asyncio
import os
import uuid
from types import SimpleNamespace

import pytest

from app.services.detection.evaluator import matches_condition, suppression_matches
from app.services.detection.harness import DetectionEvent, expand_events
from app.services.detection.library import load_library, load_test_suites
from app.services.detection.state_backends import MemoryStateBackend, RedisStateBackend, make_backend

REDIS_URL = os.environ.get("SIEMLESS_TEST_REDIS_URL")


def _rule(**kw):
    base = dict(id="r1", condition={"group_by": "source_ip"}, threshold=5, time_window=300)
    base.update(kw)
    return SimpleNamespace(**base)


async def _redis_backend():
    import redis.asyncio as aioredis

    client = aioredis.from_url(REDIS_URL, decode_responses=True)
    try:
        await client.ping()
    except Exception as exc:  # pragma: no cover - environment problem
        pytest.skip(f"Redis not reachable: {exc}")
    return RedisStateBackend(REDIS_URL, prefix=f"test:{uuid.uuid4().hex}:", client=client)


async def _cleanup(backend):
    keys = [k async for k in backend.redis.scan_iter(match=backend.prefix + "*")]
    if keys:
        await backend.redis.delete(*keys)
    await backend.close()


def test_make_backend_defaults_to_memory():
    assert make_backend("memory", "redis://unused").name == "memory"
    assert make_backend("bogus", "redis://unused").name == "memory"


def test_memory_backend_fires_and_resets():
    async def go():
        b = MemoryStateBackend()
        r = _rule(threshold=3)
        fired = [await b.observe(r, DetectionEvent(source_ip="1.1.1.1"), t, f"e{t}") for t in range(7)]
        return [f is not None for f in fired]
    assert asyncio.run(go()) == [False, False, True, False, False, True, False]


async def _run_case_with(backend, spec, case) -> int:
    """Replay one harness case through ``backend``; return the number of triggers."""
    ns = SimpleNamespace(id=f"{spec.id}:{uuid.uuid4().hex[:6]}", condition=spec.condition,
                         threshold=spec.threshold, time_window=spec.time_window)
    triggers = 0
    for ev in expand_events(case.get("events") or []):
        if not matches_condition(ev, ns.condition):
            continue
        if any(suppression_matches(ev, s) for s in case.get("suppressions") or []):
            continue
        if await backend.observe(ns, ev, ev.timestamp.timestamp(), ev.id):
            triggers += 1
    return triggers


@pytest.mark.skipif(not REDIS_URL, reason="set SIEMLESS_TEST_REDIS_URL to run Redis backend tests")
def test_redis_backend_matches_memory_on_every_library_case():
    """Thresholds, distinct counts and impossible travel behave the same in Redis."""
    specs = {s.id: s for s in load_library()}

    async def go():
        backend = await _redis_backend()
        mismatches = []
        try:
            for uid, suite in load_test_suites().items():
                for case in suite.get("cases") or []:
                    mem = await _run_case_with(MemoryStateBackend(), specs[uid], case)
                    red = await _run_case_with(backend, specs[uid], case)
                    if mem != red:
                        mismatches.append((uid, case["name"], mem, red))
        finally:
            await _cleanup(backend)
        return mismatches

    assert asyncio.run(go()) == []


@pytest.mark.skipif(not REDIS_URL, reason="set SIEMLESS_TEST_REDIS_URL to run Redis backend tests")
def test_redis_no_double_fire_across_independent_clients():
    """
    Two backends with separate connections stand in for two API processes.
    200 matching events race in; with threshold 5 there must be exactly 40
    alerts, and every event id must belong to exactly one of them.
    """
    async def go():
        a = await _redis_backend()
        import redis.asyncio as aioredis
        b = RedisStateBackend(REDIS_URL, prefix=a.prefix,
                              client=aioredis.from_url(REDIS_URL, decode_responses=True))
        rule = _rule(threshold=5, time_window=3600)
        events = [(f"ev{i}", DetectionEvent(source_ip="203.0.113.9")) for i in range(200)]

        async def feed(backend, chunk):
            out = []
            for eid, ev in chunk:
                trig = await backend.observe(rule, ev, 1_000_000.0, eid)
                if trig:
                    out.append(trig)
            return out

        try:
            results = await asyncio.gather(*(
                feed(a if i % 2 == 0 else b, events[i::8]) for i in range(8)))
        finally:
            await b.close()
            await _cleanup(a)
        return [t for r in results for t in r]

    triggers = asyncio.run(go())
    assert len(triggers) == 40
    ids = [eid for t in triggers for eid in t.event_ids]
    assert sorted(ids) == sorted(f"ev{i}" for i in range(200))


@pytest.mark.skipif(not REDIS_URL, reason="set SIEMLESS_TEST_REDIS_URL to run Redis backend tests")
def test_redis_window_trims_old_events():
    async def go():
        b = await _redis_backend()
        r = _rule(threshold=3, time_window=10)
        try:
            out = [await b.observe(r, DetectionEvent(source_ip="x"), t, f"e{t}") for t in (0, 5, 20, 21, 22)]
        finally:
            await _cleanup(b)
        return [o is not None for o in out]
    # events at 0 and 5 fall out of the 10s window before the third arrives
    assert asyncio.run(go()) == [False, False, False, False, True]
