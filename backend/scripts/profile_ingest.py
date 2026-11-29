"""
Break down where time goes when storing events (no HTTP in the way).

    DATABASE_URL=... python scripts/profile_ingest.py --events 500 [--batched]

Wraps the expensive steps of the ingest path with timers and prints a table.
"""
from __future__ import annotations

import argparse
import asyncio
import os
import secrets
import sys
import time
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("DEBUG", "true")
os.environ.setdefault("ADMIN_PASSWORD", "profile-" + secrets.token_hex(4))
os.environ.setdefault("SECRET_KEY", secrets.token_hex(32))

from scripts.loadtest import EventFactory  # noqa: E402

TIMES: dict[str, float] = defaultdict(float)
CALLS: dict[str, int] = defaultdict(int)


def timed(name, fn):
    async def wrapper(*a, **kw):
        t0 = time.perf_counter()
        try:
            return await fn(*a, **kw)
        finally:
            TIMES[name] += time.perf_counter() - t0
            CALLS[name] += 1
    return wrapper


async def main(n: int, batched: bool, batch_size: int) -> None:
    from sqlalchemy.ext.asyncio import AsyncSession

    from app.database import AsyncSessionLocal
    from app.services import event_store
    from app.services.asset_discovery import asset_discovery_service
    from app.services.correlation import correlation_engine
    from app.services.parsers import LogParser
    from app.services.threat_intel import threat_intel_service

    threat_intel_service.enrich_event = timed("threat_intel", threat_intel_service.enrich_event)
    if hasattr(threat_intel_service, "enrich_events"):
        threat_intel_service.enrich_events = timed("threat_intel", threat_intel_service.enrich_events)
    event_store._enrich_from_watchlist = timed("watchlist", event_store._enrich_from_watchlist)
    if hasattr(event_store, "_enrich_from_watchlist_many"):
        event_store._enrich_from_watchlist_many = timed("watchlist", event_store._enrich_from_watchlist_many)
    asset_discovery_service.upsert_from_event = timed("asset_upsert", asset_discovery_service.upsert_from_event)
    if hasattr(asset_discovery_service, "upsert_many"):
        asset_discovery_service.upsert_many = timed("asset_upsert", asset_discovery_service.upsert_many)
    correlation_engine.evaluate_event = timed("correlation", correlation_engine.evaluate_event)
    AsyncSession.commit = timed("commit", AsyncSession.commit)
    AsyncSession.flush = timed("flush", AsyncSession.flush)

    parser = LogParser()
    factory = EventFactory(11)
    events = [parser.normalize(parser.parse(factory.line(), log_source="profile")) for _ in range(n)]

    t0 = time.perf_counter()
    async with AsyncSessionLocal() as db:
        if batched:
            for i in range(0, n, batch_size):
                await event_store.store_events(db, events[i:i + batch_size], log_source="profile")
        else:
            for ev in events:
                await event_store.store_event(db, ev, log_source="profile")
    total = time.perf_counter() - t0
    await asyncio.sleep(0.5)

    print(f"{n} events in {total:.2f}s = {n / total:.0f} events/s ({'batched' if batched else 'per-event'})")
    print(f"{'step':14} {'total s':>8} {'% wall':>7} {'calls':>7} {'ms/event':>9}")
    for name in sorted(TIMES, key=TIMES.get, reverse=True):
        print(f"{name:14} {TIMES[name]:8.2f} {100 * TIMES[name] / total:6.1f}% {CALLS[name]:7d} "
              f"{1000 * TIMES[name] / n:9.3f}")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--events", type=int, default=500)
    p.add_argument("--batched", action="store_true")
    p.add_argument("--batch-size", type=int, default=200)
    a = p.parse_args()
    asyncio.run(main(a.events, a.batched, a.batch_size))
