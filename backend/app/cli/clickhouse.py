"""
ClickHouse event store administration. Uses the server's own configuration
(DATABASE_URL, CLICKHOUSE_URL, ...), so run it where the server runs.

    python -m app.cli.clickhouse init                 # create the database and table
    python -m app.cli.clickhouse backfill --days 30   # copy stored events from PostgreSQL
    python -m app.cli.clickhouse count                # events per day in ClickHouse

Backfill is resumable: it copies in timestamp order and skips rows whose id
already exists in ClickHouse for the batch's time window.
"""
from __future__ import annotations

import argparse
import asyncio
import sys
from datetime import datetime, timedelta, timezone


async def _init() -> int:
    from app.services import clickhouse as ch
    await ch.ensure_schema()
    print(f"ok: {ch.database()}.{ch.TABLE}")
    return 0


async def _backfill(days: int, batch: int) -> int:
    from sqlalchemy import select

    from app.database import AsyncSessionLocal
    from app.models.event import SecurityEvent as E
    from app.services import clickhouse as ch

    client = ch.get_client()
    await ch.ensure_schema(client)
    table = f"{ch.database()}.{ch.TABLE}"
    since = datetime.now(timezone.utc) - timedelta(days=days)
    cursor_ts, cursor_id, copied = since, None, 0
    async with AsyncSessionLocal() as db:
        while True:
            q = select(E).where(E.timestamp >= cursor_ts).order_by(E.timestamp, E.id).limit(batch)
            if cursor_id is not None:
                q = select(E).where((E.timestamp > cursor_ts) | ((E.timestamp == cursor_ts) & (E.id > cursor_id))) \
                    .order_by(E.timestamp, E.id).limit(batch)
            events = (await db.execute(q)).scalars().all()
            if not events:
                break
            lo, hi = events[0].timestamp, events[-1].timestamp
            existing = {r["id"] for r in await client.query(
                f"SELECT toString(id) AS id FROM {table} WHERE timestamp >= {{lo:DateTime64(6, 'UTC')}} "
                f"AND timestamp <= {{hi:DateTime64(6, 'UTC')}}",
                {"lo": ch.event_row({"timestamp": lo})["timestamp"], "hi": ch.event_row({"timestamp": hi})["timestamp"]})}
            rows = [ch.event_row(e) for e in events if str(e.id) not in existing]
            await client.insert(table, rows)
            copied += len(rows)
            cursor_ts, cursor_id = events[-1].timestamp, events[-1].id
            db.expunge_all()
            print(f"{copied} copied (up to {cursor_ts.isoformat()})", flush=True)
    print(f"done: {copied} events copied")
    return 0


async def _count() -> int:
    from app.services import clickhouse as ch
    rows = await ch.get_client().query(
        f"SELECT toDate(timestamp) AS day, count() AS events FROM {ch.database()}.{ch.TABLE} "
        f"GROUP BY day ORDER BY day SETTINGS output_format_json_quote_64bit_integers=0")
    for r in rows:
        print(f"{r['day']}  {r['events']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m app.cli.clickhouse", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    b = sub.add_parser("backfill")
    b.add_argument("--days", type=int, default=30)
    b.add_argument("--batch", type=int, default=5000)
    sub.add_parser("count")
    args = ap.parse_args(argv)
    if args.cmd == "init":
        return asyncio.run(_init())
    if args.cmd == "backfill":
        return asyncio.run(_backfill(args.days, max(100, min(args.batch, 50000))))
    return asyncio.run(_count())


if __name__ == "__main__":
    sys.exit(main())
