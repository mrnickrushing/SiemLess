# Performance

Measured numbers, how they were measured, and what limits them. Everything
here is reproducible with the two scripts in `backend/scripts/`.

## Test bed

| | |
| --- | --- |
| Host | 4 vCPU Intel Xeon @ 2.1 GHz, 15 GB RAM: one VM for **everything** (API, PostgreSQL, Redis, load generator) |
| SiemLess | `uvicorn app.main:app --workers 2`, Python 3.13, `CORRELATION_STATE_BACKEND=redis` |
| PostgreSQL | 16, untuned defaults (`shared_buffers=128MB`), `security_events` day-partitioned (migration 0023) |
| Detections | the full built-in library: **54 correlation rules** evaluated on every event |
| Event mix | syslog SSH/sudo/firewall/web lines plus CloudTrail, Okta, Entra ID and Kubernetes audit records from `backend/detections/samples`, randomised IPs/users so rules actually fire and dedupe |

Sharing one 4-vCPU VM between the API, the database and the load generator
makes these conservative numbers. They are not tuned for a benchmark.

## Ingest throughput

`python scripts/loadtest.py --mode <mode> --batch <n> --concurrency <c> --duration 30`
(closed loop: each client sends its next request as soon as the last returns).

| Path | Events / request | Concurrent clients | **Events/s** | Request latency p50 / p95 / p99 | Errors |
| --- | ---: | ---: | ---: | --- | ---: |
| `POST /ingest/batch` (structured JSON) | 200 | 2 | **844** | 468 / 593 / 678 ms | 0 |
| `POST /ingest/batch` | 200 | 4 | **987** | 818 / 1,019 / 1,119 ms | 0 |
| `POST /ingest/batch` | 200 | 8 | **1,453** | 1,033 / 1,769 / 2,091 ms | 0 |
| `POST /ingest/file` (raw log lines, parsed server-side) | 500 | 4 | **824** | 2,511 / 3,705 / 4,045 ms | 0 |
| `POST /ingest/raw` (one event per request) | 1 | 16 | **205** | 74 / 117 / 151 ms | 0 |

Every accepted event is parsed, enriched against threat intel and
watchlists, normalised, stored, and evaluated against all 54 rules with
correlation state in Redis. Per-event cost on the batched path is
**≈ 2.4 ms**. Sustained, that is **~70–125 million events/day** on this one
small VM.

Batching is what makes that possible: one threat-intel query, one watchlist
query, one multi-row `INSERT` and one commit per batch, instead of per event.
Ship logs in batches (Vector, Fluent Bit, the file endpoint) rather than one
HTTP request per line.

### What the load test found (and what was fixed)

Under concurrency the first runs logged thousands of errors and high tail
latency, and the throughput fell as the database grew. Three bugs:

1. **Shared ORM objects across sessions.** Cached rule objects were attached
   to whichever request's session was evaluating, so concurrent requests
   collided (`Object is already attached to session`).
2. **Row locks held for a whole batch.** Rule hit counters and alert-dedup
   updates ran inside the ingest transaction. Concurrent batches that fired
   the same rules queued on those row locks and **deadlocked**. They are now
   accumulated per batch and applied after commit in one short transaction,
   in id order, which cannot deadlock. A test asserts that four concurrent
   batches lose no rule trigger and no alert hit.
3. **Unbounded alert evidence.** A deduplicating alert rewrote an
   ever-growing `event_ids` JSON array on every hit. It now keeps the first
   100 and the latest 400 event ids; `hit_count` still counts every hit.

Before the fixes the same 8-client batch run peaked at ~920 events/s with
p99 > 14 s and errors. After them: 1,453 events/s, p99 2.1 s, zero errors.

## Search and hunting latency

`python scripts/bench_search.py --runs 20` against **2.13 million events**
spread over 30 days (966 MB on disk, ~70k events/day). The background data
is synthetic rows bulk-loaded with SQL on top of the load-test events.

| Query | p50 | p95 | Rows |
| --- | ---: | ---: | ---: |
| Structured search, last 24 h, `severity:high` | **34 ms** | 47 ms | 8,540 |
| Full-text search, last 7 days, `user42` | 587 ms | 654 ms | 10,696 |
| Pipe: brute-force hunt, 24 h, `filter \| stats count(), dc(user) by source_ip \| where \| sort \| head` | **174 ms** | 216 ms | 10 |
| Pipe: `timechart span=1h count() by severity`, 7 days | **57 ms** | 70 ms | 168 buckets |
| Pipe: `stats dc(user) by hostname \| sort \| head`, 24 h | 195 ms | 275 ms | 20 |
| Alert queue (open alerts, page 1) | **7 ms** | 9 ms | 366 |

Why it is fast: day partitions mean a 24-hour query touches about two
partitions, not the table. The pipe-query planner pushes `filter`, `stats`
and `timechart` down into SQL aggregates, so millions of rows never reach
Python.

Full-text search scans the message column of the partitions in range. It is
the slowest query here and the one to improve next, with trigram (`pg_trgm`)
indexes.

## Scaling out

- **More API replicas**: set `CORRELATION_STATE_BACKEND=redis`. Windows,
  distinct counts and impossible-travel state live in Redis and are updated by
  atomic Lua scripts, so each window fires exactly once across replicas.
- **Kafka**: point shippers at a topic and enable the consumer; it batches up
  to 500 records per commit.
- **Retention**: expired days are dropped as whole partitions
  (`EVENT_RETENTION_DAYS`): no row-by-row `DELETE`, no table bloat.
- **PostgreSQL**: the numbers above use untuned defaults on a shared VM. A
  dedicated database host with `shared_buffers` sized to the hot partitions is
  the first lever.

## Reproducing

```bash
# 1. a fresh database and a running SiemLess (2 workers, Redis correlation state)
CORRELATION_STATE_BACKEND=redis uvicorn app.main:app --workers 2 --port 8000

# 2. ingest throughput
python scripts/loadtest.py --url http://localhost:8000 --password "$ADMIN_PASSWORD" \
  --mode batch --batch 200 --concurrency 8 --duration 30

# 3. bulk background volume (optional) and search latency
psql "$DATABASE_URL" -f docs/perf/bulk_events.sql
python scripts/bench_search.py --url http://localhost:8000 --password "$ADMIN_PASSWORD" --runs 20
```

Raise `SEARCH_RATE_LIMIT_PER_MINUTE` for the search benchmark; the default
(60 per user per minute) rate-limits it.
