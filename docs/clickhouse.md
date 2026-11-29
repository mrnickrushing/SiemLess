# ClickHouse event store

PostgreSQL handles everything SiemLess does on its own. It stores the
alerts, cases, rules and correlation state, plus a window of recent events
(`EVENT_RETENTION_DAYS`, dropped a day partition at a time).

ClickHouse is optional. Add it when you want either of these:
- event history kept for months or years, at a fraction of the storage cost;
- aggregations over hundreds of millions of events.

## Turning it on

```bash
CLICKHOUSE_URL=http://clickhouse:8123 docker compose --profile clickhouse up -d
```

| Setting | Default | |
| --- | --- | --- |
| `CLICKHOUSE_URL` | unset (off) | the HTTP interface, `http(s)://host:8123` |
| `CLICKHOUSE_USER` / `CLICKHOUSE_PASSWORD` | `default` / none | sent as `X-ClickHouse-User` / `X-ClickHouse-Key` |
| `CLICKHOUSE_DATABASE` | `siemless` | created at start-up |
| `CLICKHOUSE_TTL_DAYS` | `365` | rows older than this are deleted by ClickHouse; `0` keeps everything |
| `QUERY_BACKEND` | `postgres` | where pipe queries run when the request does not say |

When it starts, the server creates the database and the `security_events`
table:
- MergeTree, partitioned by day and ordered by `(log_type, timestamp)`;
- bloom-filter indexes on source and destination IP, user and hostname.

Every event stored in PostgreSQL is then also queued for ClickHouse. A
background task inserts the queue in batches every two seconds.

- **ClickHouse unreachable.** Rows wait in memory, up to 200,000. Retries
  back off to once a minute.
- **Queue full.** The oldest rows are dropped, and counted in
  `siemless_clickhouse_rows_total{result="dropped"}`.
- **Stored history.** To copy events already in PostgreSQL, run
  `python -m app.cli.clickhouse backfill --days 30`. The copy is resumable,
  and rows ClickHouse already has are skipped.

## Querying

The pipe query language is the same on both backends. Choose the backend:
- in **Hunt**, with the selector next to **Run**, shown once ClickHouse is
  configured;
- with `backend=clickhouse` on `/api/v1/search/query`;
- for every query, with `QUERY_BACKEND=clickhouse`.

Both backends push down the same stages: the time range, the search filter,
the leading `where` stages, `stats`, `top`, `rare`, `timechart`, and a
following `sort` and `head`. They run them from the same expressions, so
the meaning is the same: case-insensitive matching, `parsed_fields` paths
read as text, and numeric casts only for values that look like numbers.
Other stages run in Python over the returned rows, exactly as they do for
PostgreSQL. Values always travel as typed ClickHouse query parameters.

The test suite runs every reference query both ways and requires identical
results:
- pushed down to ClickHouse against the Python engine;
- ClickHouse against PostgreSQL.

CI does this against a real ClickHouse server. Locally, `pip install chdb`
runs the same tests on embedded ClickHouse.

One known difference: with no `sort`, grouped text values come back in
byte order from ClickHouse, but in the database collation's order from
PostgreSQL.

`GET /api/v1/search/backends` shows which backends are available. It also
shows the sink's queue length, rows written, rows dropped and the last
error.
