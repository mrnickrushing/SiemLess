# SiemLess hunt query language

A KQL / SPL-style pipeline on top of the regular search filter:

```
<filter> [earliest=-24h] [latest=now] | <command> | <command> ...
```

Type it in **Hunt Search** (the UI switches to pipeline mode as soon as the
query contains a `|`), call `GET/POST /api/v1/search/query`, or let the AI
triage agent use the `hunt` MCP tool.

```
category:authentication action:failed earliest=-24h
  | stats count() as fails, dc(user) as users by source_ip
  | where users >= 5
  | sort -fails
  | head 10
```

## The filter

Everything before the first `|` is the existing search syntax: `field:value`
(substring, case-insensitive), free text, `AND` / `OR` / `NOT`, parentheses.
Filter fields: `source_ip destination_ip hostname user severity category
log_type log_source process action country`. Use `*` (or nothing) to match
everything.

`earliest=` / `latest=` take `-15m`, `-24h`, `-7d`, `-2w`, `now` or an
ISO-8601 time and override the API's `start_time` / `end_time`.

## Commands

| Command | Example | Notes |
|---|---|---|
| `where` | `where users >= 5 and source_ip not in ('10.0.0.1')` | comparisons `= != < <= > >=`, `in (...)`, `like 'adm%'`, `contains 'x'`, `isnull(f)`, `isnotnull(f)`, `and or not`, parentheses |
| `eval` | `eval api = parsed_fields.eventName, pct = round(fails * 100 / total, 1)` | `+ - * /` (`+` concatenates strings), `if(cond, a, b)`, `lower upper len concat coalesce round substr tostring tonumber isnull isnotnull` |
| `stats` | `stats count() as n, dc(user) as users, values(action) by source_ip` | `count()` `count(f)` `dc(f)` `sum(f)` `avg(f)` `min(f)` `max(f)` `values(f)` (≤100 distinct) `earliest(f)` `latest(f)`; up to 5 `by` fields; rows missing a by-field are dropped |
| `timechart` | `timechart span=1h count() by action` | span `5m` … `1d` (min 1m); empty buckets filled; `by` keeps the top 10 series and folds the rest into `OTHER` |
| `top` / `rare` | `top 10 source_ip`, `rare 5 user, hostname` | adds `count` and `percent` |
| `sort` | `sort -fails, +user` or `sort fails desc` | `-` = descending; nulls last |
| `head` / `tail` | `head 20` | default 10 |
| `table` / `fields` | `table timestamp, user, parsed_fields.eventName`, `fields - message` | choose or drop columns |
| `rename` | `rename count as attempts` | |
| `dedup` | `dedup source_ip, user` | keeps the first row per value |

### Fields and values

* Event columns: `timestamp source_ip destination_ip source_port
  destination_port hostname log_source log_type severity category message
  raw_log user process action country risk_score tags`.
* Vendor fields: `parsed_fields.<path>`, e.g. `parsed_fields.userIdentity.type`
  (CloudTrail), `parsed_fields.outcome.result` (Okta),
  `parsed_fields.objectRef.subresource` (Kubernetes). Names may contain `.`,
  `/`, `-` and `@`, so write subtraction with spaces: `a - b`.
* Strings in `'single'` or `"double"` quotes; `true`, `false`, `null`.
* `=` on strings is case-insensitive. Values that look like numbers compare
  numerically (`parsed_fields.bytes > 1000` works on JSON strings). Ordering a
  number against a non-number is false. A missing field is `null`: `f != x`
  is true for it, `f = x` is false.

## How it runs

The query is parsed into stages, then:

1. **SQL pushdown.** The filter always runs in PostgreSQL. Leading `where`
   stages are pushed down when their meaning is exact in SQL (comparisons
   against literals, `in`, `like`, `contains`, `isnull` on event columns or
   JSON paths). A following `stats` / `top` / `rare` / `timechart` becomes a
   `GROUP BY` (timechart uses `date_bin`), and an immediately following `sort`
   on its output plus `head` become `ORDER BY` / `LIMIT`. Without an
   aggregation, `sort` / `head` / `table` / `rename` become a plain
   `ORDER BY ... LIMIT`. The response says `"compiled": "sql"` and lists the
   `pushed_down` stages.
2. **Python for the rest.** Stages SQL can't express exactly (`eval`, `dedup`,
   `tail`, string ordering, `min`/`max` over JSON values, anything after an
   `eval`) run in Python. When that means reading raw events, at most 50,000
   are read, newest first (`"compiled": "hybrid"`, `"truncated": true` if the
   cap was hit). Stages after a pushed-down aggregation also run in Python, over
   the aggregated rows only.

User input never reaches SQL text: values are bound parameters and JSON paths
are bound as a `text[]` for `#>>`. A parity test runs every supported query
both ways (SQL and pure Python) against PostgreSQL and requires identical
results (`backend/tests/test_query/test_query_postgres.py`).

Known difference: SQL pushdown reads JSON paths by their exact key names and
does not look inside JSON arrays; the Python engine also matches keys
case-insensitively and searches arrays element by element. Add an `eval` (or
any non-pushable stage) before the `where` if you need the Python behaviour.

## Limits

| Limit | Value |
|---|---|
| Query length | 2,000 characters (filter: 500 characters, 20 terms) |
| Pipeline stages | 15 |
| Expression nesting | 32 levels; `in()` up to 200 values |
| Rows returned | 1,000 (`max_rows`) |
| Raw events evaluated in Python | 50,000 |
| Groups per `stats` | 10,000 |
| Timechart buckets filled | 2,000 |
| Database statement timeout | 10 s (`SET LOCAL statement_timeout`), 15 s overall |
| Rate limit | 60 searches per minute per user (shared with `/search`) |

`message` and `raw_log` values are passed through the same secret redaction
as `/search` (passwords, tokens, API keys).

## API

```
GET  /api/v1/search/query?q=<query>&start_time=&end_time=&max_rows=
POST /api/v1/search/query   {"q": "...", "start_time": null, "end_time": null, "max_rows": 1000}
```

```json
{
  "query": "...",
  "columns": ["source_ip", "fails", "users"],
  "rows": [{"source_ip": "192.0.2.99", "fails": 9, "users": 9}],
  "chart": {"type": "bar", "x": "source_ip", "y": ["fails", "users"]},
  "stats": {"scanned": 12, "returned": 1, "truncated": false, "compiled": "sql",
            "pushed_down": ["stats"], "elapsed_ms": 13.1, "earliest": null, "latest": null}
}
```

`chart` is `{"type": "timechart", "x": "_time", "series": [...], "span_seconds": n}`
for timecharts. A bad query returns HTTP 400 with
`{"detail": {"error": "unknown command 'bogus'; ...", "position": 47, "token": "bogus"}}`,
where `position` is the character offset in the query. Agent-scoped tokens may
call `GET /search/query`.

## Recipes

```
# Password spray across identity providers
category:authentication action:failed earliest=-24h
  | stats dc(user) as users, count() as fails by source_ip | where users >= 5 | sort -users

# Who calls which AWS APIs, and who gets AccessDenied
log_type:cloudtrail | stats count() as calls, dc(parsed_fields.eventName) as apis,
  values(parsed_fields.errorCode) as errors by user | sort -calls

# CloudTrail tampering timeline
log_type:cloudtrail | where parsed_fields.eventName in ('StopLogging', 'DeleteTrail', 'UpdateTrail')
  | table timestamp, user, source_ip, parsed_fields.eventName

# Kubernetes: shells and secret reads per user
log_type:k8s_audit | where parsed_fields.objectRef.subresource = 'exec'
  or parsed_fields.objectRef.resource = 'secrets' | stats count() by user, parsed_fields.verb

# Port fan-out
log_type:firewall | stats dc(destination_port) as ports by source_ip | where ports > 20 | sort -ports

# Failure ratio per user
category:authentication | eval failed = if(action = 'failed', 1, 0)
  | stats sum(failed) as failures, count() as total by user
  | eval pct = round(failures * 100 / total, 1) | where failures > 2 | sort -pct
```
