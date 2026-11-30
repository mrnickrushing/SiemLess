# Operations runbook

How to run SiemLess in production: health checks, monitoring, backups,
accounts, upgrades, and what to do when an alert fires.

## Health endpoints

| Endpoint | Use | Healthy |
| --- | --- | --- |
| `GET /health` | liveness (process up) | `200 {"status": "ok"}` |
| `GET /health/ready` | readiness (database **and** Redis reachable) | `200`; `503` with the failing check otherwise |
| `GET /metrics` | Prometheus scrape | `200`; send `Authorization: Bearer $METRICS_TOKEN` when it is set |

The Helm chart uses `/health` for startup and liveness, and `/health/ready`
for readiness, so a pod that loses its database stops receiving traffic but
is not restarted.

## Monitoring

`/metrics` exposes SiemLess's own health (`siemless_*`):

| Metric | Meaning |
| --- | --- |
| `siemless_events_ingested_total{log_type}` | events stored |
| `siemless_ingest_errors_total` | events that failed to store |
| `siemless_ingest_batch_seconds`, `siemless_ingest_batch_events` | store + enrich + correlate time and size per batch |
| `siemless_last_event_received_timestamp_seconds` | when the last event was stored (ingest freshness) |
| `siemless_alerts_total{severity,kind}` | alerts created (`new`) and re-fired (`dedup`) |
| `siemless_correlation_errors_total` | rule evaluation failures |
| `siemless_outbox_deliveries_total{kind,result}` | durable alert notification and playbook work delivered or retried |
| `siemless_playbook_runs_total{status,mode}` | finished playbook runs |
| `siemless_ai_tokens_total{feature}` | LLM tokens used (copilot, triage) |
| `siemless_http_request_duration_seconds{method,route,status}` | API latency by route template |

With several uvicorn workers, set `PROMETHEUS_MULTIPROC_DIR` to an empty
writable directory so samples from every worker are aggregated.

Alert rules: [`deploy/monitoring/siemless-rules.yaml`](../deploy/monitoring/siemless-rules.yaml).
On Kubernetes with the Prometheus Operator, set
`metrics.serviceMonitor.enabled=true` and `metrics.prometheusRule.enabled=true`.

## Backups and restore

```bash
# nightly (cron, Kubernetes CronJob, or Railway cron)
DATABASE_URL=postgresql://... BACKUP_DIR=/backups KEEP=14 deploy/backup/backup.sh

# restore into an EMPTY database, then point SiemLess at it
TARGET_URL=postgresql://.../siemless_restore deploy/backup/restore.sh /backups/siemless-20261129T010000Z
```

- `backup.sh` writes a compressed `pg_dump` custom-format archive and a
  `manifest.json` with the schema revision, SHA-256 and row counts of the key
  tables. It keeps the newest `KEEP` backups.
- `restore.sh` verifies the checksum, refuses a non-empty target, restores in
  parallel, and fails unless every row count matches the manifest.
- Tested end to end on 2.13 million events (115 MB dump). The partitioned
  `security_events` table and its partition functions restore intact.
- **Back up `SECRET_KEY` separately**, for example in a password manager or
  secrets vault, not next to the dumps. It signs sessions and derives the key
  that encrypts stored integration credentials and MFA seeds. A database
  restored without it has unreadable integration secrets: re-enter them, and
  users re-enrol MFA.
- Test a restore every quarter. A backup you have not restored is a hope,
  not a backup.

## Accounts and access

- **Bootstrap admin**: `ADMIN_USERNAME` / `ADMIN_PASSWORD` (constant-time
  check). Enrol MFA for it under *Settings → My account*.
- **Local users**: `POST /api/v1/admin/users` with `password` (≥ 12
  characters). Passwords are stored with bcrypt (cost 12); at most 72 bytes.
  Without a password a user can only sign in through SSO.
- **MFA**: TOTP (RFC 6238) with ±30 s drift and replay protection, plus 10
  single-use recovery codes stored hashed. Reset a lost device with
  `POST /api/v1/admin/users/{username}/mfa/reset`.
- **SSO + SCIM**: configure OIDC under *Settings → SSO*. Then point the IdP's
  SCIM 2.0 app (Okta, Entra ID, OneLogin, JumpCloud) at
  `https://<siemless>/api/v1/scim/v2` with a token of scope `scim`
  (`POST /api/v1/admin/tokens {"scope": "scim"}`). The IdP creates users,
  changes roles (`roles: admin | analyst | readonly`) and deactivates or
  deletes users. A deactivated or deleted user is refused at sign-in and,
  within 30 seconds, on every existing session and API token.
- **Token scopes**: `full`, `agent` (AI triage: read + propose), `ingest`
  (`POST /ingest/*`), `scim` (`/scim/v2/*`), `readonly` (demo). Give log
  shippers `ingest` tokens and the IdP a `scim` token; never give either a
  `full` token.

## Audit log

Every state-changing request (`POST`, `PUT`, `PATCH`, `DELETE`) by a person
or token is recorded with actor, scope, token id, path, status, client IP,
user agent and duration. Every sign-in attempt is recorded too, failed ones
included. High-volume data paths (`/ingest/*`, copilot chat, pipe queries)
are excluded; agent requests have their own, fuller trail.

```bash
curl -H "Authorization: Bearer $ADMIN_JWT" "$SIEMLESS/api/v1/admin/audit?actor=alice&limit=100"
curl -H "Authorization: Bearer $ADMIN_JWT" "$SIEMLESS/api/v1/admin/audit/export?since=2026-11-01T00:00:00Z" > audit.ndjson
```

Ship the export to write-once storage (S3 Object Lock, another SIEM) on a
schedule for tamper evidence. A database superuser can edit rows in place.

## Secrets at rest

Integration and connector credentials, threat-feed API keys, the OIDC client
secret and MFA seeds are encrypted in the database with Fernet. The key is
derived from `SECRET_KEY` with HKDF-SHA256 and a purpose-specific salt, so
it is distinct from the JWT signing key. Rows written before encryption
existed are encrypted in place by migration `0024`. Rotating `SECRET_KEY`
invalidates every session and makes stored secrets unreadable, so plan it as
a re-entry of integration credentials.

## Upgrades

1. Take a backup (`backup.sh`).
2. Deploy the new image. On start-up it runs `alembic upgrade head` before
   serving.
3. Watch `/health/ready` and the ingest rate on `/metrics`.

Every migration has a tested downgrade. Migration `0023` (event partitioning)
copies `security_events` once, so on a large table run it in a maintenance
window.

## Retention

`EVENT_RETENTION_DAYS` (default 90) drops whole day partitions older than the
cutoff, hourly. Retention policies move older events to cold storage or S3
first, if configured.

## When an alert fires

### SiemLess is down
`/metrics` is not answering. Check the pod or container logs and
`/health/ready`. If readiness reports `database: error`, the database is
unreachable or out of connections. If it reports `redis: error`, correlation
state and pub/sub are unavailable.

### Ingest stalled
No event stored for 15 minutes.
1. Is any shipper sending? Check its own logs and buffer size.
2. Did the shippers' `ingest` token expire or get revoked? Look for `401`
   responses in the shipper logs.
3. Is `/health/ready` green?

Send a test event from *Add Data Source → Send a test event* to check the
pipeline end to end.

### Ingest errors
More than 1% of events fail to store. The logs show
`Batch of N events failed (...)` followed by a per-event retry. Usually
it is a malformed source or the database rejecting rows (disk full,
connection limit).

### Ingest slow
p95 batch time is above 5 s. The database is the usual bottleneck: check CPU,
I/O and `pg_stat_activity` for lock waits. [docs/performance.md](performance.md)
has the expected numbers and the scaling options.

### Correlation errors
Rules are failing to evaluate, so alerts may be missed. The logs name the rule
(`Error evaluating rule <name>`). Run that rule's tests with
`python -m app.cli.detections test` and disable the rule if it is broken.

### API errors
More than 5% of requests return 5xx. Group `siemless_http_request_duration_seconds_count{status=~"5.."}`
by `route` to find the failing endpoint, then read its traceback in the logs.

### Playbook failures
Open *Response Playbooks*. Each run has per-step results and errors.
Integration credential problems show as `401`/`403` from the provider.
