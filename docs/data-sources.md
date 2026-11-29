# Getting data in (and out)

In the app, **Collect & Manage → Add Data Source** walks through all of this:
pick a source, create a least-privilege ingest token, copy a config with the
token filled in, and watch for the first event.

## Ways in

| Source | How | Endpoint / port | Config |
| --- | --- | --- | --- |
| Linux hosts (auth.log, syslog, nginx/apache, auditd) | Vector | `POST /api/v1/ingest/lines` | [`deploy/shippers/vector.toml`](../deploy/shippers/vector.toml) |
| Kubernetes nodes / containers | Fluent Bit DaemonSet | `POST /api/v1/ingest/lines` | [`deploy/shippers/fluent-bit.yaml`](../deploy/shippers/fluent-bit.yaml) |
| Kubernetes API audit log | API-server audit webhook | `POST /api/v1/ingest/k8s-audit` | [`deploy/README.md`](../deploy/README.md) |
| Windows event logs (named EventData) | NXLog CE | `POST /api/v1/ingest/lines` | [`deploy/shippers/nxlog.conf`](../deploy/shippers/nxlog.conf) |
| Windows event logs (lightweight) | Fluent Bit `winevtlog` | `POST /api/v1/ingest/lines` | [`deploy/shippers/fluent-bit-windows.yaml`](../deploy/shippers/fluent-bit-windows.yaml) |
| Firewalls, network gear, appliances | syslog RFC 3164/5424 | UDP/TCP `5514` (TLS via a relay) | [`deploy/shippers/rsyslog-siemless.conf`](../deploy/shippers/rsyslog-siemless.conf) |
| AWS CloudTrail, Okta, Microsoft Entra ID | Pull connectors | in-app **Data Sources** | Settings in the UI |
| Kafka topic | Built-in consumer | `KAFKA_*` settings | `backend/app/services/kafka_consumer.py` |
| Files (exports, incident data) | Upload | `POST /api/v1/ingest/file` | UI or `curl -F file=@...` |
| Your own code | Structured JSON | `POST /api/v1/ingest/batch` (≤ 1,000 events) | [API docs](http://localhost:8000/docs) |

### `/ingest/lines`, the shipper endpoint

The request body is raw log text, up to 10 MB:

- **One record per line.** Syslog, JSON lines, CEF, auditd, Windows event JSON
  and access logs are each detected per line.
- **One JSON document.** A CloudTrail log file, a Kubernetes EventList or a
  JSON array is parsed as a whole.

Shippers wrap each line in an envelope: Vector sends `{"message": …, "host": …}`,
Fluent Bit sends `{"log": …}`, and Filebeat sends `{"message": …, "host": {"name": …}}`.
SiemLess unwraps these, parses the original line, and keeps the shipper's
host name. The unwrap happens only when every key is a known envelope key, so a
real JSON log record such as CloudTrail or Okta is never mistaken for an
envelope.

Use an **`ingest`-scoped token**. It can only `POST /api/v1/ingest/*` and
cannot read events or change anything.

```bash
curl -X POST "$SIEMLESS/api/v1/admin/tokens" -H "Authorization: Bearer $ADMIN_JWT" \
  -H 'Content-Type: application/json' -d '{"scope": "ingest", "description": "vector on web tier"}'
```

Tested in `backend/tests/test_ingest/test_shipper_envelope.py`, plus the
database test of `_ingest_text` in `tests/test_ingest/test_batching.py`.

## One event model, two standard schemas

Every event is stored once, in the native model: typed columns such as
`source_ip`, `user`, `hostname`, `action` and `category`, plus the parser's
`parsed_fields`. SiemLess maps that model to two standard schemas:

- **ECS** (Elastic Common Schema). Computed at ingest and stored in
  `normalized_fields`. Detection rules and Sigma rules can use ECS field names
  (`normalized_fields.source.ip`).
- **OCSF 1.3** (Open Cybersecurity Schema Framework). Rendered on export;
  this is the schema Amazon Security Lake and AWS Security Hub use.

| OCSF class | `class_uid` | Assigned to |
| --- | --- | --- |
| Authentication | 3002 | logons and logoffs (SSH, Windows 4624/4625, Okta, Entra, console logins) |
| Account Change | 3001 | IAM and user changes: access key created, MFA reset or deactivated, policy attached |
| API Activity | 6003 | CloudTrail and Kubernetes API calls (activity from the verb: Create, Read, Update, Delete) |
| Network Activity | 4001 | firewall and flow logs (`Refuse` for blocks, `Traffic` otherwise) |
| Process Activity | 1007 | process creation |
| File System Activity | 1001 | file events |
| Base Event | 0 | everything else |

`type_uid = class_uid × 100 + activity_id`. The mapping sets `severity_id`,
`status_id`, `time` (epoch ms), `metadata` (version, product, log name and
provider), `src_endpoint`, `dst_endpoint`, `user` or `actor.user`, `device`,
`api`, `cloud` and `raw_data`. Fields OCSF has no slot for go into `unmapped`.

## Ways out

```bash
# NDJSON, newest first, keyset-paged so memory stays flat (≤ 100,000 per request)
curl -H "Authorization: Bearer $TOKEN" \
  "$SIEMLESS/api/v1/events/export?format=ocsf&start_time=2026-11-01T00:00:00Z&severity=high" > events.ocsf.ndjson

# format = ocsf | ecs | native ; filters: start_time, end_time, log_type, severity, limit
curl -H "Authorization: Bearer $TOKEN" "$SIEMLESS/api/v1/events/<id>/ocsf"
```

Tested in `backend/tests/test_ocsf.py` (class and activity mapping) and
`backend/tests/test_export_db.py` (2,500 events across pages with no
duplicates, filters, formats, 404s).
