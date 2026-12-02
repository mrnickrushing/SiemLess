# SiemLess

[![CI](https://github.com/mrnickrushing/SiemLess/actions/workflows/ci.yml/badge.svg)](https://github.com/mrnickrushing/SiemLess/actions/workflows/ci.yml)
[![E2E](https://github.com/mrnickrushing/SiemLess/actions/workflows/e2e.yml/badge.svg)](https://github.com/mrnickrushing/SiemLess/actions/workflows/e2e.yml)
[![Security](https://github.com/mrnickrushing/SiemLess/actions/workflows/security.yml/badge.svg)](https://github.com/mrnickrushing/SiemLess/actions/workflows/security.yml)
[![Agent guardrails](https://github.com/mrnickrushing/SiemLess/actions/workflows/agent-guardrails.yml/badge.svg)](https://github.com/mrnickrushing/SiemLess/actions/workflows/agent-guardrails.yml)
[![Uptime](https://github.com/mrnickrushing/SiemLess/actions/workflows/uptime.yml/badge.svg)](https://github.com/mrnickrushing/SiemLess/actions/workflows/uptime.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**A self-hosted SIEM and SOAR, built the way a detection engineering team works:**
detections and response playbooks as code with tests in CI, Sigma and MITRE
ATT&CK built in, an AI triage agent that can investigate but never act
without a human, and the operational basics (SSO, MFA, SCIM, audit, metrics,
backups, signed releases) that a security team would ask for before trusting
it.

The public live demo is paused at the moment. [How it works](docs/demo.md).

![Security overview](docs/images/demo-dashboard.png)

**Native iOS app:** see [iOS setup and build instructions](docs/ios-app.md) for the secure mobile client.

## In numbers

| | |
| --- | --- |
| **Detections** | 60 rules as YAML with should-fire / should-stay-quiet logs: 204 test cases in CI, including real **Stratus Red Team** detonations, plus 3 signed content packs (Microsoft 365, Palo Alto NGFW, CrowdStrike Falcon) |
| **Sigma** | 99.4% of the 3,164 SigmaHQ rules import; any rule exports back to Sigma |
| **Response** | 15 playbooks over 45 actions (AWS, Okta, Entra ID, Kubernetes, Cloudflare, EDR, Slack, PagerDuty, Jira/ServiceNow), 51 offline test cases, human approval before containment |
| **Throughput** | **1,453 events/s** with all 54 rules on 4 vCPU (API + PostgreSQL + Redis on one VM), p99 2.1 s, 0 errors ([performance](docs/performance.md)) |
| **Hunting** | 24 h brute-force pipe query over 2.1 M events: **174 ms** p50 |
| **Tests** | 975 backend tests (coverage gated in CI), ClickHouse/PostgreSQL query parity, tenant-isolation tests against real row-level security, browser E2E journeys, an AI-agent red-team eval suite |

## What it does

**Detect**
- Detection-as-code: [`backend/detections`](backend/detections/README.md). Thresholds, distinct counts, impossible travel, nested conditions, suppressions
- [Sigma](https://github.com/SigmaHQ/sigma) import and export; [MITRE ATT&CK](https://attack.mitre.org/) coverage matrix and Navigator layer export
- Per-rule metrics: alert volume, false-positive rate, time to triage
- UEBA baselines and risk scoring; watchlists
- Threat intel: **TAXII 2.1** and **STIX 2.1**, MISP, OpenCTI, AbuseIPDB and VirusTotal, with **retro-hunt** of new indicators over stored history ([docs](docs/threat-intel.md))
- Network security monitoring: **Zeek** and **Suricata** parsers and detections
- **Purple team**: run built-in Atomic Red Team tests on lab endpoints and see which ones your rules caught

**Investigate**
- Pipe query language for hunting (`filter | stats | where | timechart | sort | head`), pushed down to PostgreSQL or **ClickHouse** ([reference](docs/query-language.md), [ClickHouse](docs/clickhouse.md))
- Custom dashboards, and scheduled searches that raise alerts or email reports
- Cases with timelines, evidence and related alerts
- **AI triage agent** over MCP ([`mcp-server`](mcp-server/README.md)): reads, enriches and drafts. Containment is only *proposed*; a human approves. Every agent request is audited and the guardrails are red-teamed in CI ([evals](docs/agent-evaluation.md))
- **AI copilot** that teaches the product and answers questions about your data with read-only tools ([docs](docs/ai-copilot.md))

**Respond**
- SOAR playbooks as code ([docs](docs/playbooks.md)): sandboxed expressions, retries, approvals, dry-run by default, NIST SP 800-61 phases, rollback commands recorded per step

**Collect**
- **Endpoint agent** (Go, Linux and Windows): log shipping, file-integrity monitoring, software inventory, one-click host isolation ([agent](agent/README.md))
- **Content packs**: a product's parsers, detections and playbooks as one versioned, tested, signed package ([docs](docs/content-packs.md))
- Syslog, HTTP batch, shipper endpoint (Vector, Fluent Bit, NXLog, rsyslog), file upload, Kafka, Kubernetes audit webhook, and pull connectors for CloudTrail, Okta and Entra ID ([data sources](docs/data-sources.md))
- Parsers for SSH, sudo, auditd, web access logs, iptables, CEF, Windows events (XML, EVTX JSON, Winlogbeat, NXLog), CloudTrail, Okta, Entra ID, Kubernetes audit
- ECS normalisation at ingest; **OCSF 1.3** export for Amazon Security Lake and other OCSF consumers
- In-app *Add Data Source* wizard: least-privilege ingest token, config with the token filled in, live first-event check

**Operate**
- Local accounts (bcrypt) with **TOTP MFA**, OIDC SSO, **SCIM 2.0** provisioning, fail-closed RBAC, scoped API tokens
- Audit log of every change and sign-in, with NDJSON export; credentials encrypted at rest
- Prometheus `/metrics`, readiness probe, alert rules, tested backup/restore scripts ([runbook](docs/operations.md))
- Day-partitioned event storage with whole-partition retention; optional ClickHouse store for long history
- **Multi-tenant (MSSP)** mode: one install for many customers, isolated by PostgreSQL row-level security across events, alerts, cases, assets, endpoints, and UEBA ([docs](docs/multi-tenancy.md))
- Runs on Docker Compose, Kubernetes (Helm), Railway, or as a **Linux/Windows desktop app** ([desktop](desktop/README.md))

## Architecture

```mermaid
flowchart LR
  subgraph Sources
    A[Vector / Fluent Bit / NXLog] -->|HTTPS ingest token| I
    B[Syslog devices] -->|UDP/TCP| I
    C[CloudTrail · Okta · Entra ID] -->|pull connectors| I
    D[Kubernetes API server] -->|audit webhook| I
  end
  subgraph SiemLess["SiemLess (FastAPI)"]
    I[Ingest: parse · enrich · ECS] --> S[(PostgreSQL<br/>day-partitioned events)]
    I --> E[Correlation engine<br/>60 rules · Sigma · packs]
    E <-->|windows, counts| R[(Redis)]
    E --> AL[Alerts · Cases]
    AL --> P[SOAR playbooks<br/>approval-gated]
    AL --> T[AI triage]
    Q[Pipe-query hunting] --> S
  end
  P -->|AWS · Okta · Entra · k8s · Slack · Jira| X[External systems]
  T <-->|MCP, agent-scoped token| M[AI agent]
  UI[React UI / Desktop app] --> SiemLess
  O[Prometheus] -->|/metrics| SiemLess
```

## Quick start

```bash
git clone https://github.com/mrnickrushing/SiemLess && cd SiemLess
cp .env.example .env          # set ADMIN_PASSWORD and SECRET_KEY (openssl rand -hex 32)
docker compose up -d
open http://localhost:3000    # UI; API at http://localhost:8000/api/docs
```

Kubernetes: `helm install siemless deploy/helm/siemless` pulls the signed
image from GHCR ([deploy/README.md](deploy/README.md)). For a full lab with
a kind cluster that ships its own audit log into SiemLess, run
`deploy/kind/up.sh`.

## Documentation

| | |
| --- | --- |
| [Data sources](docs/data-sources.md) | shippers, endpoints, ECS and OCSF |
| [Detections](backend/detections/README.md) · [ATT&CK validation](docs/attack-validation.md) | rules as code, tests, Stratus Red Team |
| [Query language](docs/query-language.md) · [ClickHouse](docs/clickhouse.md) | hunting with pipes; long-term event store |
| [Threat intel](docs/threat-intel.md) · [Content packs](docs/content-packs.md) | TAXII/STIX, MISP, retro-hunt; packaged detections |
| [Endpoint agent](agent/README.md) · [Multi-tenancy](docs/multi-tenancy.md) | Go agent, isolation, purple team; MSSP mode |
| [Playbooks](docs/playbooks.md) | SOAR, approvals, dry-run |
| [AI agent](mcp-server/README.md) · [evals](docs/agent-evaluation.md) · [copilot](docs/ai-copilot.md) | guardrails and how they are tested |
| [Performance](docs/performance.md) | throughput, latency, how to reproduce |
| [Operations](docs/operations.md) | health, metrics, backups, accounts, upgrades, alert runbooks |
| [Threat model](docs/threat-model.md) · [Security policy](SECURITY.md) | trust boundaries, reporting a vulnerability |
| [Network section](docs/network.md) | devices on your own networks: discovery, up/down alerts, SNMP health, map, traffic (NetFlow, IPFIX, sFlow), configuration backups, known vulnerabilities, tools, computer health, cloud apps, remote control |
| [Demo](docs/demo.md) · [Desktop app](desktop/README.md) | how the public demo works; Linux/Windows app |
| [Changelog](CHANGELOG.md) | release notes |

## Log Ingestion

### Syslog
Point your devices to `udp://localhost:514`. The syslog server starts automatically on internal port 5514; the Railway TCP proxy (or the Docker port mapping) forwards external port 514 to it.

### HTTP API
```bash
# Single event
curl -X POST http://localhost:8000/api/v1/ingest/event \
  -H "Content-Type: application/json" \
  -d '{"raw_log": "May 25 10:00:01 myhost sshd[1234]: Failed password for root from 10.0.0.1 port 22 ssh2", "log_source": "syslog"}'

# Raw log line
curl -X POST http://localhost:8000/api/v1/ingest/raw \
  -H "Content-Type: application/json" \
  -d '{"raw_log": "...", "log_source": "syslog", "log_type": "ssh"}'

# Upload log file
curl -X POST http://localhost:8000/api/v1/ingest/file \
  -F "file=@/var/log/auth.log" \
  -F "log_source=syslog"
```

### rsyslog forwarding
```
# /etc/rsyslog.conf
*.* @your-siemless-host:514   # external port — proxied to internal 5514
```

## Detections

19 built-in detections ship in [`backend/detections/rules`](backend/detections/rules), each with
positive and negative test cases replaying real-format logs
([how to write one](backend/detections/README.md)):

| Source | Detections | ATT&CK |
|--------|-----------|--------|
| Linux / network | SSH brute force, port scan (distinct ports), sudo to root, failed logins per user, threat-intel IP match | T1110.001, T1046, T1548.003, T1110, T1071 |
| AWS CloudTrail | Console login without MFA, IAM access key created, CloudTrail logging stopped/modified, root account usage | T1078.004, T1098.001, T1685.002 |
| Okta | MFA factor reset/deactivated, admin privilege granted, password spray | T1556.006, T1098.003, T1110.003 |
| Entra ID | Password spray (50126 across users), single-factor sign-in to admin tools | T1110.003, T1078.004 |
| Okta + Entra ID | Impossible travel between sign-ins | T1078 |
| Kubernetes audit | Exec/attach into pod, anonymous request allowed, secrets listed by a human, privileged / host-namespace pod | T1609, T1078.001, T1552.007, T1611, T1610 |

```bash
cd backend
python -m app.cli.detections test        # 70 cases, also runs in CI
python -m app.cli.detections coverage    # ATT&CK coverage of the library
```

### Sigma

* **Import**: Rules → *Import Sigma* in the UI, or `POST /api/v1/detections/sigma/import`
  (`dry_run` previews the conversion). Supports selections, `1 of`/`all of`/`not`, wildcards and
  the `contains|startswith|endswith|all|re|cidr|gt|gte|lt|lte|exists|windash|fieldref` modifiers,
  `event_count`/`value_count` correlations and the legacy `| count() by` form. Rules for a log source
  SiemLess does not ingest are imported disabled; unsupported features are rejected with the reason.
* **Export**: `GET /api/v1/rules/{id}/sigma` or `GET /api/v1/detections/sigma/export`. Threshold rules
  export as a base rule plus a Sigma correlation; output validates with pySigma.
* **Bulk check**: `python -m app.cli.detections import-sigma path/to/sigma/rules --report report.json`.
* **SigmaHQ sync**: Rules → *Sigma sources* subscribes to SigmaHQ (or any Sigma repository) and keeps it
  current on a schedule. You can preview every update; updates keep your enable/disable choices,
  suppressions and local edits, and rules removed upstream are disabled, never deleted
  ([docs](docs/sigma-sync.md)).

### ATT&CK coverage

The **ATT&CK Coverage** page shows every Enterprise technique coloured by covered / partial / only
disabled rules / gap, filterable by platform (cloud & identity, endpoint, network), with the rules
behind each cell and recent alert counts. `GET /api/v1/attack/navigator-layer` downloads a layer for
the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/). The bundled catalog is
ATT&CK v20.1; revoked technique IDs (for example T1562.008 → T1685.002) are mapped automatically.
Rebuild it with `backend/scripts/build_attack_catalog.py`.

### Tuning and metrics

* **Suppressions** (`/api/v1/detections/suppressions`) drop matching events before they count towards
  a rule — per rule or global, with a reason, an optional expiry and a hit counter.
* **Detection metrics** (`/api/v1/detections/metrics`) report per rule: alerts, false-positive rate
  (false_positive ÷ closed), mean time to triage and to resolve, and suppressed events.

## API Reference

The API is available at `http://localhost:8000/api/v1`. Interactive docs are available at `http://localhost:8000/api/docs`.

Every endpoint except `/health`, `/health/ready` and `/api/v1/auth/login` requires authentication: the session cookie
set by `/auth/login`, a Bearer JWT, or an API token from `/admin/tokens`.

### Key Endpoints

| Method | Path | Description |
|--------|------|-------------|
| POST | /ingest/event | Ingest single event |
| POST | /ingest/batch | Ingest batch (up to 1000) |
| POST | /ingest/lines | Shipper endpoint: newline-delimited raw logs |
| POST | /ingest/file | Upload log file |
| GET | /events/export?format=ocsf | Export events as OCSF / ECS / native NDJSON |
| GET | /search/query?q= | Pipe-query hunting |
| GET | /events | List/filter events |
| GET | /alerts | List alerts |
| PATCH | /alerts/{id} | Update alert status |
| GET | /rules | List rules |
| POST | /rules | Create rule |
| GET | /rules/{id}/versions | List immutable rule configurations |
| POST | /rules/{id}/rollback/{version} | Restore a prior rule version |
| GET | /search?q= | Full-text search |
| GET | /stats/overview | Dashboard stats |
| POST | /threat-intel/check | Check indicator |
| POST | /ingest/k8s-audit | Kubernetes audit webhook (EventList) |
| POST | /detections/sigma/import | Import Sigma rules (`dry_run` to preview) |
| GET | /rules/{id}/sigma | Export a rule as Sigma |
| POST | /rules/{id}/run-tests | Replay sample logs against a rule |
| GET/POST | /detections/suppressions | Rule suppressions / allowlists |
| GET | /detections/metrics | Per-rule FP rate and time to triage |
| GET | /attack/coverage | ATT&CK coverage matrix |
| GET | /attack/navigator-layer | ATT&CK Navigator layer |
| POST | /cases/from-alert/{id} | Open a case from an alert and its related alerts |
| GET | /agent/actions | Containment proposals awaiting approval |
| GET/POST | /playbooks, /playbooks/{id}/simulate | Response playbooks, dry-run simulation |
| POST | /auth/mfa/setup, /auth/mfa/enable | TOTP enrolment |
| * | /scim/v2/Users | SCIM 2.0 provisioning (scope `scim`) |
| GET | /admin/audit, /admin/audit/export | Audit log |

## Architecture

```
┌─────────────┐    ┌──────────────────────────────────────────┐
│   Sources   │    │              SiemLess Stack               │
│             │    │                                           │
│  Syslog ───────► │  FastAPI Backend (port 8000)             │
│  HTTP API ──────►│    ├─ Log Parser                         │
│  File Upload ───►│    ├─ Correlation Engine                  │
│             │    │    ├─ Threat Intel Service               │
└─────────────┘    │    └─ Alerting Service                   │
                   │           │                               │
                   │    PostgreSQL ◄──────────────────────────│
                   │    Redis (pub/sub + cache)                │
                   │                                           │
                   │  React Frontend (port 3000)               │
                   │    ├─ Dashboard                           │
                   │    ├─ Events / Search                     │
                   │    ├─ Alerts                              │
                   │    ├─ Rules                               │
                   │    └─ Threat Intel                        │
                   └──────────────────────────────────────────┘
```

## Configuration

The essentials. Every setting lives in [`backend/app/config.py`](backend/app/config.py).

| Variable | Default | Description |
|----------|---------|-------------|
| `DATABASE_URL` | (required) | PostgreSQL async URL |
| `REDIS_URL` | `redis://redis:6379` | Redis connection URL |
| `SECRET_KEY` | (required) | signs sessions; derives the at-rest encryption key. Back it up |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | `admin` / (required) | bootstrap admin |
| `CORRELATION_STATE_BACKEND` | `memory` | `redis` for several workers or replicas |
| `EVENT_RETENTION_DAYS` | `90` | whole day partitions older than this are dropped |
| `METRICS_TOKEN` | - | bearer token required by `/metrics` |
| `ANTHROPIC_API_KEY` | - | enables the AI copilot and triage |
| `AI_AUTO_TRIAGE` | `off` | `high` / `critical`: triage new alerts automatically |
| `DEMO_MODE` | `false` | public read-only demo with scripted attack replays |
| `SYSLOG_PORT` | `5514` | UDP/TCP syslog listener |
| `THREAT_INTEL_ABUSEIPDB_KEY`, `THREAT_INTEL_VIRUSTOTAL_KEY` | - | enrichment |
| `SLACK_WEBHOOK_URL`, `SMTP_HOST`, `ALERT_EMAIL` | - | notifications |
| `REMOTE_CONTROL` | `false` | people can approve actions on their own machines, if the agents allow it too ([docs/network.md](docs/network.md#remote-control)) |
| `EXPO_PUSH`, or `APNS_TEAM_ID`, `APNS_KEY_ID` and `APNS_PRIVATE_KEY` | - | push to the iOS app ([docs/ios-push.md](docs/ios-push.md)) |

## Development

```bash
# Backend only (needs running postgres and redis)
cd backend
pip install -r requirements.txt -r requirements-dev.txt
uvicorn app.main:app --reload --port 8000

# Tests: unit tests need nothing; DB-backed tests run when SIEMLESS_TEST_DATABASE_URL
# points at a migrated PostgreSQL
python -m pytest
python -m app.cli.detections test      # 204 detection cases
python -m app.cli.playbooks test       # 51 playbook cases
python -m app.cli.packs test           # content packs (23 cases)
cd ../agent && go test ./...           # endpoint agent

# Browser E2E against a running instance
cd frontend && E2E_BASE_URL=http://localhost:8000 E2E_ADMIN_PASSWORD=... npx playwright test

# Frontend only
cd frontend
npm install
npm run dev
```

## License

SiemLess is licensed under the [Apache License 2.0](LICENSE). Bundled
third-party data (MITRE ATT&CK, OTRF Security-Datasets, Stratus Red Team
logs) keeps its own terms; see [NOTICE](NOTICE).
