# SiemLess

A full-featured, self-hosted SIEM (Security Information and Event Management) tool built with Python FastAPI, React, and PostgreSQL.

## Features

- **Log Ingestion**: Syslog (UDP/TCP), file upload, HTTP API, batch ingestion, Kubernetes audit webhook
- **Log Parsing**: SSH, Apache/Nginx, iptables, sudo, Windows events, CEF, syslog RFC3164/5424, JSON,
  **AWS CloudTrail**, **Okta System Log**, **Microsoft Entra ID sign-ins**, **Kubernetes audit**
- **Detection-as-code**: every built-in rule is a YAML file with should-fire and should-stay-quiet
  test logs, run in GitHub Actions on every change ([`backend/detections`](backend/detections/README.md))
- **Sigma**: import Sigma rules (99.4% of the 3,164 SigmaHQ rules convert) and publish any rule as Sigma
- **MITRE ATT&CK coverage**: every rule maps to techniques; a coverage matrix shows what is detected,
  what is a gap, and exports an ATT&CK Navigator layer
- **Correlation Rules**: nested boolean conditions, thresholds, distinct-value counts, impossible travel,
  suppressions/allowlists for tuning without editing rule logic
- **Detection metrics**: alert volume, false-positive rate and time to triage per rule
- **AI triage agent (MCP)**: an agent can query events, enrich and draft a triage summary with evidence;
  containment needs human approval and every agent request is audited ([`mcp-server`](mcp-server/README.md))
- **Cases & timelines**: group related alerts into a case with a reconstructed event timeline and notes
- **Kubernetes**: Helm chart, plus a kind cluster that streams its own API audit log into SiemLess ([`deploy`](deploy/README.md))
- **Alerting**: Email, Slack, and webhook notifications
- **Threat Intelligence**: IP reputation, hash lookups via AbuseIPDB and VirusTotal
- **Dashboard**: Real-time charts, event timeline, top sources, severity distribution
- **Search**: Full-text search with structured filter syntax

## Quick Start

```bash
# Clone and start
git clone https://github.com/mrnickrushing/siemless
cd siemless

# Optional: configure threat intel keys, email, Slack
cp .env.example .env
# edit .env

# Launch all services
docker compose up -d

# Open the dashboard
open http://localhost:3000
```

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

## AI triage agent (MCP)

[`mcp-server/`](mcp-server/README.md) exposes SiemLess to an AI agent over the Model Context Protocol.
The agent uses an `agent`-scoped API token, which the API limits to reading, writing triage *drafts*
and *proposing* containment. A human approves proposals on the **Agent Activity** page, and every agent
request — allowed or denied — lands in the agent audit log.

Token scopes (`POST /api/v1/admin/tokens` with `"scope"`): `full` (default), `agent`, and `ingest`
(log shippers: `POST /ingest/*` only).

## Kubernetes

`deploy/helm/siemless` is a Helm chart; `deploy/kind/up.sh` creates a kind cluster whose kube-apiserver
audit webhook posts to `POST /api/v1/ingest/k8s-audit`, so the cluster SiemLess runs on is also a log
source. See [`deploy/README.md`](deploy/README.md).

## API Reference

The API is available at `http://localhost:8000/api/v1`. Interactive docs are available at `http://localhost:8000/api/docs`.

Every endpoint except `/health` and `/api/v1/auth/login` requires authentication: the session cookie
set by `/auth/login`, a Bearer JWT, or an API token from `/admin/tokens`.

### Key Endpoints

| Method | Path | Description |
|--------|------|-------------|
| POST | /ingest/event | Ingest single event |
| POST | /ingest/batch | Ingest batch (up to 1000) |
| POST | /ingest/file | Upload log file |
| GET | /events | List/filter events |
| GET | /alerts | List alerts |
| PATCH | /alerts/{id} | Update alert status |
| GET | /rules | List rules |
| POST | /rules | Create rule |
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

| Variable | Default | Description |
|----------|---------|-------------|
| `DATABASE_URL` | (required) | PostgreSQL async URL |
| `REDIS_URL` | `redis://redis:6379` | Redis connection URL |
| `SECRET_KEY` | (required) | JWT signing secret |
| `SYSLOG_PORT` | `5514` | UDP/TCP syslog listener port (internal; Railway proxy maps external 514 → 5514) |
| `THREAT_INTEL_ABUSEIPDB_KEY` | - | AbuseIPDB API key |
| `THREAT_INTEL_VIRUSTOTAL_KEY` | - | VirusTotal API key |
| `SLACK_WEBHOOK_URL` | - | Slack incoming webhook |
| `SMTP_HOST` | - | SMTP server for email alerts |
| `ALERT_EMAIL` | - | Destination email for alerts |

## Development

```bash
# Backend only (needs running postgres and redis)
cd backend
pip install -r requirements.txt -r requirements-dev.txt
uvicorn app.main:app --reload --port 8000

# Tests (no database needed)
python -m pytest
python -m app.cli.detections test

# Frontend only
cd frontend
npm install
npm run dev
```
