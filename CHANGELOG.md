# Changelog

All notable changes to SiemLess. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- **SigmaHQ sync** ([docs](docs/sigma-sync.md)): subscribe to SigmaHQ or any Sigma rule repository.
  - Scheduled, revision-aware pulls.
  - Filters by path, status and level.
  - A preview that writes nothing.
  - Updates that keep enable/disable choices, suppressions and local edits, and record rule versions.
  - Removals disable rather than delete.
  - Full per-run change history. Rules → *Sigma sources* in the UI.

  Against SigmaHQ's 3,164 main rules: 2,619 imported with the default filters in about 12 seconds, and
  17 reported as not convertible.

## [1.1.0] - 2026-11-29

SiemLess is now open source under the Apache License 2.0. This release adds
an endpoint agent, an ecosystem for detection content, network monitoring,
long-term storage and multi-tenancy for managed security providers.

### Added

**Endpoint agent** (`agent/`, Go, Linux and Windows)
- Enrols with an `enroll`-scoped token and gets its own revocable
  `endpoint`-scoped credential.
- Ships log files, monitors file integrity and reports installed software
  into asset inventory.
- Isolates and un-isolates the host with nftables (Linux) or Windows
  Firewall, keeping only its own link to SiemLess open. The
  `endpoint.isolate_host` playbook action drives this.
- Runs only a fixed set of commands. It never executes command lines it
  receives.

**Purple team**
- Runs built-in Atomic Red Team tests on opted-in lab endpoints
  (`--allow-atomic`).
- Each test is scored detected or missed, depending on whether an alert
  cites the host's events after the run. Coverage is reported per ATT&CK
  technique.

**Content packs**
- One versioned package holds a product's declarative parsers (JSON, CSV,
  regex), detections and playbooks. Its tests gate the install, it carries
  an Ed25519 signature, and installing it takes one click. Three built-in
  packs: Microsoft 365, Palo Alto NGFW and CrowdStrike Falcon.

**Network security monitoring**
- Zeek (conn, dns, http, ssl, ssh, notice, files, x509) and Suricata EVE parsers.
- Five detections: port scan, SSH brute force, DNS tunnelling, high-severity
  IDS alerts and Zeek scan notices. A file-integrity detection for critical
  files.

**Dashboards and scheduled searches**
- Custom dashboards built from pipe-query panels, with a SOC overview
  dashboard included.
- Scheduled searches that raise deduplicated alerts on a threshold, or email
  HTML reports.

**Threat intelligence**
- TAXII 2.1 client: an API root or a single collection, incremental and
  paged.
- STIX 2.1 import. Only atomic patterns become indicators.
- The MISP connector now pulls `to_ids` attributes page by page, including
  composite types, tags and threat level.
- Retro-hunt: every feed pull searches stored events for the indicators it
  added, and raises one deduplicated alert per indicator. Analysts can also
  run it on demand.
- Live enrichment now matches domains and URLs too.

**ClickHouse event store** (optional, `CLICKHOUSE_URL`)
- Events are also written, in batches, to a day-partitioned MergeTree table
  with a TTL.
- Pipe queries can run on ClickHouse with the same semantics. They are
  checked against PostgreSQL in CI on a real ClickHouse server.
- `python -m app.cli.clickhouse backfill` copies stored history.

**Multi-tenancy for MSSPs** (`MULTI_TENANT=true`)
- Organizations are tenants.
- PostgreSQL row-level security isolates events, alerts, cases, assets,
  endpoints, runs, dashboards and searches. A dedicated database role keeps
  the policies in force even for superuser connections.
- Correlation state, scheduled searches, retro-hunt, ClickHouse queries,
  admin and SCIM are all tenant-scoped.
- Provider staff can switch tenants. Customers cannot change shared
  configuration.

### Changed
- Licensed under Apache-2.0 (`LICENSE`, `NOTICE`).
- Asset hostnames and saved-search names are unique per tenant rather than
  globally (migration 0028).
- `python -m app.cli.packs test` runs in CI, alongside the detection and
  playbook tests.

### Upgrade notes
- Migrations 0025 to 0028 run at start-up.
- 0028 adds `tenant_id` columns with a constant default (no table rewrite)
  and enables row-level security.
- It tries to create the NOLOGIN role `siemless_tenant`. If the database
  user lacks CREATEROLE, the role is skipped and a warning is logged.
  Multi-tenancy then relies on FORCE ROW LEVEL SECURITY, which does not
  apply to superusers.
- With `MULTI_TENANT=false` (the default), behaviour is unchanged.

## [1.0.0] - 2026-11-29

The first release with signed images, published benchmarks and the
operational features a security team needs before trusting a SIEM.

### Added

**Detection engineering**
- Detection-as-code: 54 YAML rules with should-fire and should-stay-quiet
  logs (185 test cases, run in CI), including real Stratus Red Team
  detonations for attack-emulation validation.
- Sigma import (99.4% of the 3,164 SigmaHQ rules) and export.
- MITRE ATT&CK coverage matrix (v20.1, revoked-technique mapping) and
  Navigator layer export.
- Suppressions/allowlists and per-rule metrics (volume, false-positive rate,
  time to triage).
- Pipe query language for hunting (`filter | stats | where | timechart | sort | head`)
  with SQL push-down.

**Response**
- SOAR playbooks as code: 15 playbooks over 45 actions (AWS, Okta, Entra ID,
  Kubernetes, Cloudflare, EDR, Slack, PagerDuty, Jira/ServiceNow, cases).
  They have a sandboxed expression language, resumable runs, human approval
  gates, dry-run by default, per-step audit and rollback commands, and 51
  offline test cases.

**AI**
- AI triage agent over MCP with an `agent` token scope: read, enrich and
  draft, but only *propose* containment. Every request is audited and a
  red-team eval suite runs in CI.
- AI copilot that teaches the product and answers questions with read-only
  tools, under per-user and global token budgets.

**Data**
- Cloud and identity sources: AWS CloudTrail, Okta System Log, Entra ID
  sign-ins, Kubernetes audit; endpoint telemetry from Windows events (XML,
  EVTX JSON, Winlogbeat, NXLog) and auditd.
- `POST /ingest/lines` shipper endpoint with envelope unwrapping; configs for
  Vector, Fluent Bit (Linux, Kubernetes, Windows), NXLog and rsyslog over TLS.
- In-app *Add Data Source* wizard with a least-privilege ingest token and a
  live first-event check.
- OCSF 1.3 rendering and `GET /events/export?format=ocsf|ecs|native` (NDJSON).

**Scale**
- Batched ingest path, Redis-backed correlation state for multiple replicas,
  rule index by log type.
- `security_events` range-partitioned by day (migration 0023), with partitions
  created ahead and whole-day retention via `EVENT_RETENTION_DAYS`.
- Published benchmarks ([docs/performance.md](docs/performance.md)): 1,453
  events/s with all rules on 4 vCPU, and 174 ms p50 for a 24-hour hunt over
  2.1 M events.

**Security and operations**
- Local accounts with bcrypt, TOTP MFA (replay-protected, recovery codes),
  OIDC SSO, SCIM 2.0 provisioning and deprovisioning, and a `scim` token scope.
- Audit log of every change and sign-in attempt, with NDJSON export.
- Credentials and MFA seeds encrypted at rest (Fernet, key derived from
  `SECRET_KEY`), with existing rows encrypted by migration 0024.
- Prometheus `/metrics`, `/health/ready`, alert rules, and an optional
  ServiceMonitor/PrometheusRule in the Helm chart.
- Backup and restore scripts with a checksummed manifest and row-count
  verification; operations runbook.
- Public demo with scripted attack replays, read-only access and a
  synthetic uptime check every 15 minutes.
- Linux and Windows desktop app (Electron, certificate pinning).
- Helm chart, kind lab with self-auditing Kubernetes, Railway deployment.

**Supply chain and quality**
- CI: backend tests with a coverage gate, detection and playbook test suites,
  Playwright end-to-end tests, Alembic upgrade/downgrade, Helm lint.
- Security: CodeQL, pip-audit, npm audit, gitleaks, Trivy and an SBOM on
  every PR.
- Release pipeline: multi-arch images on GHCR with SBOM and SLSA provenance,
  keyless cosign signatures, desktop installers with SHA256SUMS.
- `SECURITY.md` and a STRIDE threat model.

### Fixed
- The container images did not include the playbook library, so deployed
  instances had no playbooks.
- Under concurrent ingest: shared ORM objects across sessions, row locks held
  for a whole batch (deadlocks between batches firing the same rules), and
  unbounded alert evidence arrays.
- The bootstrap admin password check is now constant-time.
- Playbooks: the sign-in baseline excludes the triggering login; the
  exposed-port playbook revokes exactly the exposed rules (nested format,
  IPv6).
- RBAC fails closed; unauthenticated routers; ReDoS, XXE and log-injection
  findings from CodeQL.

[1.1.0]: https://github.com/mrnickrushing/SiemLess/releases/tag/v1.1.0
[1.0.0]: https://github.com/mrnickrushing/SiemLess/releases/tag/v1.0.0
