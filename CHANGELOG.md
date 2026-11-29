# Changelog

All notable changes to SiemLess. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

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

[1.0.0]: https://github.com/mrnickrushing/SiemLess/releases/tag/v1.0.0
