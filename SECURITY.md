# Security policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 1.x     | ✅ security fixes |
| < 1.0   | ❌ |

## Reporting a vulnerability

Please **do not open a public issue** for a security problem.

Report it privately through GitHub: **Security → Report a vulnerability** on
this repository (private vulnerability reporting). Include the affected
version or commit, a description, reproduction steps or a proof of concept,
and the impact you expect.

What to expect:

- acknowledgement within **3 business days**;
- an initial assessment (severity, affected versions) within **7 days**;
- a fix or mitigation for high/critical issues targeted within **30 days**,
  coordinated with you before anything is disclosed;
- credit in the release notes if you want it.

## Scope

In scope: the backend API, the web UI, the desktop app, the MCP server, the
container image, the Helm chart, and the release pipeline.

Out of scope: the public demo's *intended* read-only access (it is meant to
be reachable with no password); volumetric DoS; findings that need an
already-compromised administrator account or host; vulnerabilities in
third-party services SiemLess integrates with.

## How SiemLess is hardened

The design and its trust boundaries are described in
[docs/threat-model.md](docs/threat-model.md). In short:

- **Authentication**: local passwords stored as SHA-256 + bcrypt (cost 12),
  TOTP MFA with replay protection and hashed recovery codes, HttpOnly +
  SameSite session cookies, 60-minute JWTs, login rate limiting, OIDC SSO
  with SCIM 2.0 deprovisioning. The app refuses to start with a default
  `SECRET_KEY` or no admin password unless `DEBUG=true`.
- **Secrets at rest**: integration credentials, API keys, the OIDC client
  secret and MFA seeds are encrypted (Fernet, key derived from `SECRET_KEY`).
- **Audit**: every state-changing request and every sign-in attempt is
  logged and exportable as NDJSON.
- **Authorization**: RBAC is fail-closed (unknown roles get read-only); API
  tokens carry a scope (`full`, `agent`, `ingest`, `scim`, `readonly`) enforced on every
  route, so a new endpoint is denied to scoped tokens until it is allowed
  on purpose.
- **AI and automation guardrails**: the AI agent can only *propose*
  containment; a human approves it. Playbook containment steps are
  approval-gated and run in dry-run until an admin switches a playbook live.
  Every agent request is audited.
- **Input handling**: sandboxed playbook expressions (AST allowlist, no
  `eval`), ReDoS-safe regexes, `defusedxml` for XML, log-injection-safe
  logging, outbound TLS always verified.
- **Supply chain**: CodeQL, pip-audit, npm audit, gitleaks, Trivy image scans
  and an SBOM on every PR. Release images are signed keylessly with Sigstore
  cosign and carry SLSA provenance. See [the release workflow](.github/workflows/release.yml).

### Verifying a release image

```bash
cosign verify ghcr.io/mrnickrushing/siemless:1.0.0 \
  --certificate-identity-regexp '^https://github.com/mrnickrushing/SiemLess/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```
