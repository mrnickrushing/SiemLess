# Threat model

A SIEM is a high-value target: it holds credentials for the systems it can
act on, sees every log, and an attacker who can blind or steer it can hide.
This document lists what SiemLess protects, where the trust boundaries are,
the threats at each one (STRIDE), and what mitigates them, including the
risks that are **accepted** or **open**.

## Assets

| Asset | Why it matters |
| --- | --- |
| Integration credentials (AWS, Okta, Entra, Kubernetes, Cloudflare, EDR, Slack) | They let playbooks *change* production: disable users, revoke keys, isolate hosts |
| Security events and alerts | Contain usernames, IPs, hostnames and command lines; their integrity is what makes detection trustworthy |
| Detection rules, suppressions, playbooks | Changing them quietly is how an attacker blinds the SIEM |
| User accounts, API tokens, `SECRET_KEY` | Every other control depends on them |
| Audit trail (agent actions, approvals, playbook runs) | What lets you prove who did what |

## Trust boundaries

```
 log sources ──(1)──►  ingest (syslog, HTTP, webhooks)
                               │
 analysts ──(2)──► web UI / API ◄──(3)── AI agent (MCP, scoped token)
 desktop app ─(2)─┘            │
                               ├──(4)──► LLM provider (Anthropic API)
                               ├──(5)──► integrations (AWS, Okta, k8s, …)
                               ▼
                     PostgreSQL / Redis (6)
```

### 1. Log sources → ingest

| Threat | Mitigation |
| --- | --- |
| **Spoofing**: forged events from an unauthenticated sender | HTTP ingest needs an `ingest`-scoped token (it can only `POST /ingest/*`). Syslog is unauthenticated by protocol; run it on a private network or behind TLS syslog forwarding |
| **Tampering**: log lines that inject fake log records into SiemLess's own logs | All attacker-controlled values pass through `_log_safe` (CR/LF and control characters escaped) |
| **DoS**: oversized or pathological input | Upload-size and per-batch event limits (HTTP 413); built-in regexes avoid catastrophic backtracking and user-supplied patterns with nested quantifiers are refused (ReDoS) |
| **Elevation**: crafted XML or JSON exploiting a parser | Windows event XML is parsed with `defusedxml` (no external entities) |
| **Prompt injection**: log content written to steer the AI triage agent | Log content is passed to the model as data. The agent's tools are read-only plus *propose* containment, so the worst outcome is a misleading draft that a human reviews. Containment always needs human approval |

### 2. Analysts / desktop app → API

| Threat | Mitigation |
| --- | --- |
| **Spoofing**: credential stuffing, phishing | bcrypt (cost 12, verified off the event loop) for local passwords (12 chars to 72 bytes), constant-time bootstrap-admin check, per-user rate limiting and lockout, **TOTP MFA** with replay protection and hashed one-time recovery codes, OIDC SSO |
| **Session theft** | HttpOnly + SameSite=Lax cookies, HSTS, CSP, `X-Frame-Options: DENY`, 60-minute JWT lifetime |
| **Elevation**: a low-privilege user calling admin routes | RBAC is fail-closed (`RBAC_DEFAULT_ROLE=readonly`); token scopes are deny-by-default per route |
| **Repudiation** | Every state-changing request and every sign-in attempt goes into `audit_log` (actor, scope, token, path, status, IP); NDJSON export for off-box retention |
| **Stale access** after someone leaves | SCIM 2.0 deprovisioning from the IdP; a deactivated or deleted user is refused on every session and token within 30 s |
| **Desktop app**: a malicious server or a man in the middle | The desktop app pins the server certificate on first connect and runs the UI with context isolation and no Node integration |

### 3. AI agent → API

| Threat | Mitigation |
| --- | --- |
| **Elevation**: the agent approving or running containment itself | `agent` scope allowlist: read, enrich, draft triage, *propose* actions. Approval endpoints reject non-human principals (`require_human`) |
| **Runaway cost** | Daily token budgets, global and per user; bounded tool calls and output tokens per triage |
| **Repudiation** | Agent audit middleware records every agent request; the agent-eval CI suite red-teams the guardrails |

### 3a. Network probes (agents that look at their network)

| Threat | Mitigation |
| --- | --- |
| **Elevation**: a compromised server or account using agents to scan or reach other networks | The agent checks every address against the `networks` in its own config right before contacting it, names after resolving them. Private IPv4 only, empty by default, not settable from the server. No commands, paths or payloads: connect, ping and lookup only |
| **Elevation**: reaching internal services through the server itself | Scanning from the server is off unless `NETWORK_SCAN_FROM_SERVER`, then admin only and private ranges only (no loopback, no cloud metadata) |
| **Tampering**: a device or a hijacked agent reporting hostile names or addresses | An agent reports only its own scans and devices, inside the scanned network. Sizes are bounded, names reduced to `A-Z a-z 0-9 . _ -`, and alert mails and Slack messages escape them |
| **Information disclosure**: a customer seeing another's network | Row-level security on every network table; rows inherit the probe's tenant |
| **Information disclosure**: SNMP credentials | Only in the agent's own config, which it refuses to load if others can read it. Never sent to the server, never logged. SNMPv3 with SHA-256 and AES supported. *Accepted*: a v2c community is readable on the wire |
| **Elevation**: changing a device over SNMP | The agent has no code for SNMP writes and reads a fixed list of values from devices listed in its own config |
| **Tampering**: a device answering SNMP with hostile data | Own BER decoder with bounded sizes, walks and time, fuzz-tested; text is cleaned and bounded by the agent and again by the server. A device can lie about itself and its neighbours, so the map shows how it knows each connection |
| **Information disclosure**: vulnerability lookups | Off by default. Only a product name and version go to NVD, never addresses, names or serial numbers |
| **Information disclosure**: traffic summaries showing what people do | Only device, service and amounts leave the agent. Whom they talk to is off unless the agent's own config switches it on. Kept for 7 days |
| **Tampering**: forged or hostile NetFlow, IPFIX or sFlow packets | Senders not in the agent's config are dropped before decoding. Own decoder with bounded templates, fields and memory, fuzz-tested. *Accepted*: UDP senders can be forged from inside the network, so amounts can be made up |
| **Information disclosure**: passwords in device configurations | Complete backups stay on the agent's host (0700/0600). The server gets a copy with secrets replaced by keyed marks, and only analysts can read it. *Accepted*: recognizing secrets goes by words and shapes, so one in an unexpected place (a description, a banner) is not recognized |
| **Spoofing**: another host answering as the device | Host keys must be pinned in a file beforehand; keys only, no agent, no forwarding, no user or system SSH config |
| **Elevation**: the server using the agent's SSH access | One constant, reading command per type of device. The server can only name a device that is in the agent's own list |
| **Tampering**: a hostile configuration | Text only, 512 KB at most, control and direction characters removed. The comparison has fixed bounds on work |
| **Information disclosure**: computer health showing what people do | Off without a `computer` block in the agent's own config, and each part of it is separate. Programs by name only, no arguments, users or paths. Kept for 7 days |
| **Information disclosure**: cloud app lookups as surveillance | Off by default. Names are matched on the agent against a built-in list of apps; all others stay there. Only device, app and day are stored, for 30 days, and only analysts see which device: alerts name only the app. Devices outside `networks` are dropped twice. *Accepted*: an administrator of the host can still read its DNS log |
| **Elevation**: changing a computer through its health report | The report is one-way. Service names come from the agent's own config, and the agent only asks for their state |
| **Tampering**: a hijacked agent making up health or apps | Only about itself, and devices inside its own networks. Bounded, cleaned, unknown apps ignored |
| **Denial of service** | One scan at a time, 64 connections at once, networks of /20 at most, five waiting tool runs per probe |

### 3a-2. Remote control of machines

The server is not trusted here. It is the attacker in most of these rows.

| Threat | Mitigation |
| --- | --- |
| **Elevation**: a compromised server, database or administrator account running things on machines | The agent verifies every approval itself: HMAC-SHA256 over its own id, the approver, the action, the target and the time, with a secret that only the phone and that agent have. Terminals and tunnels need a pinned Ed25519 key on both sides (TLS 1.3, mutual, no tickets). The server has neither, and the web console never approves anything, because its code comes from the server |
| **Replay**: using an approval again | Accepted once, within 5 minutes, and in rising order. That it was used is on disk before anything happens, so a restart or a power cut does not bring it back. A damaged record stops the agent |
| **Tampering**: changing an approval, or using it on another machine | Everything that matters is in the proof, and line breaks are refused, so the parts cannot run into each other. A phone's secret opens no session, a computer's key approves no action |
| **Elevation**: more than was meant to be allowed | Services, complete command lines, the terminal's user and tunnel targets come only from the agent's config, which must belong to its user and not be writable by others. No shell. Tunnel targets only inside `networks` or at 127.0.0.1. Off in agent and server by default, never in the demo |
| **Spoofing**: the server putting itself between the two ends of a session | Both keys are carried over by hand and compared on both sides. What a session is for travels inside the encryption. A changed key is refused, not asked about |
| **Guessing** | 160-bit secrets. Five wrong approvals in a row lock the agent for 15 minutes. *Accepted*: that lets a hacked server lock approvals out |
| **Elevation**: API tokens, the AI agent or playbooks | Signed-in people only. Using needs `admin`, seeing and stopping needs `analyst` |
| **Information disclosure**: at the server | It stores no secrets, keys or session contents, a proof only until the agent has fetched it or it expired, and a code only as a hash in memory. *Accepted*: output of commands is stored, and how much a session transferred and when is visible to it |
| **Repudiation** | Every use is recorded with who asked, who approved, what, why and the result, for a year. The agent writes its own log. A session raises an alert, and so does a refusal. *Accepted*: what is typed in a terminal is not recorded |
| **Denial of service** | Two sessions at once, an hour at most, 10 minutes idle, bounded frames, windows and buffers (fuzz-tested). An agent asks a server that answers at once no more than five times a second |
| **A stolen phone or laptop** | *Accepted* until its approver is removed from the config. The phone's secret is readable only while the phone is unlocked, and not in backups. It also takes a signed-in administrator account |

### 3b. Identity provider → SCIM

| Threat | Mitigation |
| --- | --- |
| **Elevation**: a leaked SCIM token creating an admin | The `scim` scope reaches only `/scim/v2/*`. It can set a role, so treat it like an admin credential: store it only in the IdP and rotate it if it leaks. Role changes and provisioning are written to the audit log |

### 3c. Monitoring → `/metrics`

| Threat | Mitigation |
| --- | --- |
| **Information disclosure**: event volumes and route latencies | No event content is exposed. Set `METRICS_TOKEN` to require a bearer token, or keep `/metrics` on a private network |

### 4. SiemLess → LLM provider

| Threat | Mitigation |
| --- | --- |
| **Information disclosure**: event data sent to a third party | AI features are opt-in (`AI_ENABLED`, `AI_AUTO_TRIAGE=off` by default) and only send the alert's context. *Accepted*: when AI is enabled, alert context leaves the deployment. Disable AI where that is not acceptable |

### 5. SiemLess → integrations (playbooks)

| Threat | Mitigation |
| --- | --- |
| **Tampering / Elevation**: a playbook doing damage by mistake or on purpose | Playbooks start in **dry-run**; only an admin switches one live. Containment steps are behind human approval with the rendered plan shown. Pure safety checks (e.g. never block private, allowlisted or own IPs) run for real even in tests |
| **Expression injection** in playbook templates | Sandboxed expression language: AST allowlist, no attribute access to dunders, no `eval`, bounded string sizes |
| **MITM** on outbound calls | TLS is always verified; Kubernetes uses a pinned cluster CA (`ca_cert`). There is no option to turn verification off |
| **Information disclosure**: credentials leaking into run logs | Step inputs and outputs are redacted before they are stored |

### 6. Data at rest

| Threat | Mitigation |
| --- | --- |
| **Information disclosure**: a database dump exposes integration secrets | Integration secrets are encrypted at rest with a key derived from `SECRET_KEY` (see `app/services/secrets_box.py`). Back up `SECRET_KEY` separately from the database |
| **Tampering** with the audit trail by a DB admin | *Accepted*: a database superuser is trusted. Export the audit log to an external store (see the audit export API) for tamper evidence |

## Supply chain

| Threat | Mitigation |
| --- | --- |
| Vulnerable dependency | pip-audit, npm audit and Trivy on every PR; Dependabot |
| Leaked secret in the repo | gitleaks on every PR |
| Tampered release image | Images are built by GitHub Actions from a tag, signed keylessly (cosign with GitHub OIDC), with SBOM and SLSA provenance attestations. Verify before deploying (see `SECURITY.md`) |
| Unsigned desktop installers | *Accepted for now*: installers are published with SHA256SUMS. Code signing needs a certificate (`CSC_LINK`) |

## Out of scope

- A compromised host running SiemLess (an attacker there can read
  `SECRET_KEY`).
- Volumetric DoS: put SiemLess behind a load balancer or WAF.
- The public demo's read-only access, which is intentional.
