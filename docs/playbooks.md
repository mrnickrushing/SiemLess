# Response playbooks (SOAR)

SiemLess ships playbooks as code. There are 15 playbooks in `backend/playbooks/*.yml` and each one has its own test suite in `backend/playbooks/tests/`. Every playbook is tied to the detection rules that trigger it, to ATT&CK techniques and to NIST SP 800-61 phases. A sync loads them into the database on startup (`PLAYBOOKS_SYNC_ON_STARTUP`), and the sync never overwrites a playbook an analyst has edited.

![Response Playbooks page](screenshots/playbooks.png)

## Safety model

- **Dry run is the default.** New, synced and edited playbooks all start in `dry_run`. A dry-run playbook renders the exact API call each action *would* make and changes nothing. Only an admin can switch a playbook to `live` (`POST /api/v1/playbooks/{id}/mode`), and changing the steps of a live playbook drops it back to dry run.
- **Human approval gates.** An `approval` step pauses the run and records a `playbook_approvals` row that holds the rendered plan of what approval will do. The run resumes only after a human decides. Approvals are decided with a compare-and-set, so a double click or two analysts can't decide the same request twice.
  - Expired requests follow the step's `on_timeout` policy: `abort`, `continue` or `goto`.
  - The library linter refuses any high-risk external action that has no approval gate before it, unless the step carries an explicit `auto_approved_reason`.
- **Scopes.**
  - `readonly` (the public demo) can view playbooks, runs and approvals, and can simulate.
  - `agent` (the MCP triage agent) can't approve, trigger, edit or change modes.
  - Approving, triggering and editing all require a human session.
- **No credentials in YAML.** An action names an integration (`integration: prod-aws`). Its secrets live in the Integrations store, where they are masked in the API. Secret-looking values are also redacted from run records.
- **Safe expressions.** `if:`, `foreach:` and `{{ templates }}` run on an AST-whitelisted sandbox: no attribute calls, no comprehensions, and limits on size and depth. Its `regex()` refuses patterns with nested quantifiers, the shape that causes catastrophic backtracking.

## Engine

Each step has an `id` and a NIST `phase`. Steps can also use:

- `if`
- `foreach` (capped at 50 items)
- `params` (templated)
- `retries` and `retry_backoff`
- `timeout`
- `on_failure: continue | stop | goto:<id>`

Executor state is saved after every step, so a run survives restarts and approval pauses. Each run keeps a snapshot of the playbook it started with. Triggers can match on detection rule IDs, minimum severity and an `if:` expression, and have a per-alert cooldown.

## Action library

There are 44 actions (`python -m app.cli.playbooks actions`). Each one has parameter validation, a dry-run plan, idempotency handling and mocked tests (httpx `MockTransport` / botocore `Stubber`).

| Provider | Actions |
|---|---|
| AWS | deactivate access key, quarantine principal (deny-all), revoke role sessions, disable console login, enforce MFA, snapshot volumes, isolate instance, restart CloudTrail logging, block S3 public access, suspend S3 lifecycle, revoke SG ingress |
| Okta | suspend user, clear sessions, reset factors, expire password, add to group, list factors |
| Entra ID | revoke sessions, disable account, confirm compromised |
| Kubernetes | isolate pod (label + deny-all NetworkPolicy), delete pod, cordon node, revoke binding (saved first), capture pod evidence |
| Network / EDR | block-safety check, Cloudflare IP block, firewall webhook template, CrowdStrike / SentinelOne host isolation templates |
| Enrichment | threat intel, asset, sign-in history, related alerts, event query, GeoIP |
| Collaboration | case create / attach evidence, alert status, watchlist, ticket, Slack, PagerDuty, email, webhook |

## CLI

```bash
cd backend
python -m app.cli.playbooks test      # 48 cases: each proves its detection fires and the expected calls are made
python -m app.cli.playbooks lint      # schema, params, expressions, goto targets, ATT&CK ids, approval gating
python -m app.cli.playbooks graph aws-cloudtrail-tampering-response   # Mermaid flowchart
```

## Try it

Replay a demo scenario (for example `cloud-account-takeover`), then open **Response Playbooks**. The dry-run runs appear with per-step results, and the approval requests appear at the top with the exact plan they would execute.
