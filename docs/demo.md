# Live demo mode

A SiemLess instance started with `DEMO_MODE=true` is a self-running showcase:
a visitor clicks **Explore the demo** on the login page and, within about
30 seconds, watches an intrusion unfold across Okta, AWS CloudTrail and
Kubernetes audit logs — detections fire, a case groups the alerts, and the AI
triage agent's draft and containment proposals wait for a human.

![Alert queue while the cloud account takeover replays](images/demo-alerts-live.png)

| | |
|---|---|
| ![Login](images/demo-login.png) | ![Dashboard](images/demo-dashboard.png) |
| ![ATT&CK coverage](images/demo-attack-coverage.png) | ![Agent activity](images/demo-agent-activity.png) |

> **Never enable `DEMO_MODE` on a SIEM that holds real data.** Demo mode
> deletes events, alerts, cases and agent records older than
> `DEMO_RETENTION_HOURS`.

## What is real and what is scripted

* **Real:** every event is a vendor-format record (the same samples the
  detection tests use, in `backend/detections/samples`) sent through
  `LogParser` and `store_event`. Alerts come from the live correlation engine;
  nothing inserts alerts directly. The case is opened by the same code as
  `POST /cases/from-alert/{id}`.
* **Scripted:** what an analyst or an LLM would normally produce — the AI
  triage draft and containment proposals (attributed to `agent:demo-triage`
  and prefixed *"Scripted demo agent — canned text, not an LLM"*), and the
  analyst closing two benign alerts as false positives so the Detection
  Metrics page has numbers. Connect a real agent with the MCP server
  (`mcp-server/`) to replace the scripted one.

## Scenarios

Scenarios are YAML files in `backend/demo/scenarios`. Each declares the
detections it must fire (`expects`); `tests/test_demo/test_scenarios.py`
replays every scenario offline through the real parser and correlation state
and fails if the set of rules that fire differs.

| Scenario | Story | Detections |
|---|---|---|
| `cloud-account-takeover` | Okta password spray → attacker signs in as the victim 30 min after a New York login → AWS console login without MFA → IAM access key for a backdoor user → CloudTrail `StopLogging` → root account used | okta-password-spray, identity-impossible-travel, aws-console-login-without-mfa, aws-iam-access-key-created, aws-cloudtrail-logging-tampered, aws-root-account-usage |
| `kubernetes-breakout` | Anonymous API request allowed → leaked developer kubeconfig lists secrets → privileged pod → `kubectl exec` into it | k8s-anonymous-request-allowed, k8s-secrets-enumerated, k8s-privileged-pod-created, k8s-exec-into-pod |
| `noisy-monday` (background) | Okta and SSH logins, web traffic, firewall accepts, read-only AWS and Kubernetes calls, plus two false positives an analyst closes (admin `sudo`, a mistyped password) | siemless-sudo-root, siemless-failed-logins-same-user |

Attacker IPs, victims and pod names are picked at random per replay, so
consecutive replays raise fresh alerts. Before an attack replays, alerts its
previous run left open are closed ("Demo reset").

Step format (see the docstring in `backend/app/services/demo/scenarios.py`):

```yaml
- title: AWS console sign-in without MFA
  sample: aws/console_login.json        # or json: {...} or raw: "<log line>"
  at: -1800                             # event time relative to when the step plays
  repeat: 6                             # optional, with every: <seconds>
  patch:
    userIdentity.userName: "{{victim.iam}}"
    sourceIPAddress: "{{attacker.ip}}"
    additionalEventData.MFAUsed: "No"
```

## How the demo runs

1. On startup, if there is no data from the last `DEMO_RETENTION_HOURS`,
   `noisy-monday` and every attack scenario are replayed at once so the first
   visitor sees full dashboards.
2. Every `DEMO_REPLAY_INTERVAL_MINUTES` the runner prunes old data, replays
   `noisy-monday`, then replays the next attack in `DEMO_SCENARIOS` **live**
   (`DEMO_STEP_PAUSE_SECONDS` between steps).
3. Visitors can press **Replay attack now** in the banner. Replays are global
   (everyone watching sees the same attack), one at a time, and rate-limited
   to one per `DEMO_REPLAY_COOLDOWN_SECONDS`.

While a replay runs, the banner shows the scenario and current step, and the
UI refreshes its data after each step so alerts visibly arrive.

## The read-only demo login

`POST /api/v1/auth/demo-login` (404 unless `DEMO_MODE=true`) issues a session
JWT for `DEMO_USERNAME` carrying `scope: readonly`. The scope is checked
server-side on every request in `get_current_user`, identically for the
cookie and for a Bearer header, and a JWT with an unknown scope is rejected:

* **Allowed:** every `GET`, except configuration that can hold credentials
  (`/admin`, `/auth/oidc/configs`, `/connectors`, `/integrations`,
  `/threat-feeds`, `/retention`); `POST /auth/logout`;
  `POST /rules/{id}/run-tests` (replays sample logs, stores nothing);
  `POST /demo/replay` (rate-limited).
* **Refused (403):** everything else — alert updates, case creation, rule
  edits, ingestion, Sigma import, approvals, token management.
* `require_human` (containment approval, triage acceptance) refuses readonly
  sessions as well, so an approval is blocked twice.

The UI hides controls that would change something and refuses other writes
client-side with a clear message, but the server is the enforcement point
(`tests/test_demo/test_readonly.py`).

## Keeping the demo healthy

- **Self-resetting.** Nothing a visitor does persists: the demo login is a
  read-only token. Scenario data older than `DEMO_RETENTION_HOURS` is pruned
  and a scenario replays every `DEMO_REPLAY_INTERVAL_MINUTES`, so the demo is
  never empty and never grows without bound.
- **Synthetic monitoring.** [`.github/workflows/uptime.yml`](../.github/workflows/uptime.yml)
  runs every 15 minutes. It checks `/health` on both deployments, then logs in
  to the demo and asserts the detection library (≥ 50 rules), the playbook
  library (≥ 10) and recent alerts are actually there. A failure fails the run
  (GitHub emails the owner) and opens one `uptime` issue, which the next
  passing run closes.
- **Image contents are tested.** `backend/tests/test_packaging.py` fails CI if
  either Dockerfile stops copying a directory the app loads at runtime
  (`detections/`, `playbooks/`, `demo/`, ...).

## Settings

| Variable | Default | |
|---|---|---|
| `DEMO_MODE` | `false` | Turn the demo on |
| `DEMO_USERNAME` | `demo` | Name shown for demo sessions |
| `DEMO_SESSION_MINUTES` | `120` | Demo session lifetime |
| `DEMO_REPLAY_INTERVAL_MINUTES` | `10` | Scheduled replay interval |
| `DEMO_RETENTION_HOURS` | `24` | Older demo data is deleted |
| `DEMO_REPLAY_COOLDOWN_SECONDS` | `120` | Minimum gap between visitor-triggered replays |
| `DEMO_STEP_PAUSE_SECONDS` | `2.5` | Gap between steps in a live replay |
| `DEMO_SCENARIOS` | `cloud-account-takeover,kubernetes-breakout` | Attack rotation |

Run one locally:

```bash
DEMO_MODE=true DEMO_REPLAY_INTERVAL_MINUTES=5 docker compose up
# open http://localhost:3000 and click "Explore the demo"
```

## Replaying scenarios against any SiemLess

`app.cli.demo` sends a scenario's records to `POST /api/v1/ingest/raw`, so it
works against a normal (non-demo) instance or the kind cluster too:

```bash
cd backend
python -m app.cli.demo list
python -m app.cli.demo run cloud-account-takeover --url http://localhost:8000 --token <token> --pause 2
```

With an `ingest`-scoped token it only sends events. With a `full` token it
also reports which detections fired (`FIRED` / `MISSING`, exit code 1 if any
expected rule did not fire), and `--followups` opens the case and files the
scripted triage draft and proposals.
