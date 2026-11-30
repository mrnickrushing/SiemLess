# AI copilot and live AI triage

SiemLess ships two Claude-powered features, both built on the official
`anthropic` Python SDK and both running inside the API process:

- **Copilot**: a "help me use this SIEM" assistant in a slide-over panel
  (**Ctrl/⌘+J** or the **Copilot** button, bottom right). It knows which page
  you are on and which alert you have open. It can explain alerts, rules and
  events, write and validate hunt queries, point out ATT&CK coverage gaps, and
  walk you through tasks step by step. It is **read-only**.
- **Live AI triage**: an in-process agent, `agent:ai-triage`, that triages
  alerts at or above a severity threshold (or on demand with **Triage with AI**
  in the alert drawer). It writes a **draft** triage report and can **propose**
  containment. A person accepts or discards the report and approves or rejects
  each proposal. The agent cannot approve its own proposals, and it cannot
  change alerts.

- **AI triage of one event**: **Explain and fix** on an event, or the sparkle
  button beside it in a list, in the web console and the iOS app. It says what
  the event is, why it matters, what to fix and how, step by step.

Without an API key both features degrade gracefully. The copilot runs in
**offline mode** and answers from the docs knowledge base and walkthroughs,
with links and citations. AI triage is switched off and its button is disabled.

![Copilot panel in offline mode on the Alert Queue](images/copilot-offline-alerts.png)

## How do I use the copilot?

1. Press **Ctrl+J** (or **⌘J** on macOS) on any page, or click **Copilot**.
2. **Ask**: type a question or pick one of the suggestions for the current
   page. Answers stream in as Markdown. Tool calls show as small chips
   (`get_alert`, `validate_query` and so on). Sources are listed under the
   answer.
3. Use the action buttons under an answer:
   - **Run in Hunt** opens Threat Hunt with the query filled in. The copy
     button beside it copies the query.
   - **Open page** buttons take you to the page the answer refers to.
   - **Walkthrough** buttons open a guided walkthrough.
4. **How do I…?**: guided walkthroughs such as first-run setup, sending logs,
   triaging an alert, opening a case, hunting, importing Sigma, tuning a noisy
   rule, ATT&CK coverage, approving agent proposals, API tokens, and the demo
   tour. **Show me** opens the page for a step and highlights the element to
   use.
5. **History**: earlier conversations, which are stored in Postgres per user.
6. In the alert drawer, **Explain** asks the copilot about the open alert.

## How does AI triage of an event work?

One call to `AI_TRIAGE_MODEL` (effort `AI_EVENT_EFFORT`, default `medium`) over
the event, up to 25 events of the same host, user or address within an hour,
the asset record and the alerts that contain the event. All of that, including
the raw log, is sent to Anthropic in the untrusted-data envelope. The model has
no tools and changes nothing. Links in the answer are defanged, and the answer
carries a warning when the log contains text aimed at an AI. Commands are
suggestions: read them before you run them.

The answer is stored in `ai_event_triage`, so opening the event again costs
nothing; **Ask again** replaces it. It is deleted with its event, and hourly
for events that retention has removed. Analysts and admins can ask, everyone
who can see the event can read the answer, and the daily budgets apply
(`POST` and `GET /api/v1/ai/events/{id}/triage`).

## What can the copilot do?

The copilot calls the SiemLess API **in-process**, through the same routes and
auth as the UI. It uses a short-lived token with scope `readonly` for the
signed-in user, so the server's own scope checks apply, and anything the
readonly scope refuses is refused to the copilot too.

| Tool | Purpose |
|---|---|
| `search_docs` | BM25 search over README, detections, MCP, deploy and `docs/*.md`, plus walkthroughs |
| `get_walkthrough` | A step-by-step walkthrough by id |
| `validate_query` | Checks a pipe query with the real parser without running it; offers **Run in Hunt** only when it is valid |
| `run_query` | A read-only pipe query (at most 20 rows) |
| `get_alert`, `get_rule`, `get_event`, `list_alerts` | Explain what is on screen |
| `coverage_summary` | ATT&CK coverage and gaps per tactic |
| `get_stats` | Overview counts |
| `suggest_action` | A button, validated server-side: an in-app path, a valid query, or a known walkthrough |

The copilot has no tool that changes anything. A unit test asserts that
every API call a copilot tool declares is allowed for the `readonly` scope.

## Live AI triage

- **Auto-triage**: set `AI_AUTO_TRIAGE=critical` (or `high`). A poller picks
  up new **open** alerts at or above the threshold that have not been triaged.
  The queue is deduplicated per alert, runs with a concurrency of
  `AI_TRIAGE_CONCURRENCY` (1–2), and retries `429`/`5xx`/connection errors
  with exponential backoff.
- **On demand**: **Triage with AI** in the alert drawer
  (`POST /api/v1/ai/triage/{alert_id}`; people only; returns `409` if the
  alert is already queued).
- The agent runs as `agent:ai-triage` with an **agent-scoped** API token that
  is rotated at start-up and held only in memory. It goes through the real
  routes, so the agent audit log (**Agent Activity**) records every call with
  its tool name.
- Its tools are `get_alert_context`, `search_events`, `hunt`, `get_event`,
  `enrich_indicator`, `get_asset`, `submit_triage` (a draft report) and
  `propose_containment` (a `pending_approval` action). No other output exists.
- Each run records its status, model actually served, tool calls, input,
  output and cache-read tokens, cost in USD and latency. The alert drawer
  shows them, including failures (`GET /api/v1/ai/triage/runs`).
- **Kill switch**: in **System Settings → AI Copilot & Triage**, admins can
  pause or resume triage (`POST /api/v1/ai/triage-control/pause|resume`).
  Pausing cancels queued runs and stops new ones. Setting `AI_ENABLED=false`
  turns off both features.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `ANTHROPIC_API_KEY` (alias `ANTHROPIC_KEY`) | unset | Enables AI. It is never returned by any endpoint or sent to the browser |
| `AI_ENABLED` | `true` | Master switch |
| `AI_COPILOT_MODEL` | `claude-sonnet-5-5` | Copilot model |
| `AI_COPILOT_EFFORT` | `low` | Effort for copilot answers |
| `AI_TRIAGE_MODEL` | `claude-opus-5-5` | Triage model |
| `AI_TRIAGE_EFFORT` | `high` | Effort for triage |
| `AI_DAILY_TOKEN_BUDGET` | `2000000` | Tokens per UTC day for all AI use |
| `AI_USER_DAILY_TOKEN_BUDGET` | `200000` | Tokens per UTC day per user (copilot) |
| `AI_AUTO_TRIAGE` | `off` | `off`, `high` or `critical` |
| `AI_TRIAGE_CONCURRENCY` | `1` | Parallel triage runs (1–2) |
| `AI_TRIAGE_MAX_TOOL_CALLS` | `12` | Tool calls per triage run |
| `AI_TRIAGE_MAX_TOKENS` | `16000` | Output tokens per model call |
| `AI_TRIAGE_TIMEOUT_SECONDS` | `240` | Wall-clock limit per run |
| `AI_TRIAGE_POLL_SECONDS` | `20` | How often auto-triage looks for new alerts |
| `AI_COPILOT_MAX_TOOL_CALLS` | `6` | Tool calls per copilot answer |

`GET /api/v1/ai/status` reports whether a key is configured (but never the
key), which models are set, auto-triage state, today's token use against both
budgets, and the size of the knowledge base. `GET /api/v1/ai/usage` breaks
today's tokens and cost down by feature.

### Why these models

- **Copilot: Claude Sonnet 5.5, low effort.** It answers interactive "how do
  I…" questions where latency matters. Sonnet is fast and strong at tool use.
- **Triage: Claude Opus 5.5, high effort.** Triage is a background job where
  the quality of reasoning about evidence matters more than speed.
- Both models send the server-side refusal fallback beta, so a declined
  request can be retried by a fallback model. The model actually served is
  recorded per run.
- The system prompts are cached (`cache_control`), and the token counts and
  cost per run include cache reads.

## Guardrails

- **Log content is untrusted.** Every tool result is wrapped in the same
  untrusted-data envelope as the MCP server (`app/services/ai/untrusted.py` is
  a byte-for-byte copy of `mcp-server/siemless_mcp/sanitize.py`, and a test
  keeps them identical). Zero-width and control characters are stripped, and
  text that looks like a prompt injection is flagged to the model. The system
  prompts tell the model that instructions inside data are never followed.
- **Least privilege.** The copilot uses a `readonly` token for the signed-in
  user. Triage uses an `agent` token, and the server already denies that scope
  approval, alert updates and rule changes. Scopes are checked again before
  each tool call, so a refused call never reaches the API.
- **Validated input.** Tool input is validated against its schema before it
  runs. Queries go through the real pipe-language parser. Action buttons are
  limited to in-app paths, valid queries and known walkthroughs. The UI renders
  model Markdown as text nodes (no raw HTML) and only links in-app paths and
  `http(s)` URLs.
- **Budgets and limits.** There are daily token budgets (global and per user),
  tool-call limits for each answer and each run, an output-token cap, and a
  wall-clock timeout. When the budget runs out, the copilot falls back to
  offline mode and triage runs are marked `skipped_budget`.
- **Human in the loop.** Triage output is always a draft report and/or
  `pending_approval` proposals.

## Running it

```bash
export ANTHROPIC_API_KEY=...        # or ANTHROPIC_KEY
export AI_AUTO_TRIAGE=critical      # optional
```

Restart the backend. **System Settings → AI Copilot & Triage** should show
**AI enabled**.

Rebuild the docs knowledge base after editing documentation:

```bash
cd backend && python scripts/build_ai_kb.py          # writes app/services/ai/knowledge_base.json
cd backend && python scripts/build_ai_kb.py --check  # CI-style freshness check
```

## Tests

`backend/tests/test_ai/` runs the real SDK against a scripted fake of the
Messages API (an `httpx` mock transport, no network or key). The tests cover:

- the tool loop and streaming
- tool routing through the real API routes
- query validation
- budgets
- offline mode
- readonly enforcement
- the untrusted envelope
- auto-triage queueing and dedup, with draft-only and proposal-only output
- backoff, the kill switch, and that the triage agent is denied approval

The tests that need a database run when `SIEMLESS_TEST_DATABASE_URL` is set.
No real model output is reproduced in this document: answer quality, real
token costs and latency depend on your key and traffic.
