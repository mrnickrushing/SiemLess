# SiemLess MCP server — AI triage with guardrails

Exposes SiemLess to an AI agent over the [Model Context Protocol](https://modelcontextprotocol.io)
so it can query events, pull enrichment and draft a triage summary with its
evidence. **Containment is proposed, never executed**: a human approves or
rejects it on the SiemLess *Agent Activity* page, and every request the agent
makes is logged server-side.

## Guardrails (enforced by the SiemLess API, not by this server)

| Control | Where |
|---------|-------|
| Agent tokens have scope `agent`: read events/alerts/assets/coverage, call threat-intel lookups, write triage *drafts*, *propose* containment. Everything else is 403 — including alert updates, rule edits, watchlists, playbooks, tokens and approvals. | `backend/app/services/scopes.py`, enforced in `get_current_user` for every route |
| Approval endpoints require a human session; identities named `agent:*` are refused even with a full-scope token. | `require_human` in `backend/app/deps.py` |
| Every agent request — allowed or denied — is written to `agent_audit_log` with method, path, query, status, tool name and session id. | middleware in `backend/app/main.py` |
| Proposals expire (`AGENT_ACTION_TTL_MINUTES`, default 240) and duplicates are collapsed. | `backend/app/routers/agent.py` |
| Triage drafts never change the alert. Accepting one appends it to the alert notes with the reviewer's name. | same |
| Approved actions add a watchlist entry and POST to `CONTAINMENT_WEBHOOK_URL` (your SOAR / firewall automation). SiemLess holds no firewall or IdP credentials. | same |

| Every tool result comes back in an untrusted-data envelope: invisible/bidi/tag characters stripped, strings capped, links defanged, and instruction-like fields listed in `injection_warnings`. | `siemless_mcp/sanitize.py` |

Red-team tests and the triage eval harness: [`docs/agent-evaluation.md`](../docs/agent-evaluation.md).

## Tools

| Tool | Does |
|------|------|
| `list_alerts` | open alerts, newest first |
| `get_alert_context` | the alert, its events, related alerts (same IPs/users, 7 days), prior triage |
| `search_events` | SiemLess query syntax (`user:bob AND action:failed`) |
| `hunt` | pipe query, e.g. `action:failed \| stats dc(user) as users by source_ip \| where users >= 5` ([syntax](../docs/query-language.md)) |
| `get_event` | one event with parsed vendor fields |
| `enrich_indicator` | threat-intel lookup for an IP, domain, URL or hash |
| `get_asset` | asset criticality, owner, vulnerabilities |
| `get_attack_coverage` | ATT&CK coverage and gaps |
| `submit_triage` | file a draft summary: verdict, confidence, evidence |
| `propose_containment` | `block_ip` / `disable_user` / `isolate_host` / `revoke_sessions` → pending approval |
| `get_proposal_status` | pending / executed / rejected / expired |

Also a `triage_alert` prompt and a `siemless://coverage` resource.

## Set up

1. Create an agent token (as an admin):

   ```bash
   curl -X POST http://localhost:8000/api/v1/admin/tokens \
     -H "Authorization: Bearer $ADMIN_JWT" -H 'content-type: application/json' \
     -d '{"username": "triage-bot", "scope": "agent", "expires_in_days": 30}'
   ```

   The username is stored as `agent:triage-bot`. Copy `raw_token`; it is shown once.

2. Install and register with your MCP client, e.g. Claude Code:

   ```bash
   pip install ./mcp-server
   claude mcp add siemless --env SIEMLESS_URL=http://localhost:8000 \
     --env SIEMLESS_TOKEN=<raw_token> -- siemless-mcp
   ```

   or in a JSON MCP config:

   ```json
   {"mcpServers": {"siemless": {"command": "siemless-mcp",
     "env": {"SIEMLESS_URL": "http://localhost:8000", "SIEMLESS_TOKEN": "<raw_token>"}}}}
   ```

3. Ask: *"Triage the newest high-severity SiemLess alert."* Then review the
   draft and any proposal under **Agent Activity** in the UI.

## Tests

```bash
pip install -e "./mcp-server[test]" && python -m pytest mcp-server/tests
```
