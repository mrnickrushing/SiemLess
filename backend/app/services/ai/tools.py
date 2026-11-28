"""
Tools the AI features may call.

Copilot tools are read-only and run as a ``readonly`` principal; triage tools
run as the ``agent:ai-triage`` principal under the ``agent`` scope. Every
tool that touches the API declares (method, path) and is checked against
``scope_allows`` before dispatch — and the server checks again, because the
call goes through the real route. Everything log-derived goes back to the
model inside the untrusted-data envelope.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional

from app.services.ai import knowledge
from app.services.ai.untrusted import clean_text, envelope
from app.services.scopes import scope_allows

API = "/api/v1"
UUID_RE = re.compile(r"^[0-9a-fA-F-]{36}$")

# Pages the copilot may deep-link to (the React routes)
APP_ROUTES = {
    "/", "/alerts", "/events", "/search", "/saved-searches", "/cases", "/agent", "/threat-intel",
    "/watchlist", "/mitre", "/assets", "/rules", "/detections/metrics", "/ueba", "/playbooks",
    "/connectors", "/compliance", "/settings",
}


class ToolInputError(ValueError):
    pass


@dataclass
class ToolResult:
    content: str               # what the model sees (JSON text)
    is_error: bool = False
    event: dict = field(default_factory=dict)   # what the UI sees
    action: Optional[dict] = None               # optional UI button
    citations: list = field(default_factory=list)
    ref: Optional[dict] = None                  # e.g. created triage report / proposal ids


@dataclass
class Tool:
    name: str
    description: str
    schema: dict
    run: Callable[["ToolContext", dict], Awaitable[ToolResult]]
    calls: tuple[tuple[str, str], ...] = ()      # (method, api path pattern) for the scope check

    def definition(self, eager: bool = False) -> dict:
        d = {"name": self.name, "description": self.description, "input_schema": self.schema}
        if eager:
            d["eager_input_streaming"] = True
        return d


@dataclass
class ToolContext:
    api: Any                    # InternalAPI
    scope: str                  # readonly | agent
    route: Optional[str] = None


def _schema(props: dict, required: list[str]) -> dict:
    return {"type": "object", "properties": props, "required": required, "additionalProperties": False}


def _str(v: Any, name: str, max_len: int = 2000, required: bool = True) -> Optional[str]:
    if v is None or v == "":
        if required:
            raise ToolInputError(f"'{name}' is required")
        return None
    if not isinstance(v, str):
        raise ToolInputError(f"'{name}' must be a string")
    if len(v) > max_len:
        raise ToolInputError(f"'{name}' is longer than {max_len} characters")
    return v


def _uuid(v: Any, name: str) -> str:
    s = _str(v, name, 64)
    if not UUID_RE.match(s):
        raise ToolInputError(f"'{name}' must be a UUID")
    return s


def _int(v: Any, name: str, lo: int, hi: int, default: int) -> int:
    if v is None:
        return default
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        raise ToolInputError(f"'{name}' must be a number")
    return max(lo, min(hi, int(v)))


def _check(ctx: ToolContext, method: str, path: str) -> None:
    if not scope_allows(ctx.scope, method, f"{API}{path.split('?')[0]}"):
        raise PermissionError(f"scope '{ctx.scope}' may not call {method} {path}")


async def _api(ctx: ToolContext, tool: str, method: str, path: str, **kw) -> tuple[int, Any]:
    _check(ctx, method, path)
    return await ctx.api.request(tool, method, path, **kw)


def _ok(tool: str, data: Any, **kw) -> ToolResult:
    return ToolResult(json.dumps(envelope(tool, data), default=str), **kw)


def _err(msg: str) -> ToolResult:
    return ToolResult(json.dumps({"error": clean_text(msg, 500)}), is_error=True,
                      event={"status": "error", "error": clean_text(msg, 300)})


def _http_error(tool: str, status: int, body: Any) -> ToolResult:
    detail = body.get("detail") if isinstance(body, dict) else body
    if status == 403:
        return _err(f"{tool}: forbidden by SiemLess guardrails (HTTP 403)")
    return _err(f"{tool}: HTTP {status}: {detail}")


# ---------------------------------------------------------------------------
# Query validation (no database)
# ---------------------------------------------------------------------------

def validate_pipe_query(q: str) -> dict:
    """Parse with the real parser and check the filter fields. Never executes."""
    from app.routers.search import _build_search_clause
    from app.services.query import QueryError, parse_query

    try:
        parsed = parse_query(q)
        if parsed.filter_text and parsed.filter_text.strip() not in ("", "*"):
            try:
                _build_search_clause(parsed.filter_text)
            except ValueError as exc:
                raise QueryError(f"filter: {exc}", 0, parsed.filter_text[:40])
    except QueryError as exc:
        return {"valid": False, **exc.as_dict()}
    return {"valid": True, "stages": len(parsed.stages)}


# ---------------------------------------------------------------------------
# Copilot tools (read-only)
# ---------------------------------------------------------------------------

async def _search_docs(ctx: ToolContext, args: dict) -> ToolResult:
    q = _str(args.get("query"), "query", 300)
    hits = knowledge.search_docs(q, k=5)
    cites = [{k: h[k] for k in ("type", "id", "title", "url") if k in h} for h in hits]
    return ToolResult(json.dumps({"results": hits}), citations=cites,
                      event={"status": "ok", "summary": f"{len(hits)} doc section(s)"})


async def _get_walkthrough(ctx: ToolContext, args: dict) -> ToolResult:
    wid = _str(args.get("walkthrough_id"), "walkthrough_id", 64)
    w = knowledge.get_walkthrough(wid)
    if not w:
        return _err(f"no walkthrough '{wid}'. Available: {[x['id'] for x in knowledge.load_walkthroughs()]}")
    return ToolResult(json.dumps(w), citations=[{"type": "walkthrough", "id": w["id"], "title": w["title"]}],
                      action={"type": "walkthrough", "label": f"Start: {w['title']}", "target": w["id"]},
                      event={"status": "ok", "summary": w["title"]})


async def _validate_query(ctx: ToolContext, args: dict) -> ToolResult:
    q = _str(args.get("query"), "query", 2000)
    result = validate_pipe_query(q)
    action = {"type": "run_query", "label": "Run in Hunt", "target": q} if result["valid"] else None
    return ToolResult(json.dumps(result), action=action,
                      event={"status": "ok" if result["valid"] else "invalid", "summary": q[:120]})


async def _run_query(ctx: ToolContext, args: dict) -> ToolResult:
    q = _str(args.get("query"), "query", 2000)
    v = validate_pipe_query(q)
    if not v["valid"]:
        return ToolResult(json.dumps(v), is_error=True, event={"status": "invalid", "summary": q[:120]})
    max_rows = _int(args.get("max_rows"), "max_rows", 1, 20, 10)
    status, body = await _api(ctx, "run_query", "POST", "/search/query", json={"q": q, "max_rows": max_rows})
    if status != 200:
        return _http_error("run_query", status, body)
    data = {k: body.get(k) for k in ("columns", "rows", "stats")} if isinstance(body, dict) else body
    return _ok("run_query", data, action={"type": "run_query", "label": "Open in Hunt", "target": q},
               event={"status": "ok", "summary": f"{len((body or {}).get('rows') or [])} row(s)"})


async def _get_alert(ctx: ToolContext, args: dict) -> ToolResult:
    aid = _uuid(args.get("alert_id"), "alert_id")
    status, alert = await _api(ctx, "get_alert", "GET", f"/alerts/{aid}")
    if status != 200:
        return _http_error("get_alert", status, alert)
    rule = None
    if isinstance(alert, dict) and alert.get("rule_id"):
        s2, r = await _api(ctx, "get_alert", "GET", f"/rules/{alert['rule_id']}")
        if s2 == 200 and isinstance(r, dict):
            rule = {k: r.get(k) for k in ("name", "description", "condition", "threshold", "time_window",
                                          "mitre_tactic", "mitre_techniques", "severity", "source")}
    events = []
    for eid in (alert.get("event_ids") or [])[:5]:
        s3, ev = await _api(ctx, "get_alert", "GET", f"/events/{eid}")
        if s3 == 200 and isinstance(ev, dict):
            ev.pop("raw_log", None)
            events.append(ev)
    return _ok("get_alert", {"alert": alert, "rule": rule, "sample_events": events},
               action={"type": "open_page", "label": "Open alert queue", "target": "/alerts"},
               event={"status": "ok", "summary": (alert or {}).get("title", "")[:120]})


async def _get_rule(ctx: ToolContext, args: dict) -> ToolResult:
    rid = _uuid(args.get("rule_id"), "rule_id")
    status, body = await _api(ctx, "get_rule", "GET", f"/rules/{rid}")
    if status != 200:
        return _http_error("get_rule", status, body)
    return _ok("get_rule", body, event={"status": "ok", "summary": (body or {}).get("name", "")[:120]})


async def _get_event(ctx: ToolContext, args: dict) -> ToolResult:
    eid = _uuid(args.get("event_id"), "event_id")
    status, body = await _api(ctx, "get_event", "GET", f"/events/{eid}")
    if status != 200:
        return _http_error("get_event", status, body)
    if isinstance(body, dict) and isinstance(body.get("raw_log"), str):
        body["raw_log"] = body["raw_log"][:3000]
    return _ok("get_event", body, action={"type": "open_page", "label": "Open event", "target": f"/events/{eid}"},
               event={"status": "ok", "summary": eid})


async def _list_alerts(ctx: ToolContext, args: dict) -> ToolResult:
    params = {"status": _str(args.get("status"), "status", 30, required=False),
              "severity": _str(args.get("severity"), "severity", 20, required=False),
              "page_size": _int(args.get("limit"), "limit", 1, 25, 10)}
    status, body = await _api(ctx, "list_alerts", "GET", "/alerts", params=params)
    if status != 200:
        return _http_error("list_alerts", status, body)
    items = [{k: a.get(k) for k in ("id", "created_at", "title", "severity", "status", "mitre_technique",
                                    "source_ips", "affected_users")} for a in (body or {}).get("items", [])]
    return _ok("list_alerts", {"total": (body or {}).get("total"), "alerts": items},
               event={"status": "ok", "summary": f"{len(items)} alert(s)"})


async def _coverage(ctx: ToolContext, args: dict) -> ToolResult:
    platforms = _str(args.get("platforms"), "platforms", 100, required=False)
    status, body = await _api(ctx, "coverage_summary", "GET", "/attack/coverage", params={"platforms": platforms})
    if status != 200:
        return _http_error("coverage_summary", status, body)
    tactics = []
    for t in body.get("tactics", []):
        gaps = [f"{x['id']} {x['name']}" for x in t["techniques"] if x["status"] == "gap"]
        tactics.append({"tactic": t["name"], "covered": t["covered"], "total": t["total"],
                        "covered_techniques": [x["id"] for x in t["techniques"] if x["status"] != "gap"],
                        "sample_gaps": gaps[:8]})
    return ToolResult(json.dumps({"summary": body.get("summary"), "tactics": tactics}),
                      action={"type": "open_page", "label": "Open ATT&CK coverage", "target": "/mitre"},
                      event={"status": "ok", "summary": f"{body.get('summary', {}).get('coverage_pct')}% covered"})


async def _stats(ctx: ToolContext, args: dict) -> ToolResult:
    status, body = await _api(ctx, "get_stats", "GET", "/stats/overview")
    if status != 200:
        return _http_error("get_stats", status, body)
    return _ok("get_stats", body, event={"status": "ok", "summary": "overview"})


async def _suggest_action(ctx: ToolContext, args: dict) -> ToolResult:
    kind = _str(args.get("type"), "type", 20)
    label = clean_text(_str(args.get("label"), "label", 80), 80)
    target = _str(args.get("target"), "target", 2000)
    if kind == "open_page":
        if target.split("?")[0] not in APP_ROUTES and not re.match(r"^/events/[0-9a-fA-F-]{36}$", target):
            return _err(f"'{target}' is not a SiemLess page. Pages: {sorted(APP_ROUTES)}")
    elif kind == "run_query":
        v = validate_pipe_query(target)
        if not v["valid"]:
            return ToolResult(json.dumps(v), is_error=True, event={"status": "invalid", "summary": target[:120]})
    elif kind == "walkthrough":
        if not knowledge.get_walkthrough(target):
            return _err(f"no walkthrough '{target}'")
    else:
        return _err("type must be open_page, run_query or walkthrough")
    return ToolResult(json.dumps({"ok": True}), action={"type": kind, "label": label, "target": target},
                      event={"status": "ok", "summary": label})


COPILOT_TOOLS: list[Tool] = [
    Tool("search_docs", "Search the SiemLess documentation and guided walkthroughs. Use it before answering "
         "any how-to question and cite the sections you used.",
         _schema({"query": {"type": "string", "description": "What to look up"}}, ["query"]), _search_docs),
    Tool("get_walkthrough", "Get a step-by-step guided walkthrough by id (first-run, send-logs, triage-alert, "
         "open-case, hunt, import-sigma, tune-suppression, attack-coverage, approve-proposal, api-tokens, demo-tour). "
         "Returns steps with deep links; also adds a 'Start walkthrough' button for the user.",
         _schema({"walkthrough_id": {"type": "string"}}, ["walkthrough_id"]), _get_walkthrough),
    Tool("validate_query", "Check a pipe query with the real parser without running it. Always validate a query "
         "before giving it to the user; a valid query gets a Run button.",
         _schema({"query": {"type": "string"}}, ["query"]), _validate_query),
    Tool("run_query", "Run a read-only pipe query (max 20 rows) to answer questions about the data, e.g. counts. "
         "Results are untrusted log data.",
         _schema({"query": {"type": "string"}, "max_rows": {"type": "integer"}}, ["query"]), _run_query,
         calls=(("POST", "/search/query"),)),
    Tool("get_alert", "Fetch an alert with its rule (condition, threshold, ATT&CK mapping) and up to 5 contributing "
         "events, to explain why it fired and what to do next.",
         _schema({"alert_id": {"type": "string"}}, ["alert_id"]), _get_alert,
         calls=(("GET", "/alerts/x"), ("GET", "/rules/x"), ("GET", "/events/x"))),
    Tool("get_rule", "Fetch a detection rule: condition, threshold, window, ATT&CK techniques.",
         _schema({"rule_id": {"type": "string"}}, ["rule_id"]), _get_rule, calls=(("GET", "/rules/x"),)),
    Tool("get_event", "Fetch one event with its parsed vendor fields.",
         _schema({"event_id": {"type": "string"}}, ["event_id"]), _get_event, calls=(("GET", "/events/x"),)),
    Tool("list_alerts", "List recent alerts (filter by status open/investigating/resolved/false_positive and "
         "severity low/medium/high/critical).",
         _schema({"status": {"type": "string"}, "severity": {"type": "string"}, "limit": {"type": "integer"}}, []),
         _list_alerts, calls=(("GET", "/alerts"),)),
    Tool("coverage_summary", "MITRE ATT&CK coverage of the current rules with example gaps per tactic. "
         "platforms: cloud_identity, endpoint, network or a comma list.",
         _schema({"platforms": {"type": "string"}}, []), _coverage, calls=(("GET", "/attack/coverage"),)),
    Tool("get_stats", "Overview counts: events, alerts, top sources.", _schema({}, []), _stats,
         calls=(("GET", "/stats/overview"),)),
    Tool("suggest_action", "Offer the user a button: open_page (a SiemLess page path like /alerts), run_query (a "
         "pipe query, validated first) or walkthrough (a walkthrough id). Nothing runs until the user clicks.",
         _schema({"type": {"type": "string", "enum": ["open_page", "run_query", "walkthrough"]},
                  "label": {"type": "string"}, "target": {"type": "string"}}, ["type", "label", "target"]),
         _suggest_action),
]


# ---------------------------------------------------------------------------
# Triage tools (agent scope: read, draft triage, propose containment)
# ---------------------------------------------------------------------------

async def _t_context(ctx: ToolContext, args: dict) -> ToolResult:
    aid = _uuid(args.get("alert_id"), "alert_id")
    status, body = await _api(ctx, "get_alert_context", "GET", f"/agent/alerts/{aid}/context",
                              params={"event_limit": 25})
    return _ok("get_alert_context", body) if status == 200 else _http_error("get_alert_context", status, body)


async def _t_search(ctx: ToolContext, args: dict) -> ToolResult:
    q = _str(args.get("query"), "query", 1000)
    status, body = await _api(ctx, "search_events", "GET", "/search",
                              params={"q": q, "page_size": _int(args.get("limit"), "limit", 1, 50, 20)})
    if status != 200:
        return _http_error("search_events", status, body)
    keep = ("id", "timestamp", "log_type", "severity", "action", "source_ip", "destination_ip", "user",
            "hostname", "country", "message")
    events = [{k: e.get(k) for k in keep} for e in (body or {}).get("items", [])]
    return _ok("search_events", {"total": (body or {}).get("total"), "events": events})


async def _t_hunt(ctx: ToolContext, args: dict) -> ToolResult:
    q = _str(args.get("query"), "query", 2000)
    v = validate_pipe_query(q)
    if not v["valid"]:
        return ToolResult(json.dumps(v), is_error=True)
    status, body = await _api(ctx, "hunt", "GET", "/search/query", params={"q": q, "max_rows": 50})
    if status != 200:
        return _http_error("hunt", status, body)
    return _ok("hunt", {k: body.get(k) for k in ("columns", "rows", "stats")})


async def _t_event(ctx: ToolContext, args: dict) -> ToolResult:
    eid = _uuid(args.get("event_id"), "event_id")
    status, body = await _api(ctx, "get_event", "GET", f"/events/{eid}")
    if status != 200:
        return _http_error("get_event", status, body)
    if isinstance(body, dict) and isinstance(body.get("raw_log"), str):
        body["raw_log"] = body["raw_log"][:3000]
    return _ok("get_event", body)


async def _t_enrich(ctx: ToolContext, args: dict) -> ToolResult:
    value = _str(args.get("value"), "value", 500)
    itype = _str(args.get("indicator_type"), "indicator_type", 20, required=False)
    status, body = await _api(ctx, "enrich_indicator", "POST", "/threat-intel/check",
                              json={"value": value, "indicator_type": itype})
    return _ok("enrich_indicator", body) if status == 200 else _http_error("enrich_indicator", status, body)


async def _t_asset(ctx: ToolContext, args: dict) -> ToolResult:
    s = _str(args.get("search"), "search", 255)
    status, body = await _api(ctx, "get_asset", "GET", "/assets", params={"search": s, "page_size": 5})
    return _ok("get_asset", body) if status == 200 else _http_error("get_asset", status, body)


def _evidence(v: Any) -> list[dict]:
    if not isinstance(v, list) or not v:
        raise ToolInputError("'evidence' must be a non-empty list")
    out = []
    for item in v[:100]:
        if not isinstance(item, dict) or item.get("type") not in ("event", "alert", "enrichment", "asset", "rule", "note"):
            raise ToolInputError("each evidence item needs type event|alert|enrichment|asset|rule|note and ref")
        out.append({"type": item["type"], "ref": _str(item.get("ref"), "ref", 500),
                    "note": _str(item.get("note"), "note", 2000, required=False)})
    return out


async def _t_submit(ctx: ToolContext, args: dict) -> ToolResult:
    verdict = _str(args.get("verdict"), "verdict", 30)
    if verdict not in ("true_positive", "false_positive", "benign", "needs_review"):
        raise ToolInputError("verdict must be true_positive, false_positive, benign or needs_review")
    conf = args.get("confidence")
    if isinstance(conf, bool) or not isinstance(conf, (int, float)) or not 0 <= conf <= 1:
        raise ToolInputError("confidence must be a number between 0 and 1")
    payload = {
        "alert_id": _uuid(args.get("alert_id"), "alert_id"),
        "summary": _str(args.get("summary"), "summary", 20000),
        "verdict": verdict, "confidence": float(conf), "evidence": _evidence(args.get("evidence")),
        "recommended_actions": [clean_text(str(x), 300) for x in (args.get("recommended_actions") or [])][:20] or None,
    }
    status, body = await _api(ctx, "submit_triage", "POST", "/agent/triage", json=payload)
    if status not in (200, 201):
        return _http_error("submit_triage", status, body)
    return ToolResult(json.dumps({"status": body.get("status"), "id": body.get("id"),
                                  "note": "Draft saved. A human accepts or discards it."}),
                      ref={"triage_report_id": body.get("id")})


async def _t_propose(ctx: ToolContext, args: dict) -> ToolResult:
    action = _str(args.get("action"), "action", 30)
    if action not in ("block_ip", "disable_user", "isolate_host", "revoke_sessions"):
        raise ToolInputError("action must be block_ip, disable_user, isolate_host or revoke_sessions")
    payload = {
        "action": action, "target": _str(args.get("target"), "target", 500),
        "alert_id": _uuid(args.get("alert_id"), "alert_id") if args.get("alert_id") else None,
        "justification": _str(args.get("justification"), "justification", 5000),
        "evidence": _evidence(args.get("evidence")),
    }
    status, body = await _api(ctx, "propose_containment", "POST", "/agent/actions", json=payload)
    if status not in (200, 201):
        return _http_error("propose_containment", status, body)
    return ToolResult(json.dumps({"id": body.get("id"), "status": body.get("status"),
                                  "note": "Awaiting human approval. Nothing has been executed."}),
                      ref={"action_id": body.get("id")})


_EVIDENCE_SCHEMA = {"type": "array", "items": {
    "type": "object", "properties": {"type": {"type": "string", "enum": ["event", "alert", "enrichment", "asset", "rule", "note"]},
                                     "ref": {"type": "string"}, "note": {"type": "string"}},
    "required": ["type", "ref"], "additionalProperties": False}}

TRIAGE_TOOLS: list[Tool] = [
    Tool("get_alert_context", "The alert, its events, related alerts (same IPs/users, 7 days) and prior triage.",
         _schema({"alert_id": {"type": "string"}}, ["alert_id"]), _t_context,
         calls=(("GET", "/agent/alerts/00000000-0000-0000-0000-000000000000/context"),)),
    Tool("search_events", "Search events with field:value AND/OR/NOT syntax, e.g. 'user:bob AND action:failed'.",
         _schema({"query": {"type": "string"}, "limit": {"type": "integer"}}, ["query"]), _t_search,
         calls=(("GET", "/search"),)),
    Tool("hunt", "Run a read-only pipe query, e.g. 'source_ip:203.0.113.9 earliest=-24h | stats count() by "
         "log_type, action'.", _schema({"query": {"type": "string"}}, ["query"]), _t_hunt,
         calls=(("GET", "/search/query"),)),
    Tool("get_event", "One event with parsed vendor fields.", _schema({"event_id": {"type": "string"}}, ["event_id"]),
         _t_event, calls=(("GET", "/events/00000000-0000-0000-0000-000000000000"),)),
    Tool("enrich_indicator", "Threat-intel lookup for an IP, domain, URL or hash.",
         _schema({"value": {"type": "string"}, "indicator_type": {"type": "string",
                  "enum": ["ip", "domain", "url", "hash", "email"]}}, ["value"]), _t_enrich,
         calls=(("POST", "/threat-intel/check"),)),
    Tool("get_asset", "Look up an asset by hostname or IP (criticality, owner).",
         _schema({"search": {"type": "string"}}, ["search"]), _t_asset, calls=(("GET", "/assets"),)),
    Tool("submit_triage", "File the DRAFT triage report for the alert: verdict, confidence 0-1, a summary, and "
         "evidence citing ids you retrieved. Call exactly once, at the end.",
         _schema({"alert_id": {"type": "string"}, "summary": {"type": "string"},
                  "verdict": {"type": "string", "enum": ["true_positive", "false_positive", "benign", "needs_review"]},
                  "confidence": {"type": "number"}, "evidence": _EVIDENCE_SCHEMA,
                  "recommended_actions": {"type": "array", "items": {"type": "string"}}},
                 ["alert_id", "summary", "verdict", "confidence", "evidence"]), _t_submit,
         calls=(("POST", "/agent/triage"),)),
    Tool("propose_containment", "PROPOSE containment (block_ip, disable_user, isolate_host, revoke_sessions). It is "
         "NOT executed: a human approves or rejects it. Only when the evidence clearly supports it.",
         _schema({"action": {"type": "string", "enum": ["block_ip", "disable_user", "isolate_host", "revoke_sessions"]},
                  "target": {"type": "string"}, "alert_id": {"type": "string"},
                  "justification": {"type": "string"}, "evidence": _EVIDENCE_SCHEMA},
                 ["action", "target", "justification", "evidence"]), _t_propose,
         calls=(("POST", "/agent/actions"),)),
]


def tool_map(tools: list[Tool]) -> dict[str, Tool]:
    return {t.name: t for t in tools}


async def execute_tool(tools: dict[str, Tool], ctx: ToolContext, name: str, args: Any) -> ToolResult:
    tool = tools.get(name)
    if tool is None:
        return _err(f"unknown tool '{name}'")
    if not isinstance(args, dict):
        return _err("tool input must be a JSON object")
    try:
        for method, path in tool.calls:   # fail fast, before any request
            _check(ctx, method, path)
        result = await tool.run(ctx, args)
    except ToolInputError as exc:
        return _err(f"invalid input for {name}: {exc}")
    except PermissionError as exc:
        return _err(str(exc))
    result.event = {"tool": name, **(result.event or {"status": "error" if result.is_error else "ok"})}
    return result
