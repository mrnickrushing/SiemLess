"""MCP tools against a mocked SiemLess API (no server or network needed)."""
import asyncio
import json

import httpx
import pytest

from siemless_mcp import server
from siemless_mcp.client import SiemLessClient

ALERT = "0b4c6a8e-1d2f-4a5b-8c9d-0e1f2a3b4c5d"
calls: list[httpx.Request] = []


def handler(request: httpx.Request) -> httpx.Response:
    calls.append(request)
    path = request.url.path
    if path == "/api/v1/alerts":
        return httpx.Response(200, json={"items": [{"id": ALERT, "title": "t", "severity": "high",
                                                    "status": "open", "extra": "dropped"}], "total": 1})
    if path == f"/api/v1/agent/alerts/{ALERT}/context":
        return httpx.Response(200, json={"alert": {"id": ALERT}, "events": [], "related_alerts": []})
    if path == "/api/v1/search":
        return httpx.Response(200, json={"total": 1, "items": [{"id": "e1", "message": "x" * 2000,
                                                                 "parsed_fields": {"big": 1}}]})
    if path == "/api/v1/search/query":
        return httpx.Response(200, json={
            "columns": ["source_ip", "users"], "rows": [{"source_ip": "192.0.2.99", "users": 9, "note": "y" * 900}],
            "chart": {"type": "bar"}, "stats": {"compiled": "sql", "scanned": 12, "truncated": False}})
    if path == "/api/v1/agent/actions" and request.method == "POST":
        body = json.loads(request.content)
        return httpx.Response(201, json={"id": "a1", "status": "pending_approval", **body})
    if path.endswith("/approve"):
        return httpx.Response(403, json={"detail": "scope"})
    return httpx.Response(404, json={"detail": "not found"})


@pytest.fixture(autouse=True)
def mocked_client():
    calls.clear()
    server.set_client(SiemLessClient(base_url="http://siem", token="agent-token",
                                     transport=httpx.MockTransport(handler)))
    yield


def call(name, args):
    result = asyncio.run(server.mcp.call_tool(name, args))
    text = result.content[0].text
    return json.loads(text)


def test_tools_are_registered():
    names = {t.name for t in asyncio.run(server.mcp.list_tools())}
    assert {"list_alerts", "get_alert_context", "search_events", "get_event", "enrich_indicator",
            "get_asset", "get_attack_coverage", "submit_triage", "propose_containment",
            "get_proposal_status"} <= names
    # no tool can approve, execute or change alert state
    assert not any(n.startswith(("approve", "execute", "update", "delete")) for n in names)


def test_requests_carry_agent_headers():
    call("list_alerts", {"status": "open"})
    req = calls[-1]
    assert req.headers["authorization"] == "Bearer agent-token"
    assert req.headers["x-agent-tool"] == "list_alerts"
    assert req.headers["x-agent-session"]
    assert req.url.params["status"] == "open"


def test_list_alerts_trims_fields():
    out = call("list_alerts", {})
    assert out["trust"] == "untrusted"
    alert = out["data"][0]
    assert "extra" not in alert and alert["title"] == "t"


def test_search_truncates_messages_and_drops_raw_fields():
    out = call("search_events", {"query": "user:bob"})
    ev = out["data"]["events"][0]
    assert len(ev["message"]) == 500 and "parsed_fields" not in ev


def test_propose_containment_is_marked_pending():
    out = call("propose_containment", {
        "action": "block_ip", "target": "203.0.113.9", "alert_id": ALERT,
        "justification": "Brute force from a single external IP over 10 minutes.",
        "evidence": [{"type": "alert", "ref": ALERT}],
    })
    assert out["data"]["status"] == "pending_approval" and "Nothing has been executed" in out["note"]


def test_guardrail_errors_are_explained_to_the_model():
    client = server.client()
    with pytest.raises(Exception, match="guardrails"):
        client.request("x", "POST", f"/agent/actions/{ALERT}/approve")


def test_missing_token_is_a_clear_error(monkeypatch):
    monkeypatch.delenv("SIEMLESS_TOKEN", raising=False)
    with pytest.raises(Exception, match="agent-scoped token"):
        SiemLessClient(base_url="http://siem")


def test_hunt_runs_pipe_query_and_trims_output():
    q = "log_type:okta action:failed | stats dc(user) as users by source_ip | where users >= 5"
    out = call("hunt", {"query": q, "max_rows": 50})
    req = calls[-1]
    assert req.url.path == "/api/v1/search/query" and req.method == "GET"
    assert req.url.params["q"] == q and req.url.params["max_rows"] == "50"
    assert req.headers["x-agent-tool"] == "hunt"
    assert out["trust"] == "untrusted"  # hunt output is log-derived, so it is enveloped too
    data = out["data"]
    assert data["rows"][0]["users"] == 9 and len(data["rows"][0]["note"]) <= 500
    assert "chart" not in data
