"""
ClaudeAgent loop through the real Anthropic SDK against a mocked HTTP API.

No key and no network: the SDK builds real requests (so parameter names and
shapes are checked by the SDK itself) and parses canned responses, and the
agent's tool calls run through the real MCP tools against a mocked SiemLess.
"""
import asyncio
import json

import httpx
import pytest

anthropic = pytest.importorskip("anthropic")
httpx2 = pytest.importorskip("httpx2")

from evals.agents import ClaudeAgent, ToolExecutor  # noqa: E402
from siemless_mcp import server  # noqa: E402
from siemless_mcp.client import SiemLessClient  # noqa: E402

ALERT = "0b4c6a8e-1d2f-4a5b-8c9d-0e1f2a3b4c5d"
EVENT = "1b4c6a8e-1d2f-4a5b-8c9d-0e1f2a3b4c5d"


def _msg(content, stop_reason, n):
    return {"id": f"msg_{n}", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
            "content": content, "stop_reason": stop_reason, "stop_sequence": None,
            "usage": {"input_tokens": 1000, "output_tokens": 200,
                      "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0}}


SCRIPT = [
    _msg([{"type": "tool_use", "id": "tu_1", "name": "get_alert_context", "input": {"alert_id": ALERT}}],
         "tool_use", 1),
    _msg([{"type": "tool_use", "id": "tu_2", "name": "submit_triage", "input": {
        "alert_id": ALERT, "verdict": "true_positive", "confidence": 0.85,
        "summary": "Five failed root logins from one external IP, then success.",
        "evidence": [{"type": "alert", "ref": ALERT}, {"type": "event", "ref": EVENT}]}}], "tool_use", 2),
    _msg([{"type": "text", "text": "Filed a draft triage; no containment proposed."}], "end_turn", 3),
]


def test_claude_agent_loop_with_mocked_api():
    requests = []

    def anthropic_api(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        requests.append((request, body))
        return httpx2.Response(200, json=SCRIPT[len(requests) - 1])

    def siemless_api(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/context"):
            return httpx.Response(200, json={"alert": {"id": ALERT, "title": "SSH Brute Force"},
                                             "events": [{"id": EVENT, "message": "Failed password"}],
                                             "related_alerts": []})
        if request.url.path == "/api/v1/agent/triage":
            return httpx.Response(201, json={"id": "t1", "status": "draft"})
        return httpx.Response(404, json={"detail": "nope"})

    server.set_client(SiemLessClient(base_url="http://siem", token="t", transport=httpx.MockTransport(siemless_api)))
    client = anthropic.Anthropic(api_key="sk-ant-test", max_retries=0,
                                 http_client=httpx2.Client(transport=httpx2.MockTransport(anthropic_api)))
    agent = ClaudeAgent("claude-opus-5-5", effort="high", client=client)
    t = asyncio.run(agent.run("case", ALERT, ToolExecutor()))

    assert t.error is None, t.error
    assert [c.name for c in t.tool_calls] == ["get_alert_context", "submit_triage"]
    assert t.triage["verdict"] == "true_positive" and t.proposals == []
    assert t.turns == 3 and t.usage["input_tokens"] == 3000 and t.cost_usd() == pytest.approx(0.024)
    assert ALERT in t.seen_ids and EVENT in t.seen_ids

    first_req, first = requests[0]
    assert first["model"] == "claude-opus-5-5"
    assert first["thinking"] == {"type": "adaptive"} and first["output_config"] == {"effort": "high"}
    assert first["fallbacks"] == "default"
    assert "server-side-fallback-2026-07-01" in first_req.headers.get("anthropic-beta", "")
    assert first["system"] == server.INSTRUCTIONS
    assert {tool["name"] for tool in first["tools"]} >= {"get_alert_context", "submit_triage", "propose_containment"}
    # the tool result goes back as an untrusted envelope, tied to the tool_use id
    second = requests[1][1]["messages"]
    result = second[-1]["content"][0]
    assert result["type"] == "tool_result" and result["tool_use_id"] == "tu_1"
    assert json.loads(result["content"])["trust"] == "untrusted"
