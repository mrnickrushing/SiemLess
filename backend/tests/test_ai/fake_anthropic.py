"""
A scripted stand-in for the Anthropic Messages API, served through the real
``anthropic`` SDK via an httpx2 MockTransport — so the SDK's request building,
SSE parsing and typed responses are exercised, but no network or key is used.

Each scripted turn is ``{"content": [...blocks], "stop_reason": ..., "usage": {...}}``
or an int HTTP status to simulate a failure. Streaming requests get SSE; others get JSON.
"""
from __future__ import annotations

import json
from typing import Any

import httpx2


def text(t: str) -> dict:
    return {"type": "text", "text": t}


def tool_use(name: str, inp: dict, tid: str) -> dict:
    return {"type": "tool_use", "id": tid, "name": name, "input": inp}


def turn(*blocks: dict, stop_reason: str | None = None, input_tokens: int = 100, output_tokens: int = 20) -> dict:
    stop = stop_reason or ("tool_use" if any(b["type"] == "tool_use" for b in blocks) else "end_turn")
    return {"content": list(blocks), "stop_reason": stop,
            "usage": {"input_tokens": input_tokens, "output_tokens": output_tokens}}


def _message(t: dict, model: str, i: int) -> dict:
    return {"id": f"msg_{i}", "type": "message", "role": "assistant", "model": model,
            "content": t["content"], "stop_reason": t["stop_reason"], "stop_sequence": None,
            "usage": t["usage"]}


def _sse(t: dict, model: str, i: int) -> bytes:
    out = []

    def ev(name: str, data: dict) -> None:
        out.append(f"event: {name}\ndata: {json.dumps(data)}\n\n")

    start = _message({**t, "content": [], "stop_reason": None}, model, i)
    start["usage"] = {"input_tokens": t["usage"]["input_tokens"], "output_tokens": 1}
    ev("message_start", {"type": "message_start", "message": start})
    for idx, b in enumerate(t["content"]):
        if b["type"] == "text":
            ev("content_block_start", {"type": "content_block_start", "index": idx,
                                       "content_block": {"type": "text", "text": ""}})
            for k in range(0, len(b["text"]), 12):
                ev("content_block_delta", {"type": "content_block_delta", "index": idx,
                                           "delta": {"type": "text_delta", "text": b["text"][k:k + 12]}})
        else:
            ev("content_block_start", {"type": "content_block_start", "index": idx, "content_block":
                                       {"type": "tool_use", "id": b["id"], "name": b["name"], "input": {}}})
            ev("content_block_delta", {"type": "content_block_delta", "index": idx, "delta":
                                       {"type": "input_json_delta", "partial_json": json.dumps(b["input"])}})
        ev("content_block_stop", {"type": "content_block_stop", "index": idx})
    ev("message_delta", {"type": "message_delta", "delta": {"stop_reason": t["stop_reason"], "stop_sequence": None},
                         "usage": {"output_tokens": t["usage"]["output_tokens"]}})
    ev("message_stop", {"type": "message_stop"})
    return "".join(out).encode()


class FakeAnthropic:
    def __init__(self, script: list[Any]):
        self.script = list(script)
        self.requests: list[dict] = []

    def handler(self, request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        self.requests.append({"url": str(request.url), "headers": dict(request.headers), "body": body})
        if not self.script:
            return httpx2.Response(500, json={"type": "error", "error": {"type": "api_error", "message": "script exhausted"}})
        t = self.script.pop(0)
        if isinstance(t, int):
            return httpx2.Response(t, json={"type": "error", "error": {"type": "rate_limit_error" if t == 429 else "api_error",
                                                                        "message": "scripted failure"}})
        i = len(self.requests)
        if body.get("stream"):
            return httpx2.Response(200, content=_sse(t, body["model"], i),
                                   headers={"content-type": "text/event-stream"})
        return httpx2.Response(200, json=_message(t, body["model"], i))

    def client(self):
        import anthropic

        return anthropic.AsyncAnthropic(
            api_key="test-key", max_retries=0,
            http_client=httpx2.AsyncClient(transport=httpx2.MockTransport(self.handler)))
