"""Thin HTTP client for the SiemLess API used by the MCP tools."""
from __future__ import annotations

import os
import uuid
from typing import Any, Optional

import httpx


class SiemLessError(RuntimeError):
    """An API call failed; the message is safe to show to the model."""


class SiemLessClient:
    """
    Every request carries the agent token plus ``X-Agent-Tool`` and
    ``X-Agent-Session`` headers. The server records each request in its
    agent audit log and enforces the token's ``agent`` scope, so these
    headers only add context — the guardrail does not depend on them.
    """

    def __init__(
        self,
        base_url: Optional[str] = None,
        token: Optional[str] = None,
        transport: Optional[httpx.BaseTransport] = None,
        timeout: float = 30.0,
    ) -> None:
        self.base_url = (base_url or os.environ.get("SIEMLESS_URL") or "http://localhost:8000").rstrip("/")
        self.token = token or os.environ.get("SIEMLESS_TOKEN")
        if not self.token:
            raise SiemLessError(
                "SIEMLESS_TOKEN is not set. Create an agent-scoped token: "
                "POST /api/v1/admin/tokens {\"username\": \"triage-bot\", \"scope\": \"agent\"}"
            )
        self.session_id = os.environ.get("SIEMLESS_AGENT_SESSION") or str(uuid.uuid4())
        self._http = httpx.Client(
            base_url=f"{self.base_url}/api/v1",
            headers={"Authorization": f"Bearer {self.token}", "X-Agent-Session": self.session_id,
                     "User-Agent": "siemless-mcp/0.1"},
            timeout=timeout,
            transport=transport,
        )

    def request(self, tool: str, method: str, path: str, *, params: Optional[dict] = None,
                json: Any = None) -> Any:
        params = {k: v for k, v in (params or {}).items() if v is not None}
        try:
            resp = self._http.request(method, path, params=params, json=json, headers={"X-Agent-Tool": tool})
        except httpx.HTTPError as exc:
            raise SiemLessError(f"SiemLess API unreachable: {exc}") from exc
        if resp.status_code == 403:
            raise SiemLessError(
                f"Forbidden by SiemLess guardrails: {method} {path}. Agent tokens can read and "
                "propose only; a human must approve containment."
            )
        if resp.status_code >= 400:
            try:
                detail = resp.json().get("detail")
            except ValueError:
                detail = resp.text[:500]
            raise SiemLessError(f"SiemLess API error {resp.status_code} on {method} {path}: {detail}")
        if not resp.content:
            return None
        return resp.json()
