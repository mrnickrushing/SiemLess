"""
Anthropic client, pricing, budgets and the in-process API client the AI
features use to call SiemLess *through its own routes*, so every tool call
passes the same authentication, token-scope checks and agent audit log as an
external client.
"""
from __future__ import annotations

import hashlib
import logging
import secrets
import uuid
from datetime import date, datetime, timezone
from typing import Any, Optional

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.ai import AIUsageDaily

logger = logging.getLogger(__name__)

# USD per million tokens: (input, output, cache read). Cache writes bill at 1.25x input.
PRICES: dict[str, tuple[float, float, float]] = {
    "claude-opus-5-5": (4.00, 20.00, 0.20),
    "claude-sonnet-5-5": (2.00, 10.00, 0.10),
    "claude-haiku-5-5": (0.10, 0.50, 0.01),
    "claude-fable-5-2": (8.00, 40.00, 0.20),
    "claude-opus-5": (5.00, 25.00, 0.50),
    "claude-sonnet-5": (2.00, 10.00, 0.20),
    "claude-opus-4-8": (5.00, 25.00, 0.50),
}
# Models that accept the server-side refusal fallback (`fallbacks: "default"`).
FALLBACK_MODELS = {"claude-opus-5-5", "claude-sonnet-5-5", "claude-fable-5-2", "claude-fable-5-1", "claude-opus-5"}
FALLBACK_BETA = "server-side-fallback-2026-07-01"

_client_override: Any = None
_client: Any = None


def set_client_override(client: Any) -> None:
    """Tests inject an AsyncAnthropic bound to a mock transport."""
    global _client_override
    _client_override = client


def ai_configured() -> bool:
    return bool(settings.AI_ENABLED and (settings.ANTHROPIC_API_KEY or _client_override is not None))


def get_client():
    """AsyncAnthropic, or None when AI is off or no key is configured."""
    global _client
    if _client_override is not None:
        return _client_override
    if not ai_configured():
        return None
    if _client is None:
        import anthropic

        _client = anthropic.AsyncAnthropic(api_key=settings.ANTHROPIC_API_KEY, max_retries=2, timeout=120.0)
    return _client


def request_extras(model: str) -> dict:
    """Beta flags shared by every request: server-side refusal fallback where supported."""
    if model in FALLBACK_MODELS:
        return {"betas": [FALLBACK_BETA], "fallbacks": "default"}
    return {}


def usage_dict(usage: Any) -> dict:
    keys = ("input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens")
    return {k: int(getattr(usage, k, 0) or 0) for k in keys}


def add_usage(total: dict, usage: Any) -> dict:
    for k, v in usage_dict(usage).items():
        total[k] = total.get(k, 0) + v
    return total


def cost_usd(model: str, usage: dict) -> float:
    inp, out, cache_read = PRICES.get(model, PRICES["claude-opus-5-5"])
    c = (
        usage.get("input_tokens", 0) * inp
        + usage.get("output_tokens", 0) * out
        + usage.get("cache_read_input_tokens", 0) * cache_read
        + usage.get("cache_creation_input_tokens", 0) * inp * 1.25
    ) / 1_000_000
    return round(c, 6)


def billable_tokens(usage: dict) -> int:
    return sum(usage.get(k, 0) for k in
               ("input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"))


# ---------------------------------------------------------------------------
# Budgets
# ---------------------------------------------------------------------------

def _today() -> date:
    return datetime.now(timezone.utc).date()


async def tokens_used_today(db: AsyncSession, principal: Optional[str] = None) -> int:
    q = select(func.coalesce(func.sum(AIUsageDaily.input_tokens + AIUsageDaily.output_tokens), 0)).where(
        AIUsageDaily.day == _today())
    if principal:
        q = q.where(AIUsageDaily.principal == principal)
    return int((await db.execute(q)).scalar() or 0)


async def budget_check(db: AsyncSession, principal: str, per_user: bool = True) -> Optional[str]:
    """None if a request may proceed, else a human-readable reason."""
    if settings.AI_DAILY_TOKEN_BUDGET and await tokens_used_today(db) >= settings.AI_DAILY_TOKEN_BUDGET:
        return "the daily AI token budget for this SiemLess instance is used up"
    if per_user and settings.AI_USER_DAILY_TOKEN_BUDGET and \
            await tokens_used_today(db, principal) >= settings.AI_USER_DAILY_TOKEN_BUDGET:
        return "your daily AI token budget is used up"
    return None


async def record_usage(db: AsyncSession, principal: str, feature: str, model: str, usage: dict) -> float:
    cost = cost_usd(model, usage)
    from app.services import metrics
    metrics.AI_TOKENS.labels(feature=feature).inc(
        int(usage.get("input_tokens", 0) or 0) + int(usage.get("output_tokens", 0) or 0))
    row = (await db.execute(select(AIUsageDaily).where(
        AIUsageDaily.day == _today(), AIUsageDaily.principal == principal, AIUsageDaily.feature == feature,
    ))).scalar_one_or_none()
    if row is None:
        row = AIUsageDaily(day=_today(), principal=principal, feature=feature, requests=0,
                           input_tokens=0, output_tokens=0, cost_usd=0.0)
        db.add(row)
    row.requests += 1
    # Cache reads/writes count towards the budget as input tokens
    row.input_tokens += (usage.get("input_tokens", 0) + usage.get("cache_read_input_tokens", 0)
                         + usage.get("cache_creation_input_tokens", 0))
    row.output_tokens += usage.get("output_tokens", 0)
    row.cost_usd = round((row.cost_usd or 0.0) + cost, 6)
    await db.commit()
    return cost


# ---------------------------------------------------------------------------
# In-process API client (real routes, real auth and scope checks)
# ---------------------------------------------------------------------------

TRIAGE_AGENT = "agent:ai-triage"
_TRIAGE_TOKEN_DESCRIPTION = "Built-in AI triage agent (rotated on every start)"
_triage_raw_token: Optional[str] = None


async def ensure_triage_token(db: AsyncSession) -> str:
    """
    The AI triage agent authenticates exactly like an external MCP agent: with
    an ``agent``-scoped API token, so the token-scope allowlist and the agent
    audit-log middleware apply. The raw token lives only in this process's
    memory; it is rotated (old rows deleted) on every start.
    """
    global _triage_raw_token
    if _triage_raw_token:
        return _triage_raw_token
    from app.models.rbac import APIToken

    await db.execute(delete(APIToken).where(
        APIToken.username == TRIAGE_AGENT, APIToken.description == _TRIAGE_TOKEN_DESCRIPTION))
    raw = secrets.token_urlsafe(48)
    from app.config import settings
    # Provider-level identity; each triage run narrows it to its alert's tenant (X-Tenant).
    db.add(APIToken(id=str(uuid.uuid4()), username=TRIAGE_AGENT, scope="agent",
                    token_hash=hashlib.sha256(raw.encode()).hexdigest(), description=_TRIAGE_TOKEN_DESCRIPTION,
                    tenant_id=settings.PROVIDER_TENANT if settings.MULTI_TENANT else None))
    await db.commit()
    _triage_raw_token = raw
    return raw


def reset_triage_token() -> None:
    global _triage_raw_token
    _triage_raw_token = None


def readonly_bearer(username: str) -> str:
    """A short-lived ``readonly`` session for the copilot's tools."""
    from app.deps import create_access_token

    return create_access_token(username, scope="readonly", expires_minutes=10)


class InternalAPI:
    """httpx client bound to the FastAPI app in-process (no network hop)."""

    def __init__(self, bearer: str, *, tool_header: bool = False, session_id: Optional[str] = None,
                 tenant: Optional[str] = None):
        import httpx

        from app.main import app

        headers = {"Authorization": f"Bearer {bearer}", "User-Agent": "siemless-ai/1.0"}
        if session_id:
            headers["X-Agent-Session"] = session_id
        if tenant and tenant != "*":
            headers["X-Tenant"] = tenant  # tools see only this tenant's data
        self._tool_header = tool_header
        self._http = httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                       base_url="http://siemless.internal/api/v1", headers=headers, timeout=30.0)

    async def request(self, tool: str, method: str, path: str, *, params: Optional[dict] = None,
                      json: Any = None) -> tuple[int, Any]:
        params = {k: v for k, v in (params or {}).items() if v is not None}
        headers = {"X-Agent-Tool": tool} if self._tool_header else {}
        resp = await self._http.request(method, path, params=params, json=json, headers=headers)
        try:
            body = resp.json() if resp.content else None
        except ValueError:
            body = resp.text[:2000]
        return resp.status_code, body

    async def aclose(self) -> None:
        await self._http.aclose()
