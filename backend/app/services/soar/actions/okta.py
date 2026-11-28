"""
Okta response actions (Okta Management API, ``Authorization: SSWS <token>``).
Integration type ``okta``: ``{"domain": "acme.okta.com", "api_token": "..."}``.
An API token from a dedicated "SiemLess IR" admin with the Help Desk +
Group Membership admin roles is enough for everything here.
"""
from __future__ import annotations

from typing import Optional
from urllib.parse import quote

from pydantic import Field

from app.services.soar.actions.base import (
    ActionContext, ActionError, ActionParams, action, http_plan, raise_for_status,
)


async def _okta(ctx: ActionContext, p: ActionParams):
    cfg = await ctx.integration("okta", p.integration)
    domain = (cfg.get("domain") or "").replace("https://", "").strip("/")
    if not domain or not cfg.get("api_token"):
        raise ActionError("okta integration needs 'domain' and 'api_token'")
    return ctx.http(f"https://{domain}", headers={
        "Authorization": f"SSWS {cfg['api_token']}", "Accept": "application/json",
        "Content-Type": "application/json", "User-Agent": "SiemLess-SOAR/1.0"})


async def _user_id(client, login: str) -> str:
    resp = await client.get(f"/api/v1/users/{quote(login, safe='@.')}")
    if resp.status_code == 404:
        raise ActionError(f"Okta user {login!r} not found")
    await raise_for_status(resp, "Okta user lookup")
    return resp.json()["id"]


class OktaUserParams(ActionParams):
    user: str = Field(..., min_length=1, max_length=320, description="Okta login (email) or user id")


@action("okta.suspend_user", title="Suspend Okta user", provider="okta", category="containment",
        side_effects="external", risk="high", params=OktaUserParams, integration_type="okta",
        plan=lambda p: http_plan("POST", f"https://<okta>/api/v1/users/{p.user}/lifecycle/suspend"))
async def suspend_user(ctx: ActionContext, p: OktaUserParams) -> dict:
    """Suspend the account (blocks sign-in, keeps assignments; reversible with unsuspend)."""
    async with await _okta(ctx, p) as c:
        uid = await _user_id(c, p.user)
        r = await c.post(f"/api/v1/users/{uid}/lifecycle/suspend")
        if r.status_code == 400 and "already" in r.text.lower():
            return {"user": p.user, "user_id": uid, "status": "already suspended"}
        await raise_for_status(r, "Okta suspend")
    return {"user": p.user, "user_id": uid, "status": "SUSPENDED",
            "rollback": f"POST /api/v1/users/{uid}/lifecycle/unsuspend"}


class ClearSessionsParams(OktaUserParams):
    revoke_oauth_tokens: bool = True


@action("okta.clear_sessions", title="Clear Okta sessions (and OAuth tokens)", provider="okta",
        category="containment", side_effects="external", risk="medium", params=ClearSessionsParams,
        integration_type="okta",
        plan=lambda p: http_plan("DELETE", f"https://<okta>/api/v1/users/{p.user}/sessions"
                                 f"?oauthTokens={'true' if p.revoke_oauth_tokens else 'false'}"))
async def clear_sessions(ctx: ActionContext, p: ClearSessionsParams) -> dict:
    """End every IdP session; with oauthTokens=true also revokes tokens issued to apps."""
    async with await _okta(ctx, p) as c:
        uid = await _user_id(c, p.user)
        r = await c.delete(f"/api/v1/users/{uid}/sessions",
                           params={"oauthTokens": "true" if p.revoke_oauth_tokens else "false"})
        await raise_for_status(r, "Okta clear sessions")
    return {"user": p.user, "user_id": uid, "sessions": "cleared", "oauth_tokens_revoked": p.revoke_oauth_tokens}


@action("okta.reset_factors", title="Reset all MFA factors", provider="okta", category="eradication",
        side_effects="external", risk="high", params=OktaUserParams, integration_type="okta",
        plan=lambda p: http_plan("POST", f"https://<okta>/api/v1/users/{p.user}/lifecycle/reset_factors"))
async def reset_factors(ctx: ActionContext, p: OktaUserParams) -> dict:
    """Remove every enrolled factor (including any the attacker added) so the user re-enrols with the help desk."""
    async with await _okta(ctx, p) as c:
        uid = await _user_id(c, p.user)
        r = await c.post(f"/api/v1/users/{uid}/lifecycle/reset_factors")
        await raise_for_status(r, "Okta reset factors")
    return {"user": p.user, "user_id": uid, "factors": "reset"}


@action("okta.expire_password", title="Expire password (force reset at next sign-in)", provider="okta",
        category="eradication", side_effects="external", risk="medium", params=OktaUserParams,
        integration_type="okta",
        plan=lambda p: http_plan("POST", f"https://<okta>/api/v1/users/{p.user}/lifecycle/expire_password"))
async def expire_password(ctx: ActionContext, p: OktaUserParams) -> dict:
    async with await _okta(ctx, p) as c:
        uid = await _user_id(c, p.user)
        r = await c.post(f"/api/v1/users/{uid}/lifecycle/expire_password")
        await raise_for_status(r, "Okta expire password")
    return {"user": p.user, "user_id": uid, "password": "expired"}


class OktaGroupParams(OktaUserParams):
    group_id: str = Field(..., pattern=r"^[0-9A-Za-z]{10,40}$",
                          description="e.g. a 'High Risk Users' group bound to a stricter sign-on policy")


@action("okta.add_to_group", title="Add user to a group (e.g. high-risk policy group)", provider="okta",
        category="containment", side_effects="external", risk="medium", params=OktaGroupParams,
        integration_type="okta",
        plan=lambda p: http_plan("PUT", f"https://<okta>/api/v1/groups/{p.group_id}/users/{p.user}"))
async def add_to_group(ctx: ActionContext, p: OktaGroupParams) -> dict:
    async with await _okta(ctx, p) as c:
        uid = await _user_id(c, p.user)
        r = await c.put(f"/api/v1/groups/{p.group_id}/users/{uid}")
        await raise_for_status(r, "Okta add to group")
    return {"user": p.user, "user_id": uid, "group_id": p.group_id}


class OktaLookupParams(OktaUserParams):
    limit: Optional[int] = Field(20, ge=1, le=100)


@action("okta.user_factors", title="List a user's enrolled MFA factors", provider="okta", category="enrichment",
        side_effects="external", risk="low", params=OktaLookupParams, integration_type="okta",
        plan=lambda p: http_plan("GET", f"https://<okta>/api/v1/users/{p.user}/factors"))
async def user_factors(ctx: ActionContext, p: OktaLookupParams) -> dict:
    """Read-only: which factors are enrolled now (spot an attacker-added device)."""
    async with await _okta(ctx, p) as c:
        uid = await _user_id(c, p.user)
        r = await c.get(f"/api/v1/users/{uid}/factors")
        await raise_for_status(r, "Okta list factors")
        factors = r.json()[: p.limit]
    return {"user": p.user, "factors": [
        {"id": f.get("id"), "type": f.get("factorType"), "provider": f.get("provider"),
         "status": f.get("status"), "created": f.get("created")} for f in factors]}
