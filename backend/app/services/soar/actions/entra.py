"""
Microsoft Entra ID response actions (Microsoft Graph v1.0).

Integration type ``entra_id``: ``{"tenant_id", "client_id", "client_secret"}``
for an app registration with the application permissions
``User.ReadWrite.All`` (disable account, revoke sessions) and
``IdentityRiskyUser.ReadWrite.All`` (confirm compromised).
"""
from __future__ import annotations

from urllib.parse import quote

from pydantic import Field

from app.services.soar.actions.base import (
    ActionContext, ActionError, ActionParams, action, http_plan, raise_for_status,
)

GRAPH = "https://graph.microsoft.com"


async def _graph(ctx: ActionContext, p: ActionParams):
    cfg = await ctx.integration("entra_id", p.integration)
    for k in ("tenant_id", "client_id", "client_secret"):
        if not cfg.get(k):
            raise ActionError(f"entra_id integration needs {k!r}")
    async with ctx.http() as c:
        r = await c.post(
            f"https://login.microsoftonline.com/{cfg['tenant_id']}/oauth2/v2.0/token",
            data={"client_id": cfg["client_id"], "client_secret": cfg["client_secret"],
                  "scope": "https://graph.microsoft.com/.default", "grant_type": "client_credentials"},
        )
        await raise_for_status(r, "Entra token request")
        token = r.json()["access_token"]
    return ctx.http(GRAPH, headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})


async def _object_id(client, upn: str) -> str:
    r = await client.get(f"/v1.0/users/{quote(upn, safe='@.')}", params={"$select": "id,userPrincipalName"})
    if r.status_code == 404:
        raise ActionError(f"Entra user {upn!r} not found")
    await raise_for_status(r, "Graph user lookup")
    return r.json()["id"]


class EntraUserParams(ActionParams):
    user: str = Field(..., min_length=3, max_length=320, description="userPrincipalName or object id")


@action("entra.revoke_sessions", title="Revoke Entra ID sign-in sessions", provider="entra_id",
        category="containment", side_effects="external", risk="medium", params=EntraUserParams,
        integration_type="entra_id",
        plan=lambda p: http_plan("POST", f"{GRAPH}/v1.0/users/{p.user}/revokeSignInSessions"))
async def revoke_sessions(ctx: ActionContext, p: EntraUserParams) -> dict:
    """Invalidate refresh tokens and session cookies; the user must sign in again everywhere."""
    async with await _graph(ctx, p) as c:
        oid = await _object_id(c, p.user)
        r = await c.post(f"/v1.0/users/{oid}/revokeSignInSessions")
        await raise_for_status(r, "revokeSignInSessions")
    return {"user": p.user, "object_id": oid, "sessions": "revoked"}


@action("entra.disable_account", title="Disable Entra ID account", provider="entra_id", category="containment",
        side_effects="external", risk="high", params=EntraUserParams, integration_type="entra_id",
        plan=lambda p: http_plan("PATCH", f"{GRAPH}/v1.0/users/{p.user}", {"accountEnabled": False}))
async def disable_account(ctx: ActionContext, p: EntraUserParams) -> dict:
    async with await _graph(ctx, p) as c:
        oid = await _object_id(c, p.user)
        r = await c.patch(f"/v1.0/users/{oid}", json={"accountEnabled": False})
        await raise_for_status(r, "disable account")
    return {"user": p.user, "object_id": oid, "account_enabled": False,
            "rollback": f"PATCH /v1.0/users/{oid} {{\"accountEnabled\": true}}"}


@action("entra.confirm_compromised", title="Mark user compromised (Identity Protection)", provider="entra_id",
        category="containment", side_effects="external", risk="medium", params=EntraUserParams,
        integration_type="entra_id",
        plan=lambda p: http_plan("POST", f"{GRAPH}/v1.0/identityProtection/riskyUsers/confirmCompromised",
                                 {"userIds": [p.user]}))
async def confirm_compromised(ctx: ActionContext, p: EntraUserParams) -> dict:
    """Sets user risk to high so risk-based Conditional Access (block / force reset) takes over."""
    async with await _graph(ctx, p) as c:
        oid = await _object_id(c, p.user)
        r = await c.post("/v1.0/identityProtection/riskyUsers/confirmCompromised", json={"userIds": [oid]})
        await raise_for_status(r, "confirmCompromised")
    return {"user": p.user, "object_id": oid, "risk": "confirmed compromised"}
