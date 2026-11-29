"""Containment through SiemLess's own endpoint agent (agent/ in the repository)."""
from __future__ import annotations

from pydantic import Field

from app.services.soar.actions.base import ActionContext, ActionError, ActionParams, action


class EndpointHostParams(ActionParams):
    hostname: str = Field(..., min_length=1, max_length=255)
    reason: str = Field("SiemLess playbook", max_length=500)


async def _endpoint(ctx: ActionContext, hostname: str):
    if ctx.db is None:
        raise ActionError("this action needs a database session")
    from sqlalchemy import func, select

    from app.models.endpoint import Endpoint

    ep = (await ctx.db.execute(select(Endpoint).where(func.lower(Endpoint.hostname) == hostname.lower(),
                                                      Endpoint.revoked == False)  # noqa: E712
                               .order_by(Endpoint.last_seen.desc()).limit(1))).scalars().first()
    if ep is None:
        raise ActionError(f"no SiemLess agent enrolled on {hostname!r}")
    return ep


@action("endpoint.isolate_host", title="Isolate host (SiemLess agent)", provider="siemless", category="containment",
        side_effects="external", risk="high", params=EndpointHostParams,
        plan=lambda p: {"queue": f"isolate command for the agent on {p.hostname}",
                        "effect": "host firewall drops everything except SiemLess"})
async def isolate_host(ctx: ActionContext, p: EndpointHostParams) -> dict:
    """Network-isolate the host through its agent; it keeps talking to SiemLess so it can be lifted."""
    from app.routers.endpoints import queue_command

    ep = await _endpoint(ctx, p.hostname)
    if ep.isolated:
        return {"endpoint_id": ep.id, "status": "already isolated"}
    cmd = await queue_command(ctx.db, ep, "isolate", requested_by=f"playbook:{ctx.playbook_name or 'run'}",
                              reason=f"{p.reason} (run {ctx.run_id})")
    return {"endpoint_id": ep.id, "command_id": cmd.id, "status": "queued",
            "rollback": f"POST /api/v1/endpoints/{ep.id}/unisolate"}
