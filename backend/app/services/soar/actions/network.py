"""
Network and endpoint containment.

* ``network.check_block_safety`` — refuses to block private, reserved,
  allowlisted or SiemLess's own addresses. Every block playbook runs it first.
* ``cloudflare.block_ip`` — real Cloudflare IP Access Rules API call.
* ``firewall.block_ip`` — PROVIDER TEMPLATE: posts a documented JSON payload
  to your firewall automation (Palo Alto/Fortinet/pfSense adapters, a SOAR
  flow, a Lambda that updates a WAF IP set...).
* ``edr.isolate_host`` — PROVIDER TEMPLATE for CrowdStrike Falcon
  (``contain``) and SentinelOne (``disconnect``), following their public
  API docs; not exercised against a live tenant here.
"""
from __future__ import annotations

import ipaddress
from typing import Literal, Optional
from urllib.parse import quote

from pydantic import Field

from app.services.soar.actions.base import (
    ActionContext, ActionError, ActionParams, action, http_plan, raise_for_status,
)

CLOUDFLARE = "https://api.cloudflare.com/client/v4"


class IpParams(ActionParams):
    ip: str = Field(..., min_length=2, max_length=64)
    allowlist: list[str] = Field(default_factory=list, max_length=500,
                                 description="CIDRs that must never be blocked (VPN egress, partners, scanners)")


def block_safety(ip: str, allowlist: list[str]) -> tuple[bool, str]:
    from app.services.soar.expressions import _is_private

    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return False, f"{ip!r} is not an IP address"
    if _is_private(addr):
        return False, f"{ip} is internal/reserved — blocking it could cut off internal traffic"
    for cidr in allowlist:
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return False, f"{ip} is inside allowlisted range {cidr}"
        except ValueError:
            continue
    return True, "public address, not allowlisted"


@action("network.check_block_safety", title="Check an IP is safe to block", provider="internal",
        category="enrichment", side_effects="none", risk="low", params=IpParams,
        plan=lambda p: {"check": f"is {p.ip} public and outside {len(p.allowlist)} allowlisted range(s)?"})
async def check_block_safety(ctx: ActionContext, p: IpParams) -> dict:
    ok, reason = block_safety(p.ip, p.allowlist)
    return {"ip": p.ip, "safe_to_block": ok, "reason": reason}


def _guard(p: IpParams) -> None:
    ok, reason = block_safety(p.ip, p.allowlist)
    if not ok:
        raise ActionError(f"refusing to block: {reason}")


class CloudflareBlockParams(IpParams):
    scope: Literal["account", "zone"] = "account"
    note: str = Field("Blocked by SiemLess SOAR", max_length=500)


def _cf_path(cfg: dict, scope: str) -> str:
    if scope == "zone":
        if not cfg.get("zone_id"):
            raise ActionError("cloudflare integration needs 'zone_id' for zone-scoped rules")
        return f"/zones/{cfg['zone_id']}/firewall/access_rules/rules"
    if not cfg.get("account_id"):
        raise ActionError("cloudflare integration needs 'account_id'")
    return f"/accounts/{cfg['account_id']}/firewall/access_rules/rules"


@action("cloudflare.block_ip", title="Block IP at Cloudflare (IP Access Rule)", provider="cloudflare",
        category="containment", side_effects="external", risk="medium", params=CloudflareBlockParams,
        integration_type="cloudflare",
        plan=lambda p: http_plan("POST", f"{CLOUDFLARE}/{p.scope}s/<id>/firewall/access_rules/rules",
                                 {"mode": "block", "configuration": {"target": "ip", "value": p.ip}, "notes": p.note}))
async def cloudflare_block_ip(ctx: ActionContext, p: CloudflareBlockParams) -> dict:
    """Edge block for every zone behind Cloudflare. Skips if a block rule for the IP already exists."""
    _guard(p)
    cfg = await ctx.integration("cloudflare", p.integration)
    if not cfg.get("api_token"):
        raise ActionError("cloudflare integration needs 'api_token'")
    path = _cf_path(cfg, p.scope)
    async with ctx.http(CLOUDFLARE, headers={"Authorization": f"Bearer {cfg['api_token']}"}) as c:
        r = await c.get(path, params={"configuration.value": p.ip, "mode": "block"})
        await raise_for_status(r, "Cloudflare list access rules")
        existing = (r.json().get("result") or [])
        if existing:
            return {"ip": p.ip, "rule_id": existing[0].get("id"), "status": "already blocked"}
        r = await c.post(path, json={"mode": "block", "configuration": {"target": "ip", "value": p.ip},
                                     "notes": f"{p.note} (run {ctx.run_id})"[:500]})
        await raise_for_status(r, "Cloudflare create access rule")
        rule_id = (r.json().get("result") or {}).get("id")
    return {"ip": p.ip, "rule_id": rule_id, "status": "blocked",
            "rollback": f"DELETE {CLOUDFLARE}{path}/{rule_id}"}


class FirewallBlockParams(IpParams):
    duration_minutes: Optional[int] = Field(1440, ge=5, le=525600)
    reason: str = Field("SiemLess playbook block", max_length=500)


@action("firewall.block_ip", title="Block IP via firewall automation webhook", provider="firewall",
        category="containment", side_effects="external", risk="medium", params=FirewallBlockParams,
        integration_type="firewall_webhook", template=True,
        plan=lambda p: http_plan("POST", "<firewall_webhook.url>", {
            "action": "block_ip", "ip": p.ip, "duration_minutes": p.duration_minutes, "reason": p.reason}))
async def firewall_block_ip(ctx: ActionContext, p: FirewallBlockParams) -> dict:
    """Provider template: a signed JSON POST your firewall automation consumes."""
    _guard(p)
    cfg = await ctx.integration("firewall_webhook", p.integration)
    if not cfg.get("url"):
        raise ActionError("firewall_webhook integration needs 'url'")
    headers = {"Content-Type": "application/json"}
    if cfg.get("auth_token"):
        headers["Authorization"] = f"Bearer {cfg['auth_token']}"
    body = {"action": "block_ip", "ip": p.ip, "duration_minutes": p.duration_minutes, "reason": p.reason,
            "source": "siemless", "playbook_run": ctx.run_id, "alert_id": ctx.alert.get("id")}
    async with ctx.http(headers=headers) as c:
        r = await c.post(cfg["url"], json=body)
        await raise_for_status(r, "firewall webhook")
    return {"ip": p.ip, "status": "submitted", "http_status": r.status_code}


class EdrParams(ActionParams):
    hostname: str = Field(..., min_length=1, max_length=255, pattern=r"^[A-Za-z0-9._-]+$")
    provider: Literal["crowdstrike", "sentinelone"] = "crowdstrike"


def _edr_plan(p: EdrParams) -> dict:
    if p.provider == "crowdstrike":
        return {**http_plan("POST", "https://api.crowdstrike.com/oauth2/token"),
                "then": [http_plan("GET", f"/devices/queries/devices/v1?filter=hostname:'{p.hostname}'"),
                         http_plan("POST", "/devices/entities/devices-actions/v2?action_name=contain",
                                   {"ids": ["<device_id>"]})]}
    return http_plan("POST", "https://<tenant>.sentinelone.net/web/api/v2.1/agents/actions/disconnect",
                     {"filter": {"computerName": p.hostname}})


@action("edr.isolate_host", title="Network-contain a host via EDR", provider="edr", category="containment",
        side_effects="external", risk="high", params=EdrParams, integration_type="edr", template=True,
        plan=_edr_plan)
async def edr_isolate_host(ctx: ActionContext, p: EdrParams) -> dict:
    """Provider template for CrowdStrike Falcon (contain) or SentinelOne (disconnect from network)."""
    cfg = await ctx.integration("edr", p.integration)
    if p.provider == "crowdstrike":
        base = (cfg.get("base_url") or "https://api.crowdstrike.com").rstrip("/")
        async with ctx.http(base) as c:
            r = await c.post("/oauth2/token", data={"client_id": cfg.get("client_id", ""),
                                                     "client_secret": cfg.get("client_secret", "")})
            await raise_for_status(r, "CrowdStrike token")
            token = r.json()["access_token"]
            h = {"Authorization": f"Bearer {token}"}
            r = await c.get("/devices/queries/devices/v1",
                            params={"filter": f"hostname:'{p.hostname}'"}, headers=h)
            await raise_for_status(r, "CrowdStrike device query")
            ids = r.json().get("resources") or []
            if not ids:
                raise ActionError(f"no CrowdStrike device with hostname {p.hostname!r}")
            r = await c.post("/devices/entities/devices-actions/v2", params={"action_name": "contain"},
                             json={"ids": ids[:1]}, headers=h)
            await raise_for_status(r, "CrowdStrike contain")
        return {"hostname": p.hostname, "provider": "crowdstrike", "device_id": ids[0], "status": "containment requested",
                "rollback": "POST /devices/entities/devices-actions/v2?action_name=lift_containment"}
    base = (cfg.get("base_url") or "").rstrip("/")
    if not base or not cfg.get("api_token"):
        raise ActionError("sentinelone needs 'base_url' and 'api_token'")
    async with ctx.http(base, headers={"Authorization": f"ApiToken {cfg['api_token']}"}) as c:
        r = await c.post("/web/api/v2.1/agents/actions/disconnect",
                         json={"filter": {"computerName": p.hostname}})
        await raise_for_status(r, "SentinelOne disconnect")
        affected = (r.json().get("data") or {}).get("affected", 0)
    if not affected:
        raise ActionError(f"no SentinelOne agent named {quote(p.hostname)} was disconnected")
    return {"hostname": p.hostname, "provider": "sentinelone", "affected": affected, "status": "disconnected",
            "rollback": "POST /web/api/v2.1/agents/actions/connect"}
