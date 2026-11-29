"""
Action registry and execution context for the SOAR engine.

Every action declares:

* ``side_effects`` — ``none`` (reads SiemLess data), ``internal`` (writes
  SiemLess data: cases, watchlists, alerts) or ``external`` (calls a third
  party). In dry-run mode only ``none`` actions execute; everything else
  returns its *plan*: the exact API request it would make.
* ``risk`` — ``low`` / ``medium`` / ``high``. Playbook lint refuses a
  ``high``-risk external action that is not preceded by an approval step
  unless the step sets ``auto_approved_reason``.
* ``provider`` + ``integration`` — credentials are never written in playbook
  YAML. Actions resolve them at run time from an Integration record (by the
  ``integration`` parameter's name, or the first enabled integration of that
  type). Integration secrets are masked by the integrations API.
* ``template`` — True for provider templates (CrowdStrike, SentinelOne,
  generic firewall webhook) whose request shape follows the vendor's public
  API docs but has not been exercised against a live tenant here.
"""
from __future__ import annotations

import logging
import ssl
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional

import httpx
from pydantic import BaseModel, ConfigDict, ValidationError

logger = logging.getLogger(__name__)

SIDE_EFFECTS = ("none", "internal", "external")
RISKS = ("low", "medium", "high")

# Keys whose values are masked wherever step inputs/outputs are recorded.
SECRET_HINTS = ("password", "secret", "token", "api_key", "apikey", "authorization", "credential",
                "private_key", "access_key_secret", "session_token", "routing_key")


class ActionError(RuntimeError):
    """An action failed; the message is safe to store in the run record."""


class ActionParams(BaseModel):
    """Base model for action parameters: unknown keys are rejected."""

    model_config = ConfigDict(extra="forbid")
    integration: Optional[str] = None  # name of the Integration holding credentials


@dataclass
class ActionSpec:
    name: str
    title: str
    provider: str
    category: str                      # enrichment|containment|eradication|recovery|notification|case|evidence
    side_effects: str
    risk: str
    params_model: type[ActionParams]
    run: Callable[["ActionContext", Any], Awaitable[dict]]
    plan: Callable[[Any], dict]
    description: str = ""
    integration_type: Optional[str] = None
    template: bool = False
    idempotent: bool = True
    # Placeholder outputs for dry runs, so later steps that reference this
    # step's output (e.g. steps.case.case_id) still render.
    dry_run_output: Optional[Callable[[Any], dict]] = None

    def describe(self) -> dict:
        schema = self.params_model.model_json_schema()
        return {
            "name": self.name, "title": self.title, "provider": self.provider, "category": self.category,
            "side_effects": self.side_effects, "risk": self.risk, "description": self.description,
            "integration_type": self.integration_type, "template": self.template,
            "idempotent": self.idempotent, "params": schema,
        }


REGISTRY: dict[str, ActionSpec] = {}
# Old action names from the original engine keep working.
ALIASES = {
    "send_webhook": "notify.webhook",
    "update_alert_status": "alert.update_status",
    "create_case": "case.create",
    "create_ticket": "ticket.create",
    "add_to_watchlist": "watchlist.add",
    "send_email": "notify.email",
}


def action(
    name: str,
    *,
    title: str,
    provider: str,
    category: str,
    side_effects: str,
    risk: str,
    params: type[ActionParams],
    plan: Callable[[Any], dict],
    description: str = "",
    integration_type: Optional[str] = None,
    template: bool = False,
    idempotent: bool = True,
    dry_run_output: Optional[Callable[[Any], dict]] = None,
):
    """Register an async ``run(ctx, params) -> dict`` function as an action."""
    assert side_effects in SIDE_EFFECTS and risk in RISKS, name

    def wrap(fn):
        REGISTRY[name] = ActionSpec(
            name=name, title=title, provider=provider, category=category, side_effects=side_effects,
            risk=risk, params_model=params, run=fn, plan=plan, description=description or (fn.__doc__ or "").strip(),
            integration_type=integration_type, template=template, idempotent=idempotent,
            dry_run_output=dry_run_output,
        )
        return fn

    return wrap


def get_action(name: str) -> ActionSpec:
    load_all()
    name = ALIASES.get(name, name)
    spec = REGISTRY.get(name)
    if spec is None:
        raise ActionError(f"unknown action {name!r}")
    return spec


def validate_params(spec: ActionSpec, params: dict) -> ActionParams:
    try:
        return spec.params_model.model_validate(params or {})
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in e['loc']) or 'params'}: {e['msg']}" for e in exc.errors()
        )
        raise ActionError(f"{spec.name}: invalid parameters — {problems}") from None


_loaded = False


def load_all() -> None:
    """Import every action module so its @action decorators run."""
    global _loaded
    if _loaded:
        return
    import importlib
    for mod in ("aws", "collab", "endpoint", "enrichment", "entra", "kubernetes", "network", "okta"):
        importlib.import_module(f"app.services.soar.actions.{mod}")
    _loaded = True


def redact(value: Any) -> Any:
    """Mask secret-looking keys anywhere in a structure."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if isinstance(k, str) and isinstance(v, str) and v and any(h in k.lower() for h in SECRET_HINTS):
                out[k] = "****"
            else:
                out[k] = redact(v)
        return out
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


@dataclass
class ActionContext:
    """
    Everything an action needs at run time. Tests inject ``http_transport``
    (an ``httpx.MockTransport``), ``boto3_factory`` (returning stubbed
    clients) and ``integrations`` (credential dicts) so no network is used.
    """

    alert: dict = field(default_factory=dict)
    run_id: Optional[str] = None
    playbook_name: str = ""
    db: Any = None
    alert_obj: Any = None
    username: str = "playbook"
    http_transport: Optional[httpx.AsyncBaseTransport] = None
    boto3_factory: Optional[Callable[..., Any]] = None
    integrations: Optional[dict[str, dict]] = None   # name or type -> config (tests)
    timeout: float = 30.0
    dry_run: bool = False                            # read-only actions avoid external lookups when True

    async def integration(self, integration_type: str, name: Optional[str] = None) -> dict:
        """Resolve credentials for an integration type (optionally by name)."""
        if self.integrations is not None:
            cfg = self.integrations.get(name or "") or self.integrations.get(integration_type)
            if cfg is None:
                raise ActionError(f"no {integration_type} integration configured"
                                  + (f" named {name!r}" if name else ""))
            return dict(cfg)
        if self.db is None:
            raise ActionError("no database session to resolve integrations")
        from sqlalchemy import select

        from app.models.integration import IntegrationConfig

        q = select(IntegrationConfig).where(
            IntegrationConfig.integration_type == integration_type,
            IntegrationConfig.enabled == True,  # noqa: E712
        )
        if name:
            q = q.where(IntegrationConfig.name == name)
        row = (await self.db.execute(q.order_by(IntegrationConfig.created_at))).scalars().first()
        if row is None:
            raise ActionError(f"no enabled {integration_type} integration"
                              + (f" named {name!r}" if name else "") + " — add one under Settings → Integrations")
        return dict(row.config or {})

    def http(self, base_url: str = "", headers: Optional[dict] = None) -> httpx.AsyncClient:
        """Outbound client. TLS is always verified against the system trust store."""
        return httpx.AsyncClient(
            base_url=base_url, headers=headers or {}, timeout=self.timeout,
            transport=self.http_transport, follow_redirects=False, verify=ssl.create_default_context(),
        )

    def http_with_ca(self, base_url: str, cadata: str, headers: Optional[dict] = None) -> httpx.AsyncClient:
        """Outbound client that verifies TLS against a private CA (e.g. a Kubernetes cluster CA)."""
        return httpx.AsyncClient(
            base_url=base_url, headers=headers or {}, timeout=self.timeout,
            transport=self.http_transport, follow_redirects=False,
            verify=ssl.create_default_context(cadata=cadata),
        )

    def boto3_client(self, service: str, cfg: dict):
        if self.boto3_factory is not None:
            return self.boto3_factory(service, cfg)
        import boto3

        kwargs: dict[str, Any] = {"region_name": cfg.get("region") or "us-east-1"}
        if cfg.get("access_key_id") and cfg.get("secret_access_key"):
            kwargs["aws_access_key_id"] = cfg["access_key_id"]
            kwargs["aws_secret_access_key"] = cfg["secret_access_key"]
            if cfg.get("session_token"):
                kwargs["aws_session_token"] = cfg["session_token"]
        session = boto3.session.Session()
        if cfg.get("role_arn"):
            sts = session.client("sts", **kwargs)
            creds = sts.assume_role(RoleArn=cfg["role_arn"], RoleSessionName="siemless-soar",
                                    ExternalId=cfg["external_id"]) if cfg.get("external_id") else \
                sts.assume_role(RoleArn=cfg["role_arn"], RoleSessionName="siemless-soar")
            c = creds["Credentials"]
            kwargs.update(aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"],
                          aws_session_token=c["SessionToken"])
        return session.client(service, **kwargs)


def http_plan(method: str, url: str, body: Any = None, note: str = "") -> dict:
    out: dict[str, Any] = {"request": f"{method} {url}"}
    if body is not None:
        out["body"] = body
    if note:
        out["note"] = note
    return out


def sdk_plan(call: str, args: dict, note: str = "") -> dict:
    out: dict[str, Any] = {"sdk_call": call, "args": args}
    if note:
        out["note"] = note
    return out


async def raise_for_status(resp: httpx.Response, what: str) -> None:
    if resp.status_code >= 400:
        detail = resp.text[:300]
        raise ActionError(f"{what} failed: HTTP {resp.status_code} {detail}")
