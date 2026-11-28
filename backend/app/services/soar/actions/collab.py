"""
Case management, ITSM, notification and SiemLess-internal actions.

The six actions of the original engine live here under new names and keep
their old names as aliases (send_webhook, update_alert_status, create_case,
create_ticket, add_to_watchlist, send_email) with the same parameters.
"""
from __future__ import annotations

import asyncio
import uuid
from typing import Literal, Optional

from pydantic import Field

from app.services.soar.actions.base import (
    ActionContext, ActionError, ActionParams, action, http_plan, raise_for_status,
)

SEVERITIES = Literal["low", "medium", "high", "critical"]


def _need_db(ctx: ActionContext) -> None:
    if ctx.db is None:
        raise ActionError("this action needs a database session")


# ---------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------

class CaseParams(ActionParams):
    title: Optional[str] = Field(None, max_length=500)
    description: Optional[str] = Field("Created by playbook", max_length=20000)
    severity: SEVERITIES = "medium"
    tasks: list[str] = Field(default_factory=list, max_length=50, description="Response checklist items")
    group_related: bool = True
    hours: int = Field(24, ge=1, le=720)


@action("case.create", title="Open a case (with related alerts + task checklist)", provider="siemless",
        category="case", side_effects="internal", risk="low", params=CaseParams,
        plan=lambda p: {"create": "case", "title": p.title, "severity": p.severity, "tasks": p.tasks,
                        "group_related_alerts": p.group_related},
        dry_run_output=lambda p: {"case_id": "dry-run-case", "tasks": len(p.tasks)})
async def case_create(ctx: ActionContext, p: CaseParams) -> dict:
    """Open an investigating case, link the alert (+ related alerts and their events) and post the checklist."""
    _need_db(ctx)
    from app.models.case import Case, CaseAlert, CaseComment

    if ctx.alert_obj is not None and p.group_related:
        from app.services.alert_grouping import create_case_from_alert

        res = await create_case_from_alert(ctx.db, ctx.alert_obj, username=f"playbook:{ctx.playbook_name}"[:255],
                                           hours=p.hours, title=p.title)
        case_id = res["case_id"]
        if p.severity:
            case = await ctx.db.get(Case, case_id)
            if case is not None and _rank(p.severity) > _rank(case.severity):
                case.severity = p.severity
    else:
        case = Case(id=str(uuid.uuid4()),
                    title=(p.title or f"Case for alert {str(ctx.alert.get('id', 'unknown'))[:8]}")[:500],
                    description=p.description, severity=p.severity, status="investigating",
                    created_by=f"playbook:{ctx.playbook_name}"[:255])
        ctx.db.add(case)
        await ctx.db.flush()
        case_id = case.id
        if ctx.alert.get("id"):
            ctx.db.add(CaseAlert(id=str(uuid.uuid4()), case_id=case_id, alert_id=str(ctx.alert["id"])))
    if p.tasks:
        body = "Response checklist (from playbook " + ctx.playbook_name + "):\n" + \
               "\n".join(f"- [ ] {t}" for t in p.tasks)
        ctx.db.add(CaseComment(id=str(uuid.uuid4()), case_id=case_id, author=f"playbook:{ctx.playbook_name}"[:255],
                               body=body))
    await ctx.db.flush()
    return {"case_id": case_id, "tasks": len(p.tasks)}


def _rank(sev: Optional[str]) -> int:
    return {"low": 1, "medium": 2, "high": 3, "critical": 4}.get(sev or "", 0)


class EvidenceParams(ActionParams):
    case_id: str = Field(..., min_length=8, max_length=36)
    title: str = Field("Playbook evidence", max_length=200)
    content: object = None
    artifacts: list[dict] = Field(default_factory=list, max_length=100,
                                  description="[{type: ip|domain|hash|url|file|user, value, notes}]")
    link_alert_events: bool = True


@action("case.attach_evidence", title="Attach evidence to a case", provider="siemless", category="evidence",
        side_effects="internal", risk="low", params=EvidenceParams,
        plan=lambda p: {"attach_to_case": p.case_id, "title": p.title, "artifacts": p.artifacts,
                        "link_alert_events": p.link_alert_events})
async def case_attach_evidence(ctx: ActionContext, p: EvidenceParams) -> dict:
    """Store collected evidence on the case timeline (as a note), add IOCs as artifacts and link the alert's events."""
    _need_db(ctx)
    import json

    from sqlalchemy import select

    from app.models.case import Case, CaseArtifact, CaseComment, CaseEvent

    if await ctx.db.get(Case, p.case_id) is None:
        raise ActionError(f"case {p.case_id} not found")
    added = {"artifacts": 0, "events": 0, "note": False}
    if p.content is not None:
        text = p.content if isinstance(p.content, str) else json.dumps(p.content, indent=2, default=str)
        ctx.db.add(CaseComment(id=str(uuid.uuid4()), case_id=p.case_id, author=f"playbook:{ctx.playbook_name}"[:255],
                               body=f"{p.title}\n```\n{text[:60000]}\n```"))
        added["note"] = True
    for art in p.artifacts:
        if not art.get("value"):
            continue
        ctx.db.add(CaseArtifact(id=str(uuid.uuid4()), case_id=p.case_id,
                                artifact_type=str(art.get("type", "other"))[:30],
                                value=str(art["value"])[:1000], notes=art.get("notes")))
        added["artifacts"] += 1
    if p.link_alert_events:
        existing = set((await ctx.db.execute(
            select(CaseEvent.event_id).where(CaseEvent.case_id == p.case_id))).scalars())
        for eid in (ctx.alert.get("event_ids") or [])[:500]:
            if eid not in existing:
                ctx.db.add(CaseEvent(id=str(uuid.uuid4()), case_id=p.case_id, event_id=eid,
                                     added_by=f"playbook:{ctx.playbook_name}"[:255]))
                added["events"] += 1
    await ctx.db.flush()
    return {"case_id": p.case_id, **added}


# ---------------------------------------------------------------------------
# Alert / watchlist (SiemLess state)
# ---------------------------------------------------------------------------

class AlertStatusParams(ActionParams):
    status: Literal["open", "investigating", "resolved", "false_positive"] = "investigating"
    note: Optional[str] = Field(None, max_length=5000)


@action("alert.update_status", title="Update alert status / add note", provider="siemless", category="case",
        side_effects="internal", risk="low", params=AlertStatusParams,
        plan=lambda p: {"set_alert_status": p.status, "note": p.note})
async def alert_update_status(ctx: ActionContext, p: AlertStatusParams) -> dict:
    _need_db(ctx)
    if ctx.alert_obj is None:
        raise ActionError("no alert context")
    from datetime import datetime, timezone

    a = ctx.alert_obj
    if a.status == "open" and p.status != "open" and not a.triaged_at:
        a.triaged_at = datetime.now(timezone.utc)
    a.status = p.status
    if p.note:
        stamp = f"[playbook {ctx.playbook_name}] "
        a.notes = f"{a.notes}\n\n{stamp}{p.note}" if a.notes else stamp + p.note
    ctx.db.add(a)
    await ctx.db.flush()
    return {"status": a.status}


class WatchlistParams(ActionParams):
    type: Literal["ip", "user", "host", "domain", "hash"] = "ip"
    value: Optional[str] = Field(None, max_length=500)
    label: str = Field("Added by playbook", max_length=255)
    tags: list[str] = Field(default_factory=list, max_length=20)


@action("watchlist.add", title="Add to watchlist (tags future events)", provider="siemless", category="containment",
        side_effects="internal", risk="low", params=WatchlistParams,
        plan=lambda p: {"watchlist_add": {"type": p.type, "value": p.value or "<first alert source IP>", "label": p.label}})
async def watchlist_add(ctx: ActionContext, p: WatchlistParams) -> dict:
    """Idempotent: an existing entry for the same type/value is reused."""
    _need_db(ctx)
    from sqlalchemy import select

    from app.models.watchlist import WatchlistEntry

    value = p.value or next(iter(ctx.alert.get("source_ips") or []), None)
    if not value:
        raise ActionError("no value for watchlist entry")
    existing = (await ctx.db.execute(select(WatchlistEntry).where(
        WatchlistEntry.entry_type == p.type, WatchlistEntry.value == value))).scalars().first()
    if existing is not None:
        return {"watchlist_entry_id": str(existing.id), "status": "already listed"}
    entry = WatchlistEntry(id=uuid.uuid4(), entry_type=p.type, value=value, label=p.label,
                           tags=list({*p.tags, "playbook"}))
    ctx.db.add(entry)
    await ctx.db.flush()
    return {"watchlist_entry_id": str(entry.id), "status": "added"}


# ---------------------------------------------------------------------------
# Tickets, chat, paging, email, webhook
# ---------------------------------------------------------------------------

class TicketParams(ActionParams):
    integration_id: Optional[str] = None
    title: Optional[str] = Field(None, max_length=500)
    description: str = Field("", max_length=30000)
    priority: Literal["Lowest", "Low", "Medium", "High", "Highest", "Critical"] = "Medium"


@action("ticket.create", title="Create Jira / ServiceNow ticket", provider="ticketing", category="notification",
        side_effects="external", risk="low", params=TicketParams, integration_type="jira|servicenow",
        plan=lambda p: {"create_ticket": {"integration": p.integration_id or p.integration, "title": p.title,
                                          "priority": p.priority}})
async def ticket_create(ctx: ActionContext, p: TicketParams) -> dict:
    _need_db(ctx)
    from sqlalchemy import or_, select

    from app.models.integration import IntegrationConfig
    from app.services.integrations.manager import integration_manager

    integration_id = p.integration_id
    if not integration_id:
        q = select(IntegrationConfig).where(IntegrationConfig.enabled == True,  # noqa: E712
                                            or_(IntegrationConfig.integration_type == "jira",
                                                IntegrationConfig.integration_type == "servicenow"))
        if p.integration:
            q = q.where(IntegrationConfig.name == p.integration)
        row = (await ctx.db.execute(q.limit(1))).scalars().first()
        if row is None:
            raise ActionError("no enabled Jira/ServiceNow integration")
        integration_id = row.id
    title = p.title or f"Alert: {ctx.alert.get('title', 'unknown')}"
    ticket_id = await integration_manager.create_ticket(
        db=ctx.db, integration_id=integration_id, title=title, description=p.description, priority=p.priority)
    return {"ticket_id": ticket_id}


class SlackParams(ActionParams):
    text: str = Field(..., min_length=1, max_length=3000)
    severity: Optional[SEVERITIES] = None
    fields: dict[str, object] = Field(default_factory=dict)
    link: Optional[str] = Field(None, max_length=2000)


_SEV_EMOJI = {"critical": ":rotating_light:", "high": ":red_circle:", "medium": ":large_orange_circle:",
              "low": ":large_blue_circle:"}


def _slack_blocks(p: SlackParams, ctx_alert: dict, playbook: str) -> dict:
    sev = p.severity or ctx_alert.get("severity")
    blocks: list[dict] = [
        {"type": "header", "text": {"type": "plain_text", "text": f"{_SEV_EMOJI.get(sev or '', '')} SiemLess · {playbook}"[:150], "emoji": True}},
        {"type": "section", "text": {"type": "mrkdwn", "text": p.text[:3000]}},
    ]
    if p.fields:
        blocks.append({"type": "section", "fields": [
            {"type": "mrkdwn", "text": f"*{k}*\n{v}"[:2000]} for k, v in list(p.fields.items())[:10]]})
    if p.link:
        blocks.append({"type": "actions", "elements": [
            {"type": "button", "text": {"type": "plain_text", "text": "Open in SiemLess"}, "url": p.link}]})
    return {"text": p.text[:3000], "blocks": blocks}


@action("notify.slack", title="Slack message (Block Kit)", provider="slack", category="notification",
        side_effects="external", risk="low", params=SlackParams, integration_type="slack",
        plan=lambda p: http_plan("POST", "<slack incoming webhook>", _slack_blocks(p, {}, "<playbook>")))
async def notify_slack(ctx: ActionContext, p: SlackParams) -> dict:
    from app.config import settings

    url = None
    try:
        url = (await ctx.integration("slack", p.integration)).get("webhook_url")
    except ActionError:
        url = settings.SLACK_WEBHOOK_URL
    if not url:
        raise ActionError("no Slack webhook: add a 'slack' integration or set SLACK_WEBHOOK_URL")
    async with ctx.http() as c:
        r = await c.post(url, json=_slack_blocks(p, ctx.alert, ctx.playbook_name))
        await raise_for_status(r, "Slack webhook")
    return {"delivered": True}


class PageParams(ActionParams):
    summary: str = Field(..., min_length=1, max_length=1024)
    severity: Literal["critical", "error", "warning", "info"] = "critical"
    dedup_key: Optional[str] = Field(None, max_length=255)


@action("oncall.page", title="Page on-call (PagerDuty Events v2)", provider="pagerduty", category="notification",
        side_effects="external", risk="low", params=PageParams, integration_type="pagerduty",
        plan=lambda p: http_plan("POST", "https://events.pagerduty.com/v2/enqueue", {
            "event_action": "trigger", "dedup_key": p.dedup_key,
            "payload": {"summary": p.summary, "severity": p.severity, "source": "siemless"}}))
async def oncall_page(ctx: ActionContext, p: PageParams) -> dict:
    """Trigger a PagerDuty incident; the dedup key defaults to the alert id so re-runs don't double-page."""
    cfg = await ctx.integration("pagerduty", p.integration)
    if not cfg.get("routing_key"):
        raise ActionError("pagerduty integration needs 'routing_key'")
    dedup = p.dedup_key or f"siemless-{ctx.alert.get('id', ctx.run_id)}"
    body = {"routing_key": cfg["routing_key"], "event_action": "trigger", "dedup_key": dedup,
            "payload": {"summary": p.summary, "severity": p.severity, "source": "siemless",
                        "custom_details": {"alert_id": ctx.alert.get("id"), "playbook": ctx.playbook_name,
                                           "run_id": ctx.run_id}}}
    async with ctx.http() as c:
        r = await c.post("https://events.pagerduty.com/v2/enqueue", json=body)
        await raise_for_status(r, "PagerDuty enqueue")
    return {"dedup_key": dedup, "status": r.json().get("status", "success")}


class EmailParams(ActionParams):
    to: Optional[str] = Field(None, max_length=320)
    subject: str = Field("SiemLess playbook notification", max_length=500)
    body: str = Field("", max_length=50000)


@action("notify.email", title="Send email", provider="smtp", category="notification", side_effects="external",
        risk="low", params=EmailParams,
        plan=lambda p: {"smtp_send": {"to": p.to or "<ALERT_EMAIL>", "subject": p.subject}})
async def notify_email(ctx: ActionContext, p: EmailParams) -> dict:
    from email.message import EmailMessage
    import smtplib
    import ssl

    from app.config import settings

    to = p.to or settings.ALERT_EMAIL
    if not settings.SMTP_HOST or not to:
        raise ActionError("SMTP is not configured (SMTP_HOST / ALERT_EMAIL)")
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = p.subject, settings.SMTP_USER or "siemless@localhost", to
    msg.set_content(p.body or p.subject)

    def _send():
        with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=20) as server:
            if settings.SMTP_TLS:
                server.starttls(context=ssl.create_default_context())
            if settings.SMTP_USER and settings.SMTP_PASS:
                server.login(settings.SMTP_USER, settings.SMTP_PASS)
            server.send_message(msg)

    await asyncio.to_thread(_send)
    return {"sent_to": to}


class WebhookParams(ActionParams):
    url: str = Field(..., pattern=r"^https?://", max_length=2000)
    payload: dict = Field(default_factory=dict)


@action("notify.webhook", title="POST to a webhook", provider="webhook", category="notification",
        side_effects="external", risk="low", params=WebhookParams,
        plan=lambda p: http_plan("POST", p.url, p.payload))
async def notify_webhook(ctx: ActionContext, p: WebhookParams) -> dict:
    payload = dict(p.payload)
    if ctx.alert.get("id"):
        payload.setdefault("alert_id", ctx.alert["id"])
        payload.setdefault("alert_title", ctx.alert.get("title"))
        payload.setdefault("alert_severity", ctx.alert.get("severity"))
    async with ctx.http() as c:
        r = await c.post(p.url, json=payload)
    if r.status_code >= 400:
        raise ActionError(f"webhook returned HTTP {r.status_code}")
    return {"status_code": r.status_code}
