"""
Scheduled searches: run a pipe query on an interval and either raise an alert
when a threshold condition holds (``mode=alert``) or email the result table
(``mode=report``). A threshold alert is deduplicated per search while it stays
open, the way correlation alerts are, so a noisy condition becomes one alert
with a hit count rather than an alert storm.
"""
from __future__ import annotations

import asyncio
import html
import logging
import re
import smtplib
import uuid
from datetime import datetime, timedelta, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.dashboard import ScheduledSearch

logger = logging.getLogger(__name__)

COMPARATORS = {"gt": lambda a, b: a > b, "gte": lambda a, b: a >= b, "lt": lambda a, b: a < b,
               "lte": lambda a, b: a <= b, "eq": lambda a, b: a == b}
LOOKBACK = re.compile(r"^-\d{1,4}[mhdw]$")
EMAIL = re.compile(r"^[^@\s<>]{1,64}@[^@\s<>]{1,255}$")


def with_lookback(query: str, lookback: str) -> str:
    """Put the search's lookback on the query's filter unless the author already set earliest=."""
    head, sep, tail = query.partition("|")
    if "earliest=" in head:
        return query
    return f"{head.strip()} earliest={lookback} {sep}{tail}".strip()


def condition_met(search: ScheduledSearch, rows: int) -> bool:
    return COMPARATORS[search.comparator](rows, search.threshold)


def result_html(search: ScheduledSearch, result: dict) -> tuple[str, str]:
    cols = result.get("columns") or []
    rows = (result.get("rows") or [])[:200]
    head = "".join(f"<th style='text-align:left;padding:4px 8px'>{html.escape(str(c))}</th>" for c in cols)
    body = "".join("<tr>" + "".join(f"<td style='padding:4px 8px'>{html.escape(str(r.get(c, '')))}</td>" for c in cols)
                   + "</tr>" for r in rows)
    text = "\n".join("\t".join(str(r.get(c, "")) for c in cols) for r in rows)
    page = (f"<h3>{html.escape(search.name)}</h3><p><code>{html.escape(search.query)}</code></p>"
            f"<table border='1' cellspacing='0'>{'<tr>' + head + '</tr>'}{body}</table>"
            f"<p>{len(result.get('rows') or [])} rows. Sent by SiemLess.</p>")
    return page, f"{search.name}\n{search.query}\n\n" + "\t".join(map(str, cols)) + "\n" + text


def _send_email(subject: str, html_body: str, text_body: str, to: list[str]) -> None:
    msg = MIMEMultipart("alternative")
    msg["Subject"], msg["From"], msg["To"] = subject, settings.SMTP_USER or "siemless@localhost", ", ".join(to)
    msg.attach(MIMEText(text_body, "plain"))
    msg.attach(MIMEText(html_body, "html"))
    with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=30) as server:
        if settings.SMTP_TLS:
            server.starttls()
        if settings.SMTP_USER and settings.SMTP_PASS:
            server.login(settings.SMTP_USER, settings.SMTP_PASS)
        server.sendmail(msg["From"], to, msg.as_string())


async def _raise_alert(db: AsyncSession, search: ScheduledSearch, result: dict) -> str:
    from app.models.alert import Alert

    rows = len(result.get("rows") or [])
    dedup = f"scheduled:{search.id}"
    existing = (await db.execute(select(Alert).where(Alert.dedup_key == dedup, Alert.status.in_(["open", "investigating"]))
                                 .order_by(Alert.created_at.desc()).limit(1))).scalars().first()
    if existing is not None:
        existing.hit_count = (existing.hit_count or 1) + 1
        existing.description = f"Scheduled search '{search.name}' matched again: {rows} rows."
        await db.commit()
        return str(existing.id)
    alert = Alert(id=uuid.uuid4(), title=f"Scheduled search: {search.name}", severity=search.severity, status="open",
                  description=f"Scheduled search '{search.name}' returned {rows} rows "
                              f"({search.comparator} {search.threshold}). Query: {search.query}",
                  mitre_technique=search.mitre_technique, hit_count=1, dedup_key=dedup, event_ids=[])
    db.add(alert)
    await db.flush()
    from app.services import push
    push.enqueue_alert(db, alert)
    await db.commit()
    return str(alert.id)


async def run_one(db: AsyncSession, search: ScheduledSearch, now: Optional[datetime] = None) -> dict:
    """Run a scheduled search as its own tenant: it only sees, and alerts in, that tenant."""
    from app.services import tenancy

    if not settings.MULTI_TENANT:
        return await _run_one(db, search, now)
    await db.commit()  # the next transaction starts under the search's tenant
    with tenancy.scope(search.tenant_id):
        try:
            return await _run_one(db, search, now)
        finally:
            await db.commit()


async def _run_one(db: AsyncSession, search: ScheduledSearch, now: Optional[datetime] = None) -> dict:
    from app.services.query.runner import execute

    now = now or datetime.now(timezone.utc)
    search.last_run_at = now
    try:
        result = await execute(db, with_lookback(search.query, search.lookback), max_rows=1000)
    except Exception as exc:
        search.last_error = str(exc)[:1000]
        await db.commit()
        return {"ok": False, "error": search.last_error}
    rows = len(result.get("rows") or [])
    search.last_result_rows, search.last_error = rows, None
    out: dict = {"ok": True, "rows": rows, "triggered": False}
    if search.mode == "alert" and condition_met(search, rows):
        search.last_triggered_at = now
        await db.commit()
        out.update(triggered=True, alert_id=await _raise_alert(db, search, result))
    elif search.mode == "report":
        await db.commit()
        to = [r for r in (search.recipients or []) if EMAIL.match(r)] or (
            [settings.ALERT_EMAIL] if settings.ALERT_EMAIL else [])
        if settings.SMTP_HOST and to:
            page, text = result_html(search, result)
            await asyncio.to_thread(_send_email, f"[SiemLess report] {search.name}", page, text, to)
            out.update(emailed=to)
        else:
            out.update(emailed=[], note="SMTP_HOST / recipients not configured")
    else:
        await db.commit()
    return out


async def run_due(db: AsyncSession, now: Optional[datetime] = None) -> int:
    now = now or datetime.now(timezone.utc)
    searches = (await db.execute(select(ScheduledSearch).where(ScheduledSearch.enabled == True))).scalars().all()  # noqa: E712
    ran = 0
    for s in searches:
        if s.last_run_at is None or now - s.last_run_at >= timedelta(minutes=s.interval_minutes):
            try:
                await run_one(db, s, now)
            except Exception as exc:
                logger.warning("Scheduled search %s failed: %s", s.id, exc)
            ran += 1
    return ran


async def scheduler_loop(interval_seconds: int = 60) -> None:
    from app.database import AsyncSessionLocal

    while True:
        await asyncio.sleep(interval_seconds)
        try:
            async with AsyncSessionLocal() as db:
                await run_due(db)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Scheduled search loop failed: %s", exc)
