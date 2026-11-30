"""
Retro-hunt: look for new indicators in events already stored.

Live enrichment only sees events as they arrive, so an IoC published today
says nothing about the beacon that ran last week. Every feed pull (TAXII,
MISP, OpenCTI) retro-hunts the indicators it added over the last
``RETROHUNT_DAYS`` days, and analysts can run one on demand. Each indicator
with hits raises (or updates) one alert, deduplicated per indicator.

* IPs match ``source_ip`` / ``destination_ip`` (indexed columns).
* Domains, URLs, e-mail addresses and hashes match a whole JSON string value
  anywhere in the event's parsed fields (case-insensitive), so ``evil.example``
  matches ``{"query": "evil.example"}`` but not ``notevil.example``.
"""
from __future__ import annotations

import hashlib
import json
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import Text, cast, func, or_, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alert import Alert
from app.models.event import SecurityEvent
from app.models.threat_intel import ThreatIndicator

logger = logging.getLogger(__name__)

IP_CHUNK = 500
TEXT_CHUNK = 50
MAX_EVENTS_PER_QUERY = 5000
EVENT_IDS_PER_ALERT = 50


def dedup_key(indicator_type: str, value: str) -> str:
    return "retrohunt:" + hashlib.sha256(f"{indicator_type}:{value}".encode()).hexdigest()[:40]


async def retro_hunt(db: AsyncSession, pairs: list[tuple[str, str]], *, days: int = 30,
                     now: Optional[datetime] = None, raise_alerts: bool = True) -> dict:
    now = now or datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    pairs = list(dict.fromkeys(pairs))
    hits: dict[tuple[str, str, str], list] = {}

    ips = [v for t, v in pairs if t == "ip"]
    for start in range(0, len(ips), IP_CHUNK):
        chunk = ips[start:start + IP_CHUNK]
        rows = (await db.execute(
            select(SecurityEvent.id, SecurityEvent.timestamp, SecurityEvent.hostname, SecurityEvent.source_ip,
                   SecurityEvent.destination_ip, SecurityEvent.user, SecurityEvent.tenant_id)
            .where(SecurityEvent.timestamp >= since, SecurityEvent.timestamp <= now,
                   or_(SecurityEvent.source_ip.in_(chunk), SecurityEvent.destination_ip.in_(chunk)))
            .order_by(SecurityEvent.timestamp.desc()).limit(MAX_EVENTS_PER_QUERY))).all()
        wanted = set(chunk)
        for row in rows:
            for ip in {row.source_ip, row.destination_ip} & wanted:
                hits.setdefault((row.tenant_id, "ip", ip), []).append(row)

    others = [(t, v) for t, v in pairs if t != "ip"]
    blob = func.lower(cast(SecurityEvent.parsed_fields, Text))
    for start in range(0, len(others), TEXT_CHUNK):
        chunk = others[start:start + TEXT_CHUNK]
        needles = {key: json.dumps(key[1].lower()) for key in chunk}
        rows = (await db.execute(
            select(SecurityEvent.id, SecurityEvent.timestamp, SecurityEvent.hostname, SecurityEvent.source_ip,
                   SecurityEvent.destination_ip, SecurityEvent.user, SecurityEvent.parsed_fields,
                   SecurityEvent.tenant_id)
            .where(SecurityEvent.timestamp >= since, SecurityEvent.timestamp <= now,
                   or_(*[blob.contains(n, autoescape=True) for n in needles.values()]))
            .order_by(SecurityEvent.timestamp.desc()).limit(MAX_EVENTS_PER_QUERY))).all()
        for row in rows:
            text = json.dumps(row.parsed_fields or {}).lower()
            for key, needle in needles.items():
                if needle in text:
                    hits.setdefault((row.tenant_id, *key), []).append(row)

    indicators = {}
    if hits:
        keys = list({(t, v) for _, t, v in hits})
        for start in range(0, len(keys), 500):
            for ind in (await db.execute(select(ThreatIndicator).where(
                    tuple_(ThreatIndicator.indicator_type, ThreatIndicator.value).in_(keys[start:start + 500])))).scalars():
                indicators[(ind.indicator_type, ind.value)] = ind

    matches, alert_ids = [], []
    # Hits are kept per tenant: each customer gets its own alert for its own events.
    for (tenant, itype, value), rows in sorted(hits.items(), key=lambda kv: -len(kv[1])):
        rows.sort(key=lambda r: r.timestamp)
        hosts = sorted({r.hostname for r in rows if r.hostname})[:20]
        users = sorted({r.user for r in rows if r.user})[:20]
        src = sorted({r.source_ip for r in rows if r.source_ip})[:20]
        match = {"tenant_id": tenant, "indicator_type": itype, "value": value, "events": len(rows),
                 "first_seen": rows[0].timestamp.isoformat(), "last_seen": rows[-1].timestamp.isoformat(),
                 "hosts": hosts, "users": users, "event_ids": [str(r.id) for r in rows[-EVENT_IDS_PER_ALERT:]]}
        ind = indicators.get((itype, value))
        if raise_alerts:
            alert_ids.append(await _alert(db, ind, itype, value, match, src, days, tenant))
        matches.append(match)
    if raise_alerts and matches:
        await db.commit()
    logger.info("Retro-hunt: %d indicators checked, %d matched", len(pairs), len(matches))
    return {"days": days, "indicators_checked": len(pairs), "indicators_matched": len(matches),
            "events_matched": sum(m["events"] for m in matches), "alert_ids": alert_ids, "matches": matches[:200]}


async def _alert(db: AsyncSession, ind: Optional[ThreatIndicator], itype: str, value: str, match: dict,
                 src: list[str], days: int, tenant: str) -> str:
    key = dedup_key(itype, value)
    source = ind.source if ind else "threat intel"
    desc = (f"Indicator {itype} {value} from {source} appears in {match['events']} stored event(s) between "
            f"{match['first_seen']} and {match['last_seen']} (retro-hunt over {days} days). "
            f"Hosts: {', '.join(match['hosts']) or 'n/a'}.")
    if ind is not None and ind.description:
        desc += f" Intel: {ind.description[:500]}"
    existing = (await db.execute(select(Alert).where(Alert.dedup_key == key, Alert.tenant_id == tenant,
                                                     Alert.status.in_(["open", "investigating"]))
                                 .order_by(Alert.created_at.desc()).limit(1))).scalars().first()
    if existing is not None:
        merged = list(dict.fromkeys((existing.event_ids or []) + match["event_ids"]))[-EVENT_IDS_PER_ALERT:]
        existing.event_ids, existing.description = merged, desc
        existing.hit_count = max(existing.hit_count or 1, match["events"])
        return str(existing.id)
    alert = Alert(id=uuid.uuid4(), title=f"Retro-hunt: known-bad {itype} {value[:200]} seen in history",
                  description=desc, severity=(ind.severity if ind else "medium"), status="open",
                  event_ids=match["event_ids"], source_ips=src, affected_users=match["users"],
                  mitre_tactic="command-and-control" if itype in ("ip", "domain", "url") else None,
                  hit_count=match["events"], dedup_key=key, tenant_id=tenant)
    db.add(alert)
    await db.flush()
    from app.services import push
    push.enqueue_alert(db, alert)
    return str(alert.id)
