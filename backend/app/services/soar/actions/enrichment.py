"""
Enrichment actions: read-only lookups against SiemLess's own data (and the
configured threat-intel feeds). These run even in dry-run mode, so a dry
run shows the real decisions the playbook would take.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal, Optional

from pydantic import Field

from app.services.soar.actions.base import ActionContext, ActionError, ActionParams, action


def _need_db(ctx: ActionContext) -> None:
    if ctx.db is None:
        raise ActionError("this action needs a database session")


class IndicatorParams(ActionParams):
    value: str = Field(..., min_length=1, max_length=2048)
    indicator_type: Optional[Literal["ip", "domain", "url", "hash", "email"]] = None


def _verdict(res: dict) -> str:
    if not res.get("found"):
        return "unknown"
    conf = res.get("confidence") or res.get("abuse_confidence_score") or 0
    try:
        conf = float(conf)
    except (TypeError, ValueError):
        conf = 0
    if conf >= 75 or str(res.get("severity", "")).lower() in ("high", "critical"):
        return "malicious"
    return "suspicious"


@action("ti.lookup", title="Threat-intel lookup", provider="internal", category="enrichment", side_effects="none",
        risk="low", params=IndicatorParams,
        plan=lambda p: {"lookup": f"local indicators + AbuseIPDB/VirusTotal (when keys are set) for {p.value}"})
async def ti_lookup(ctx: ActionContext, p: IndicatorParams) -> dict:
    """Local indicator database first, then AbuseIPDB / VirusTotal when API keys are configured (not in dry runs)."""
    _need_db(ctx)
    from app.services.threat_intel import _detect_indicator_type, threat_intel_service

    if ctx.dry_run:
        itype = p.indicator_type or _detect_indicator_type(p.value)
        res = await threat_intel_service._check_db(ctx.db, itype, p.value)
        res["external_lookup"] = "skipped (dry run)"
    else:
        res = await threat_intel_service.check_indicator(ctx.db, p.value, p.indicator_type)
    return {**res, "verdict": _verdict(res)}


class AssetParams(ActionParams):
    ip: Optional[str] = None
    hostname: Optional[str] = None


@action("asset.lookup", title="Asset and owner lookup", provider="internal", category="enrichment",
        side_effects="none", risk="low", params=AssetParams,
        plan=lambda p: {"lookup": f"asset inventory for {p.hostname or p.ip}"})
async def asset_lookup(ctx: ActionContext, p: AssetParams) -> dict:
    """Criticality, owner, OS and open vulnerability count from the asset inventory."""
    _need_db(ctx)
    from sqlalchemy import String, cast, select

    from app.models.asset import Asset

    if not (p.ip or p.hostname):
        raise ActionError("asset.lookup needs ip or hostname")
    q = select(Asset)
    if p.hostname:
        q = q.where(Asset.hostname == p.hostname)
    else:
        q = q.where(cast(Asset.ip_addresses, String).contains(f'"{p.ip}"'))
    asset = (await ctx.db.execute(q.limit(1))).scalars().first()
    if asset is None:
        return {"found": False, "criticality": "unknown", "owner": None}
    tags = asset.tags or {}
    return {
        "found": True, "id": asset.id, "hostname": asset.hostname, "ip_addresses": asset.ip_addresses,
        "criticality": asset.criticality, "os": asset.os_type, "asset_type": asset.asset_type,
        "owner": tags.get("owner") if isinstance(tags, dict) else None,
        "cve_count": asset.cve_count,
    }


class SigninHistoryParams(ActionParams):
    user: str = Field(..., min_length=1, max_length=320)
    days: int = Field(14, ge=1, le=90)
    # The alert's own events: left out so the baseline describes the user *before* this sign-in
    # (otherwise the triggering login's IP/country is always "known").
    exclude_event_ids: list[str] = Field(default_factory=list, max_length=500)


@action("user.signin_history", title="User sign-in history", provider="internal", category="enrichment",
        side_effects="none", risk="low", params=SigninHistoryParams,
        plan=lambda p: {"query": f"authentication events for {p.user} in the last {p.days} days"})
async def signin_history(ctx: ActionContext, p: SigninHistoryParams) -> dict:
    """Baseline for the user: usual countries / IPs and recent failures — answers 'is this normal for them?'."""
    _need_db(ctx)
    from sqlalchemy import select

    from app.models.event import SecurityEvent

    since = datetime.now(timezone.utc) - timedelta(days=p.days)
    excluded = []
    for raw in p.exclude_event_ids:
        try:
            excluded.append(uuid.UUID(str(raw)))
        except ValueError:
            continue
    query = (
        select(SecurityEvent.action, SecurityEvent.country, SecurityEvent.source_ip, SecurityEvent.log_type,
               SecurityEvent.timestamp)
        .where(SecurityEvent.user == p.user, SecurityEvent.category == "authentication",
               SecurityEvent.timestamp >= since)
    )
    if excluded:
        query = query.where(SecurityEvent.id.notin_(excluded))
    rows = (await ctx.db.execute(query.order_by(SecurityEvent.timestamp.desc()).limit(2000))).all()
    countries: dict[str, int] = {}
    ips: dict[str, int] = {}
    failures = successes = 0
    for action_, country, ip, _lt, _ts in rows:
        if action_ == "failed":
            failures += 1
        elif action_ == "success":
            successes += 1
            if country:
                countries[country] = countries.get(country, 0) + 1
            if ip:
                ips[ip] = ips.get(ip, 0) + 1
    return {
        "user": p.user, "days": p.days, "events": len(rows), "successes": successes, "failures": failures,
        "countries": sorted(countries, key=countries.get, reverse=True),
        "known_ips": sorted(ips, key=ips.get, reverse=True)[:20],
        "last_seen": rows[0][4].isoformat() if rows else None,
    }


class RelatedParams(ActionParams):
    hours: int = Field(24, ge=1, le=720)


@action("alert.related", title="Related alerts", provider="internal", category="enrichment", side_effects="none",
        risk="low", params=RelatedParams,
        plan=lambda p: {"query": f"alerts sharing an IP or user within {p.hours}h"})
async def related_alerts(ctx: ActionContext, p: RelatedParams) -> dict:
    _need_db(ctx)
    if ctx.alert_obj is None:
        return {"count": 0, "alerts": []}
    from app.services.alert_grouping import find_related_alerts

    related = await find_related_alerts(ctx.db, ctx.alert_obj, hours=p.hours)
    return {"count": len(related), "alerts": [
        {"id": str(a.id), "title": a.title, "severity": a.severity, "status": a.status,
         "mitre_technique": a.mitre_technique} for a in related]}


class EventQueryParams(ActionParams):
    user: Optional[str] = Field(None, max_length=320)
    source_ip: Optional[str] = Field(None, max_length=64)
    log_type: Optional[str] = Field(None, max_length=50)
    outcome: Optional[str] = Field(None, max_length=50, description="event action, e.g. success / failed")
    category: Optional[str] = Field(None, max_length=50)
    hours: int = Field(24, ge=1, le=720)
    limit: int = Field(200, ge=1, le=1000)


@action("events.query", title="Query events (pivot)", provider="internal", category="enrichment",
        side_effects="none", risk="low", params=EventQueryParams,
        plan=lambda p: {"query": p.model_dump(exclude_none=True)})
async def events_query(ctx: ActionContext, p: EventQueryParams) -> dict:
    """Pivot over stored events, e.g. 'successful sign-ins from the spraying IP in the last 24 hours'."""
    _need_db(ctx)
    from sqlalchemy import select

    from app.models.event import SecurityEvent

    if not any([p.user, p.source_ip, p.log_type, p.outcome, p.category]):
        raise ActionError("events.query needs at least one filter")
    since = datetime.now(timezone.utc) - timedelta(hours=p.hours)
    q = select(SecurityEvent.id, SecurityEvent.user, SecurityEvent.source_ip, SecurityEvent.timestamp,
               SecurityEvent.hostname).where(SecurityEvent.timestamp >= since)
    for col, val in ((SecurityEvent.user, p.user), (SecurityEvent.source_ip, p.source_ip),
                     (SecurityEvent.log_type, p.log_type), (SecurityEvent.action, p.outcome),
                     (SecurityEvent.category, p.category)):
        if val:
            q = q.where(col == val)
    rows = (await ctx.db.execute(q.order_by(SecurityEvent.timestamp.desc()).limit(p.limit))).all()
    return {"count": len(rows),
            "users": list(dict.fromkeys(r[1] for r in rows if r[1])),
            "hosts": list(dict.fromkeys(r[4] for r in rows if r[4])),
            "event_ids": [str(r[0]) for r in rows[:50]],
            "first_seen": rows[-1][3].isoformat() if rows else None,
            "last_seen": rows[0][3].isoformat() if rows else None}


class GeoParams(ActionParams):
    ip: str = Field(..., min_length=2, max_length=64)


@action("geoip.lookup", title="GeoIP / ASN lookup", provider="internal", category="enrichment",
        side_effects="none", risk="low", params=GeoParams,
        plan=lambda p: {"lookup": f"MaxMind GeoLite2 City/ASN for {p.ip} (falls back to event geo fields)"})
async def geoip_lookup(ctx: ActionContext, p: GeoParams) -> dict:
    """MaxMind GeoLite2 when GEOIP_DB_PATH is present, else the geo the log source already attached."""
    from app.config import settings

    out: dict = {"ip": p.ip, "source": None}
    try:
        import geoip2.database

        with geoip2.database.Reader(settings.GEOIP_DB_PATH) as reader:
            city = reader.city(p.ip)
            out.update(country=city.country.name, city=city.city.name, source="maxmind",
                       latitude=city.location.latitude, longitude=city.location.longitude)
        asn_path = str(settings.GEOIP_DB_PATH).replace("City", "ASN")
        try:
            with geoip2.database.Reader(asn_path) as reader:
                asn = reader.asn(p.ip)
                out.update(asn=asn.autonomous_system_number, as_org=asn.autonomous_system_organization)
        except Exception:
            pass
        return out
    except Exception:
        pass
    for ev in ctx.alert.get("events") or []:
        if ev.get("source_ip") == p.ip:
            pf = ev.get("parsed_fields") or {}
            out.update(country=ev.get("country"), city=pf.get("geo_city"),
                       latitude=pf.get("geo_lat"), longitude=pf.get("geo_lon"), source="log source")
            break
    return out
