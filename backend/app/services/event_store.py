"""
Shared event storage — normalises, enriches and persists security events,
then runs the correlation engine.

Every ingestion path (HTTP API, file upload, Kubernetes audit webhook, Kafka,
syslog, cloud connectors) goes through :func:`store_events`, so enrichment and
correlation are identical everywhere. ``store_event`` is a batch of one.

Batching (see docs/performance.md): for a batch of N events the database work
is a constant number of round trips instead of ~6 per event — one threat-intel
query, one watchlist query, one multi-row insert, one asset upsert and one
commit — while correlation still sees the events one by one, in order.
"""
import asyncio
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Iterable

from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import AsyncSessionLocal
from app.models.alert import Alert
from app.models.event import SecurityEvent
from app.models.rule import CorrelationRule
from app.models.watchlist import WatchlistEntry
from app.services.alerting import alert_service
from app.services.correlation import correlation_engine
from app.services.threat_intel import threat_intel_service

logger = logging.getLogger(__name__)

# Upper bound on events per transaction; larger inputs are split.
MAX_BATCH = 500

# Strong references to fire-and-forget tasks so they are not garbage
# collected mid-flight (asyncio only keeps weak references).
_background: set[asyncio.Task] = set()


def _spawn(coro) -> None:
    task = asyncio.create_task(coro)
    _background.add(task)
    task.add_done_callback(_background.discard)


def _watchlist_candidates(event_dict: dict) -> list[tuple[str, str]]:
    out = []
    if event_dict.get("source_ip"):
        out.append(("ip", event_dict["source_ip"]))
    if event_dict.get("user"):
        out.append(("user", event_dict["user"]))
    return out


def _apply_watchlist(event_dict: dict, matches: list[WatchlistEntry]) -> None:
    if not matches:
        return
    existing_tags: list[str] = list(event_dict.get("tags") or [])
    new_tags = {"watchlist-match"}
    for m in matches:
        new_tags.add(f"watchlist:{m.entry_type}:{m.value}")
        for t in (m.tags or []):
            new_tags.add(t)
    event_dict["tags"] = existing_tags + sorted(t for t in new_tags if t not in existing_tags)


async def _enrich_from_watchlist_many(db: AsyncSession, event_dicts: list[dict]) -> list[dict]:
    """
    Tag events whose source IP or user is on a watchlist: adds ``watchlist-match``,
    ``watchlist:<type>:<value>`` and the entry's own tags. One query per batch.
    Errors are logged and leave the events unchanged.
    """
    try:
        pairs = list(dict.fromkeys(p for e in event_dicts for p in _watchlist_candidates(e)))
        if not pairs:
            return event_dicts
        result = await db.execute(
            select(WatchlistEntry).where(or_(*(
                and_(WatchlistEntry.entry_type == t, WatchlistEntry.value == v) for t, v in pairs
            )))
        )
        by_key: dict[tuple[str, str], list[WatchlistEntry]] = {}
        for entry in result.scalars():
            by_key.setdefault((entry.entry_type, entry.value), []).append(entry)
        for event_dict in event_dicts:
            matches = [m for key in _watchlist_candidates(event_dict) for m in by_key.get(key, [])]
            _apply_watchlist(event_dict, matches)
    except Exception as exc:
        logger.debug("Watchlist enrichment error: %s", exc)
    return event_dicts


async def _enrich_from_watchlist(db: AsyncSession, event_dict: dict) -> dict:
    """Single-event wrapper kept for callers and tests."""
    await _enrich_from_watchlist_many(db, [event_dict])
    return event_dict


async def _safe_send_alert(alert, rule) -> None:
    """Send an alert notification; log instead of failing the background task."""
    try:
        await alert_service.send_alert(alert, rule)
    except Exception as exc:
        logger.error("Background alert dispatch failed for alert %s: %s", alert.id, exc)


async def _run_playbooks(alert_id: str) -> None:
    """Evaluate playbooks for a committed alert in a fresh session."""
    try:
        from app.services.playbook_engine import playbook_engine

        async with AsyncSessionLocal() as db:
            alert = (await db.execute(select(Alert).where(Alert.id == alert_id))).scalar_one_or_none()
            if alert:
                await playbook_engine.evaluate_alert(db, alert)
    except Exception as exc:
        logger.error("Playbook evaluation failed for alert %s: %s", alert_id, exc)


def _to_dict(event_data: Any) -> dict:
    if hasattr(event_data, "model_dump"):
        return event_data.model_dump()
    return dict(event_data)


def _build_event(event_dict: dict, log_source: str, now: datetime) -> SecurityEvent:
    ts = event_dict.get("timestamp")
    if ts is None:
        ts = now
    elif isinstance(ts, str):
        try:
            ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except Exception:
            ts = now

    event = SecurityEvent(
        id=uuid.uuid4(),
        timestamp=ts,
        received_at=now,
        source_ip=event_dict.get("source_ip"),
        destination_ip=event_dict.get("destination_ip"),
        source_port=event_dict.get("source_port"),
        destination_port=event_dict.get("destination_port"),
        hostname=event_dict.get("hostname"),
        log_source=event_dict.get("log_source") or log_source,
        log_type=event_dict.get("log_type", "generic"),
        severity=event_dict.get("severity", "low"),
        category=event_dict.get("category", "system"),
        message=event_dict.get("message"),
        raw_log=event_dict.get("raw_log"),
        parsed_fields=event_dict.get("parsed_fields"),
        tags=event_dict.get("tags"),
        country=event_dict.get("country"),
        user=event_dict.get("user"),
        process=event_dict.get("process"),
        action=event_dict.get("action"),
    )
    try:
        from app.services.risk_aggregation import risk_aggregation_service
        event.risk_score = risk_aggregation_service.compute_event_risk_score(event)
    except Exception as exc:
        logger.debug("Risk score computation failed: %s", exc)
    try:
        from app.services.normalizer import normalize_to_ecs
        event.normalized_fields = normalize_to_ecs(event_dict, event.parsed_fields or {})
    except Exception as exc:
        logger.debug("ECS normalization failed: %s", exc)
    return event


async def _store_chunk(db: AsyncSession, items: list, log_source: str) -> list[SecurityEvent]:
    import time as _time

    from app.config import settings as _settings

    _started = _time.perf_counter()
    now = datetime.now(timezone.utc)
    dicts = [_to_dict(item) for item in items]
    dicts = await threat_intel_service.enrich_events(db, dicts)
    dicts = await _enrich_from_watchlist_many(db, dicts)

    events = [_build_event(d, log_source, now) for d in dicts]
    db.add_all(events)
    await db.flush()

    # Correlation sees events one at a time, in arrival order.
    triggered: list[Alert] = []
    for event in events:
        try:
            triggered.extend(await correlation_engine.evaluate_event(db, event))
        except Exception as exc:
            logger.warning("Correlation error for event %s: %s", event.id, exc)

    # Asset inventory last: its row writes are held until commit, so doing it
    # just before the commit keeps that window short.
    if getattr(_settings, "ASSET_DISCOVERY_ENABLED", True):
        try:
            from app.services.asset_discovery import asset_discovery_service
            await asset_discovery_service.upsert_many(db, events)
        except Exception as exc:
            logger.debug("Asset discovery failed: %s", exc)

    await db.commit()

    if _settings.CLICKHOUSE_URL:
        try:
            from app.services.clickhouse import sink as _ch_sink
            _ch_sink.enqueue(events)
        except Exception as exc:
            logger.warning("ClickHouse enqueue failed: %s", exc)

    # Rule hit counters are applied in their own short transaction (see flush_rule_stats).
    from app.services.correlation import flush_rule_stats, pop_rule_stats
    stats = pop_rule_stats(db)
    if stats:
        _spawn(flush_rule_stats(stats, AsyncSessionLocal))

    # Post-commit work runs in its own sessions and must see committed rows.
    if getattr(_settings, "UEBA_ENABLED", False):
        try:
            from app.services.anomaly_detector import anomaly_detector

            async def _run_ueba(ev: SecurityEvent) -> None:
                async with AsyncSessionLocal() as _db:
                    await anomaly_detector.evaluate_event(_db, ev)

            for event in events:
                _spawn(_run_ueba(event))
        except Exception as exc:
            logger.debug("UEBA task creation failed: %s", exc)

    # One notification per trigger, as in the per-event path (a deduplicated
    # alert that re-fires is notified again with its new hit count).
    rules = {r.id: r for r in correlation_engine.rules}
    for alert in triggered:
        rule = rules.get(alert.rule_id)
        if rule is None and alert.rule_id is not None:
            rule = (await db.execute(
                select(CorrelationRule).where(CorrelationRule.id == alert.rule_id))).scalar_one_or_none()
        _spawn(_safe_send_alert(alert, rule))
        _spawn(_run_playbooks(str(alert.id)))

    from app.services import metrics
    metrics.observe_batch(events, _started)
    return events


async def store_events(
    db: AsyncSession,
    items: Iterable[Any],
    log_source: str = "api",
) -> list[SecurityEvent]:
    """
    Enrich, persist and correlate a batch of events (Pydantic models or dicts).

    Commits once per chunk of ``MAX_BATCH`` events. Raises if a chunk fails;
    use :func:`store_events_resilient` when one bad event must not drop the
    rest of the batch.
    """
    items = list(items)
    stored: list[SecurityEvent] = []
    for i in range(0, len(items), MAX_BATCH):
        stored.extend(await _store_chunk(db, items[i:i + MAX_BATCH], log_source))
    return stored


async def store_events_resilient(
    db: AsyncSession,
    items: Iterable[Any],
    log_source: str = "api",
) -> tuple[list[SecurityEvent], int]:
    """
    Like :func:`store_events`, but if a chunk fails it is rolled back and
    retried one event at a time, so only the offending events are lost.
    Returns ``(stored_events, error_count)``.
    """
    items = list(items)
    stored: list[SecurityEvent] = []
    errors = 0
    for i in range(0, len(items), MAX_BATCH):
        chunk = items[i:i + MAX_BATCH]
        try:
            stored.extend(await _store_chunk(db, chunk, log_source))
            continue
        except Exception as exc:
            logger.warning("Batch of %d events failed (%s); retrying one by one", len(chunk), exc)
            await db.rollback()
            correlation_engine.invalidate()
        for item in chunk:
            try:
                stored.extend(await _store_chunk(db, [item], log_source))
            except Exception as exc:
                logger.warning("Failed to store event: %s", exc)
                await db.rollback()
                correlation_engine.invalidate()
                errors += 1
    if errors:
        from app.services import metrics
        metrics.INGEST_ERRORS.inc(errors)
    return stored, errors


async def store_event(
    db: AsyncSession,
    event_data,
    log_source: str = "api",
) -> SecurityEvent:
    """
    Enrich, persist and correlate one event, then commit. Alert notifications
    and playbooks are dispatched after the commit so their sessions can see
    the new rows. Accepts a Pydantic model or a dict.
    """
    return (await store_events(db, [event_data], log_source))[0]
