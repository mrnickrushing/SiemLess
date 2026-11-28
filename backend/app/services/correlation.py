"""
Correlation engine: evaluates events against rules and creates Alerts.
Uses an in-memory sliding-window counter for threshold-based rules.

IMPORTANT — Single-process assumption:
  WindowCounter state is held in a plain Python dict in this process.
  asyncio.Lock provides safe concurrency within a single event loop, but
  this does NOT work across multiple worker processes (e.g. gunicorn with
  workers > 1, or multiple uvicorn instances behind a load balancer).
  In a multi-process deployment the counters would be per-process and
  thresholds would never be reached correctly. For multi-process support,
  migrate _counters to a shared Redis backend (e.g. a sorted-set per
  window_key with ZADD + ZCOUNT + EXPIRE).
"""
import asyncio
import logging
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alert import Alert
from app.models.event import SecurityEvent
from app.models.rule import CorrelationRule, RuleSuppression
from app.services.detection.evaluator import (
    DetectionState,
    WindowCounter,  # noqa: F401  (re-exported for backwards compatibility)
    get_field,
    matches_condition,
    render_template,
    suppression_matches,
)
from app.services.risk_aggregation import risk_aggregation_service

logger = logging.getLogger(__name__)


class CorrelationEngine:
    """Evaluates SecurityEvents against CorrelationRules and generates Alerts."""

    def __init__(self) -> None:
        self._rules: list[CorrelationRule] = []
        self._suppressions: list[RuleSuppression] = []
        self._rules_loaded_at: datetime | None = None
        # Sliding windows + stateful detector memory, shared with the test harness.
        # NOTE: assumes single-process deployment (asyncio.Lock provides safe concurrency).
        self._state = DetectionState()
        self._lock = asyncio.Lock()
        self._cleanup_task: asyncio.Task | None = None

    @property
    def _counters(self) -> dict:
        return self._state.counters

    # -----------------------------------------------------------------------
    # Rule loading
    # -----------------------------------------------------------------------

    async def load_rules(self, db: AsyncSession) -> None:
        result = await db.execute(select(CorrelationRule).where(CorrelationRule.enabled == True))  # noqa: E712
        self._rules = list(result.scalars().all())
        try:
            now = datetime.now(timezone.utc)
            sup_result = await db.execute(
                select(RuleSuppression).where(
                    RuleSuppression.enabled == True,  # noqa: E712
                    or_(RuleSuppression.expires_at.is_(None), RuleSuppression.expires_at > now),
                )
            )
            self._suppressions = list(sup_result.scalars().all())
        except Exception as exc:  # table may not exist before migrations run
            logger.debug("Could not load suppressions: %s", exc)
            self._suppressions = []
        self._rules_loaded_at = datetime.now(timezone.utc)
        logger.info(
            "Loaded %d correlation rules and %d suppressions",
            len(self._rules), len(self._suppressions),
        )

    async def reload_rules_if_stale(self, db: AsyncSession, max_age_seconds: int = 60) -> None:
        if self._rules_loaded_at is None:
            await self.load_rules(db)
            return
        age = (datetime.now(timezone.utc) - self._rules_loaded_at).total_seconds()
        if age > max_age_seconds:
            await self.load_rules(db)

    # -----------------------------------------------------------------------
    # Main evaluation
    # -----------------------------------------------------------------------

    async def evaluate_event(self, db: AsyncSession, event: SecurityEvent) -> list[Alert]:
        await self.reload_rules_if_stale(db)
        generated: list[Alert] = []

        for rule in self._rules:
            try:
                alert = await self._evaluate_rule(db, rule, event)
                if alert:
                    generated.append(alert)
            except Exception as exc:
                logger.error("Error evaluating rule %s: %s", rule.name, exc)

        return generated

    def _suppressed_by(self, rule: CorrelationRule, event: Any) -> RuleSuppression | None:
        now = datetime.now(timezone.utc)
        for sup in self._suppressions:
            if sup.rule_id is not None and sup.rule_id != rule.id:
                continue
            if sup.expires_at is not None and sup.expires_at <= now:
                continue
            if suppression_matches(event, sup):
                return sup
        return None

    async def _evaluate_rule(
        self, db: AsyncSession, rule: CorrelationRule, event: SecurityEvent
    ) -> Alert | None:
        condition = rule.condition or {}
        if not matches_condition(event, condition):
            return None

        suppression = self._suppressed_by(rule, event)
        if suppression is not None:
            suppression.hit_count = (suppression.hit_count or 0) + 1
            suppression.last_hit_at = datetime.now(timezone.utc)
            rule.suppressed_count = (rule.suppressed_count or 0) + 1
            db.add(suppression)
            db.add(rule)
            return None

        now = event.timestamp.timestamp() if event.timestamp else datetime.now(timezone.utc).timestamp()

        # Counter update, threshold check and reset happen atomically under one
        # lock acquisition so concurrent coroutines cannot double-fire.
        async with self._lock:
            trigger = self._state.observe(rule, event, now, str(event.id))

        if trigger is None:
            return None

        return await self._create_alert(
            db, rule, event, trigger.count, trigger.event_ids, trigger.group_value, trigger.extra
        )

    # -----------------------------------------------------------------------
    # Condition matching (thin wrappers kept for callers and tests)
    # -----------------------------------------------------------------------

    def _matches_condition(self, event: SecurityEvent, condition: dict) -> bool:
        return matches_condition(event, condition)

    def _get_field(self, event: SecurityEvent, field: str) -> Any:
        return get_field(event, field)

    # -----------------------------------------------------------------------
    # Alert creation
    # -----------------------------------------------------------------------

    async def _create_alert(
        self,
        db: AsyncSession,
        rule: CorrelationRule,
        event: SecurityEvent,
        count: int,
        event_ids: list[str],
        group_value: str,
        extra: dict | None = None,
    ) -> Alert:
        """
        Create or update a correlation Alert for a rule-triggering event, using a deduplication key based on the rule and group.
        
        If an open (not `resolved` or `false_positive`) alert exists with the deduplication key `"{rule.id}:{group_value}"`, increment its `hit_count`, merge new `event_ids` (avoiding duplicates), recompute its `risk_score`, update rule trigger statistics, persist changes, and return the existing alert. If no such alert exists, create a new `Alert` populated from the rule and event, compute its `risk_score`, update rule trigger statistics, persist the new alert, and return it.
        
        Parameters:
            db (AsyncSession): Database session used to query and persist alerts and rule state.
            rule (CorrelationRule): The correlation rule that triggered.
            event (SecurityEvent): The event that caused the rule to trigger.
            count (int): Number of matching events in the rule's time window.
            event_ids (list[str]): IDs of events contributing to the threshold being met.
            group_value (str): The grouping value used for deduplication (e.g., source IP or "__all__").
        
        Returns:
            Alert: The existing deduplicated alert updated, or the newly created alert.
        """
        values = {
            "rule_name": rule.name,
            "count": count,
            "window": rule.time_window,
            "group": group_value,
            "user": event.user or "",
            "source_ip": event.source_ip or "",
            "hostname": event.hostname or "",
            **(extra or {}),
        }
        title = render_template(rule.alert_title_template, **values)[:500]
        description = render_template(rule.alert_description_template, **values)

        source_ips = [str(event.source_ip)] if event.source_ip else []
        affected_users = [str(event.user)] if event.user else []

        # Compute dedup key for this (rule, group) combination
        dedup_key = f"{rule.id}:{group_value}"

        # Check for existing non-resolved/non-fp alert with same dedup key
        existing_result = await db.execute(
            select(Alert).where(
                Alert.dedup_key == dedup_key,
                Alert.status.notin_(["resolved", "false_positive"]),
            ).limit(1)
        )
        existing_alert = existing_result.scalar_one_or_none()

        if existing_alert is not None:
            # Increment hit_count and recalculate risk_score
            existing_alert.hit_count = (existing_alert.hit_count or 1) + 1
            # Merge new event IDs
            existing_ids = list(existing_alert.event_ids or [])
            for eid in event_ids:
                if eid not in existing_ids:
                    existing_ids.append(eid)
            existing_alert.event_ids = existing_ids
            existing_alert.risk_score = risk_aggregation_service.compute_alert_risk_score(existing_alert)
            db.add(existing_alert)

            # Update rule statistics
            rule.last_triggered = datetime.now(timezone.utc)
            rule.trigger_count = (rule.trigger_count or 0) + 1
            db.add(rule)

            await db.flush()
            logger.info(
                "Deduped alert '%s' (hit_count=%d) from rule '%s'",
                existing_alert.title, existing_alert.hit_count, rule.name,
            )
            return existing_alert

        alert = Alert(
            id=uuid.uuid4(),
            title=title,
            description=description,
            severity=rule.severity,
            status="open",
            rule_id=rule.id,
            event_ids=event_ids,
            source_ips=source_ips,
            affected_users=affected_users,
            mitre_tactic=rule.mitre_tactic,
            mitre_technique=rule.mitre_technique,
            hit_count=1,
            dedup_key=dedup_key,
        )
        alert.risk_score = risk_aggregation_service.compute_alert_risk_score(alert)
        db.add(alert)

        # Update rule statistics
        rule.last_triggered = datetime.now(timezone.utc)
        rule.trigger_count = (rule.trigger_count or 0) + 1
        db.add(rule)

        await db.flush()
        logger.info("Created alert '%s' from rule '%s'", title, rule.name)

        return alert

    # -----------------------------------------------------------------------
    # Maintenance
    # -----------------------------------------------------------------------

    async def start_cleanup_task(self, interval_seconds: int = 60) -> None:
        async def _cleanup_loop():
            while True:
                await asyncio.sleep(interval_seconds)
                await self._purge_old_counters()

        self._cleanup_task = asyncio.create_task(_cleanup_loop())
        logger.info("Started correlation engine cleanup task (interval=%ds)", interval_seconds)

    async def _purge_old_counters(self) -> None:
        now = datetime.now(timezone.utc).timestamp()
        async with self._lock:
            purged = self._state.purge(now)
        if purged:
            logger.debug("Purged %d idle detection state entries", purged)

    def stop_cleanup_task(self) -> None:
        if self._cleanup_task and not self._cleanup_task.done():
            self._cleanup_task.cancel()


# ---------------------------------------------------------------------------
# Built-in rules (detection-as-code, loaded from backend/detections/rules)
# ---------------------------------------------------------------------------

async def seed_default_rules(db: AsyncSession, overwrite: bool = False) -> dict:
    """
    Sync the YAML detection library into the database.

    New rules are inserted. Existing built-in rules (matched by ``rule_uid``,
    then by name) are left alone unless ``overwrite`` is true, so analyst
    tuning in the UI survives restarts. Returns counts for logging.
    """
    from app.services.detection.library import load_library

    inserted = updated = 0
    for spec in load_library():
        kwargs = spec.to_rule_kwargs()
        result = await db.execute(
            select(CorrelationRule).where(
                or_(CorrelationRule.rule_uid == spec.id, CorrelationRule.name == spec.name)
            ).limit(1)
        )
        existing = result.scalar_one_or_none()
        if existing is None:
            db.add(CorrelationRule(id=uuid.uuid4(), **kwargs))
            inserted += 1
            logger.info("Seeded built-in rule: %s", spec.name)
            continue
        if existing.rule_uid is None:
            existing.rule_uid = spec.id
            existing.source = "builtin"
            if not existing.mitre_techniques:
                existing.mitre_techniques = kwargs["mitre_techniques"]
            db.add(existing)
        if overwrite and existing.source == "builtin":
            keep_enabled = existing.enabled
            for key, value in kwargs.items():
                setattr(existing, key, value)
            existing.enabled = keep_enabled
            db.add(existing)
            updated += 1
    await db.commit()
    logger.info("Detection library sync complete: %d inserted, %d updated", inserted, updated)
    return {"inserted": inserted, "updated": updated}


# Module-level singleton
correlation_engine = CorrelationEngine()
