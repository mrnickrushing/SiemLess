"""
Correlation engine: evaluates events against rules and creates Alerts.

Window / detector state lives in a pluggable backend
(app/services/detection/state_backends.py):

* CORRELATION_STATE_BACKEND=memory (default): in-process state. Correct for
  ONE API process only — with several workers or replicas each process sees
  only its share of the events and thresholds are under-counted.
* CORRELATION_STATE_BACKEND=redis: shared state in Redis, updated with atomic
  Lua scripts, so any number of workers/replicas count the same windows and a
  rule fires exactly once per window. Use this for workers > 1 or replicas > 1.

Rules themselves are reloaded from the database by every process at most
every 60 seconds, so rule edits reach all workers within a minute.
"""
import asyncio
import logging
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import or_, select, update
from sqlalchemy.orm.attributes import set_committed_value
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alert import Alert
from app.models.event import SecurityEvent
from app.models.rule import CorrelationRule, RuleSuppression
from app.services.detection.evaluator import (
    required_log_types,
    WindowCounter,  # noqa: F401  (re-exported for backwards compatibility)
    get_field,
    matches_condition,
    render_template,
    suppression_matches,
)
from app.services.detection.state_backends import make_backend
from app.services.risk_aggregation import risk_aggregation_service

logger = logging.getLogger(__name__)


_STATS_KEY = "siemless_rule_stats"


# An alert that keeps deduplicating keeps its first and most recent evidence, not every event
# id it ever matched (hit_count still counts every hit).
MAX_ALERT_EVENT_IDS = 500
_KEEP_FIRST_EVENT_IDS = 100


def merge_event_ids(existing, new) -> list:
    merged = list(existing or [])
    seen = set(merged)
    for eid in new or []:
        if eid not in seen:
            seen.add(eid)
            merged.append(eid)
    if len(merged) > MAX_ALERT_EVENT_IDS:
        keep_last = MAX_ALERT_EVENT_IDS - _KEEP_FIRST_EVENT_IDS
        merged = merged[:_KEEP_FIRST_EVENT_IDS] + merged[-keep_last:]
    return merged


def _stats(db: AsyncSession) -> dict:
    return db.info.setdefault(_STATS_KEY, {"rules": {}, "suppressions": {}, "alerts": {}})


def pop_rule_stats(db: AsyncSession) -> dict | None:
    """Take the rule/suppression counters accumulated on ``db`` (call after commit)."""
    stats = db.info.pop(_STATS_KEY, None)
    if stats and (stats["rules"] or stats["suppressions"] or stats.get("alerts")):
        return stats
    return None


async def flush_rule_stats(stats: dict, session_factory=None) -> None:
    """Apply counters in one short transaction, in id order so concurrent flushes cannot deadlock."""
    if session_factory is None:
        from app.database import AsyncSessionLocal as session_factory
    now_dt = datetime.now(timezone.utc)
    try:
        async with session_factory() as db:
            for rid in sorted(stats["rules"], key=str):
                c = stats["rules"][rid]
                values: dict = {}
                if c["triggered"]:
                    values.update(trigger_count=CorrelationRule.trigger_count + c["triggered"], last_triggered=now_dt)
                if c["suppressed"]:
                    values.update(suppressed_count=CorrelationRule.suppressed_count + c["suppressed"])
                if values:
                    await db.execute(update(CorrelationRule).where(CorrelationRule.id == rid).values(**values))
            for aid in sorted(stats.get("alerts", {}), key=str):
                pending = stats["alerts"][aid]
                alert = (await db.execute(
                    select(Alert).where(Alert.id == aid).with_for_update())).scalar_one_or_none()
                if alert is None:
                    continue
                alert.hit_count = (alert.hit_count or 1) + pending["hits"]
                alert.event_ids = merge_event_ids(alert.event_ids, pending["event_ids"])
                alert.risk_score = risk_aggregation_service.compute_alert_risk_score(alert)
            for sid in sorted(stats["suppressions"], key=str):
                await db.execute(update(RuleSuppression).where(RuleSuppression.id == sid).values(
                    hit_count=RuleSuppression.hit_count + stats["suppressions"][sid], last_hit_at=now_dt))
            await db.commit()
    except Exception as exc:
        logger.warning("Rule statistics update failed: %s", exc)


class CorrelationEngine:
    """Evaluates SecurityEvents against CorrelationRules and generates Alerts."""

    def __init__(self) -> None:
        self._rules: list[CorrelationRule] = []
        self._suppressions: list[RuleSuppression] = []
        self._rules_loaded_at: datetime | None = None
        # Rule index: log_type -> [(position, rule)], plus rules that apply to any log_type
        self._by_log_type: dict[str, list[tuple[int, CorrelationRule]]] = {}
        self._any_log_type: list[tuple[int, CorrelationRule]] = []
        # Sliding windows + stateful detector memory (memory or redis backend)
        self._backend = make_backend()
        self._cleanup_task: asyncio.Task | None = None

    @property
    def backend(self):
        return self._backend

    def use_backend(self, backend) -> None:
        """Swap the state backend (tests, or settings changed at runtime)."""
        self._backend = backend

    @property
    def _state(self):
        """The in-process DetectionState when using the memory backend."""
        return getattr(self._backend, "state", None)

    @property
    def _counters(self) -> dict:
        return self._backend.counters

    @property
    def rules(self) -> list[CorrelationRule]:
        return list(self._rules)

    def _index_rules(self) -> None:
        by_type: dict[str, list[tuple[int, CorrelationRule]]] = {}
        any_type: list[tuple[int, CorrelationRule]] = []
        for pos, rule in enumerate(self._rules):
            types = required_log_types(rule.condition)
            if types is None:
                any_type.append((pos, rule))
            else:
                for t in types:
                    by_type.setdefault(t, []).append((pos, rule))
        self._by_log_type, self._any_log_type = by_type, any_type

    def candidate_rules(self, event: Any) -> list[CorrelationRule]:
        """
        Rules that could match ``event``, in load order. Rules whose condition
        pins log_type to values the event doesn't have are skipped without
        evaluating them; everything else is still fully evaluated.
        """
        log_type = getattr(event, "log_type", None)
        indexed = self._by_log_type.get(str(log_type).lower(), []) if log_type is not None else []
        if not indexed:
            return [r for _, r in self._any_log_type]
        if not self._any_log_type:
            return [r for _, r in indexed]
        return [r for _, r in sorted(indexed + self._any_log_type, key=lambda pr: pr[0])]

    # -----------------------------------------------------------------------
    # Rule loading
    # -----------------------------------------------------------------------

    async def load_rules(self, db: AsyncSession) -> None:
        result = await db.execute(select(CorrelationRule).where(CorrelationRule.enabled == True))  # noqa: E712
        self._rules = list(result.scalars().all())
        self._index_rules()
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

    def invalidate(self) -> None:
        """
        Force a rule reload on the next event. Call after rolling back a
        session that may have loaded or touched the cached rules: rollback
        expires those ORM objects, and reading an expired attribute later
        would attempt a lazy load outside the async context.
        """
        self._rules_loaded_at = None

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

        for rule in self.candidate_rules(event):
            try:
                alert = await self._evaluate_rule(db, rule, event)
                if alert:
                    generated.append(alert)
            except Exception as exc:
                logger.error("Error evaluating rule %s: %s", rule.name, exc)
                from app.services import metrics
                metrics.CORRELATION_ERRORS.inc()

        return generated

    @staticmethod
    async def _record_trigger(db: AsyncSession, rule: CorrelationRule) -> None:
        """Count a trigger for :func:`flush_rule_stats`.

        Cached rule objects are shared by every concurrent request, so they are never attached to
        ``db``; and updating the rule row inside the ingest transaction would hold its lock for the
        whole batch, serialising (and deadlocking) concurrent batches that fire the same rules.
        """
        rs = _stats(db)["rules"].setdefault(rule.id, {"triggered": 0, "suppressed": 0})
        rs["triggered"] += 1
        set_committed_value(rule, "trigger_count", (rule.trigger_count or 0) + 1)
        set_committed_value(rule, "last_triggered", datetime.now(timezone.utc))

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
            stats = _stats(db)
            stats["suppressions"][suppression.id] = stats["suppressions"].get(suppression.id, 0) + 1
            rs = stats["rules"].setdefault(rule.id, {"triggered": 0, "suppressed": 0})
            rs["suppressed"] += 1
            set_committed_value(suppression, "hit_count", (suppression.hit_count or 0) + 1)
            set_committed_value(rule, "suppressed_count", (rule.suppressed_count or 0) + 1)
            return None

        now = event.timestamp.timestamp() if event.timestamp else datetime.now(timezone.utc).timestamp()

        # Counter update, threshold check and reset are one atomic step in the
        # backend (asyncio lock in memory, a Lua script in Redis), so neither
        # concurrent coroutines nor concurrent processes can double-fire.
        trigger = await self._backend.observe(rule, event, now, str(event.id))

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
            # The row update is deferred to flush_rule_stats (post-commit, id order): updating it
            # here would hold the alert's row lock for the whole batch and deadlock concurrent
            # batches that dedupe into the same alerts. The in-memory copy reflects the new hit so
            # notifications see it.
            pending = _stats(db)["alerts"].setdefault(existing_alert.id, {"hits": 0, "event_ids": []})
            pending["hits"] += 1
            pending["event_ids"].extend(event_ids)
            merged = merge_event_ids(existing_alert.event_ids, event_ids)
            set_committed_value(existing_alert, "hit_count", (existing_alert.hit_count or 1) + 1)
            set_committed_value(existing_alert, "event_ids", merged)
            set_committed_value(existing_alert, "risk_score",
                                risk_aggregation_service.compute_alert_risk_score(existing_alert))

            await self._record_trigger(db, rule)
            from app.services import metrics
            metrics.ALERTS_CREATED.labels(severity=rule.severity or "unknown", kind="dedup").inc()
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
        await self._record_trigger(db, rule)

        await db.flush()
        from app.services import push
        push.enqueue_alert(db, alert)  # new alerts only: a repeat hit does not ring again
        logger.info("Created alert '%s' from rule '%s'", title, rule.name)
        from app.services import metrics
        metrics.ALERTS_CREATED.labels(severity=rule.severity or "unknown", kind="new").inc()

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
        purged = await self._backend.purge(now)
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
