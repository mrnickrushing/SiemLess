"""Threat feed connector manager — manages polling schedule."""
import asyncio
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, update

from app.config import settings
from app.database import AsyncSessionLocal
from app.models.threat_feed import ThreatFeedConnector

from app.logsafe import log_safe

logger = logging.getLogger(__name__)


class FeedManager:
    _task: asyncio.Task | None = None

    async def start(self) -> None:
        """
        Start the background polling task that periodically pulls enabled threat feeds.
        
        Schedules the manager's polling loop as an asyncio Task and stores it on the instance.
        """
        self._task = asyncio.create_task(self._poll_loop())
        logger.info("Threat feed manager started")

    async def stop(self) -> None:
        """
        Stop the background polling task if it is currently running.
        
        If a polling task exists and has not completed, cancel it. This method does not wait for the task to finish or handle its cancellation outcome.
        """
        if self._task and not self._task.done():
            self._task.cancel()

    async def pull_now(self, feed_id: str) -> dict:
        """
        Trigger an immediate pull of the specified threat feed.
        
        Parameters:
        	feed_id (str): UUID or identifier of the ThreatFeedConnector to pull.
        
        Returns:
        	result (dict): Mapping with key `"indicators_added"` set to the number of indicators added.
        
        Raises:
        	ValueError: If no feed with the given `feed_id` exists.
        """
        async with AsyncSessionLocal() as db:
            row = await db.get(ThreatFeedConnector, feed_id)
            if row is None:
                raise ValueError(f"Feed {feed_id} not found")
            return await self.pull_feed(db, row)

    async def pull_feed(self, db, row: ThreatFeedConnector, now: datetime | None = None) -> dict:
        """Pull one feed, record the outcome on its row, then retro-hunt what it added."""
        now = now or datetime.now(timezone.utc)
        row_id, name = row.id, row.name
        try:
            connector = self._get_connector(row)
            count = await connector.pull(db, since=row.last_pulled_at)
        except Exception as exc:
            await db.rollback()
            error = str(exc)[:500]
            await db.execute(update(ThreatFeedConnector).where(ThreatFeedConnector.id == row_id)
                             .values(last_error=error))
            await db.commit()
            logger.warning("Feed %s pull failed: %s", log_safe(name, 120), log_safe(exc, 300))
            return {"indicators_added": 0, "error": error}
        row.last_pulled_at = now
        row.indicator_count = (row.indicator_count or 0) + count
        row.last_error = None
        await db.commit()
        out: dict = {"indicators_added": count}
        new = connector.new_indicators[: settings.RETROHUNT_MAX_INDICATORS]
        if new and settings.RETROHUNT_DAYS > 0:
            try:
                from app.services.retrohunt import retro_hunt
                hunt = await retro_hunt(db, new, days=settings.RETROHUNT_DAYS, now=now)
                out["retro_hunt"] = {k: hunt[k] for k in ("indicators_matched", "events_matched", "alert_ids")}
            except Exception as exc:
                await db.rollback()
                logger.warning("Retro-hunt after %s pull failed: %s", log_safe(name, 120), log_safe(exc, 300))
        return out

    async def _poll_loop(self) -> None:
        """Every hour, pull each enabled feed whose interval has elapsed (see pull_feed)."""
        while True:
            await asyncio.sleep(3600)  # Check every hour
            try:
                async with AsyncSessionLocal() as db:
                    result = await db.execute(
                        select(ThreatFeedConnector).where(
                            ThreatFeedConnector.enabled == True  # noqa: E712
                        )
                    )
                    due = [f.id for f in result.scalars().all()
                           if f.last_pulled_at is None
                           or datetime.now(timezone.utc) - f.last_pulled_at >= timedelta(hours=f.pull_interval_hours)]
                    for feed_id in due:
                        feed = await db.get(ThreatFeedConnector, feed_id)
                        if feed is not None:
                            await self.pull_feed(db, feed)
                    await db.commit()
            except Exception as exc:
                logger.error("Feed manager poll loop error: %s", exc)

    def _get_connector(self, row: ThreatFeedConnector):
        """
        Return a connector instance appropriate for the given threat feed record.
        
        Parameters:
            row (ThreatFeedConnector): Database model instance describing the feed (contains feed_type, url, api_key).
        
        Returns:
            connector: An instance of the feed-specific connector class corresponding to `row.feed_type`.
        
        Raises:
            ValueError: If `row.feed_type` is not a recognized connector type.
        """
        if row.feed_type == "misp":
            from app.services.feed_connectors.misp import MISPFeedConnector
            return MISPFeedConnector(row.url, row.api_key)
        elif row.feed_type == "opencti":
            from app.services.feed_connectors.opencti import OpenCTIFeedConnector
            return OpenCTIFeedConnector(row.url, row.api_key)
        elif row.feed_type == "taxii":
            from app.services.feed_connectors.taxii import TAXIIFeedConnector
            return TAXIIFeedConnector(row.url, row.api_key)
        else:
            raise ValueError(f"Unknown feed type: {row.feed_type}")


feed_manager = FeedManager()
