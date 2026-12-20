"""Azure Activity Log connector."""
import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.services.connectors.base import BaseConnector

logger = logging.getLogger(__name__)


LATE_ARRIVAL_WINDOW = timedelta(minutes=30)
SEEN_TTL_SECONDS = 6 * 3600
_AZURE_LEVEL_SEVERITY = {"critical": "critical", "error": "high", "warning": "medium"}


def activity_log_to_event(log) -> dict:
    """Map an azure-mgmt-monitor EventData to an event. Its fields are SDK model
    objects (LocalizableString, HttpRequestInfo), not dicts."""
    operation = getattr(log, "operation_name", None)
    http_request = getattr(log, "http_request", None)
    level = str(getattr(log, "level", "") or "").lower()
    return {
        "raw_log": str(log),
        "log_source": "azure_activity",
        "log_type": "azure",
        "category": "system",
        "severity": _AZURE_LEVEL_SEVERITY.get(level, "low"),
        "timestamp": getattr(log, "event_timestamp", None),
        "message": getattr(operation, "localized_value", None)
        or getattr(operation, "value", None)
        or "Azure activity",
        "user": getattr(log, "caller", None),
        "source_ip": getattr(http_request, "client_ip_address", None),
    }


class AzureActivityConnector(BaseConnector):

    async def poll(self, db: AsyncSession, since: Optional[datetime] = None) -> int:
        """
        Poll Azure Activity Logs and persist retrieved entries into the event store.
        
        When Azure SDK packages are not available, the connector is disabled and the method returns 0.
        Parameters:
            db (AsyncSession): Database session used to persist events into the application event store.
            since (Optional[datetime]): Earliest event timestamp to fetch; when omitted, defaults to 10 minutes before the current UTC time.
        
        Returns:
            int: Number of activity log entries successfully stored.
        
        Raises:
            Exception: Propagates exceptions raised while fetching activity logs from Azure.
        """
        try:
            from azure.identity import ClientSecretCredential
            from azure.mgmt.monitor import MonitorManagementClient
        except ImportError:
            logger.warning("azure packages not installed — Azure connector disabled")
            return 0

        from app.services.event_store import store_event

        credential = ClientSecretCredential(
            tenant_id=self.config.get("tenant_id", ""),
            client_id=self.config.get("client_id", ""),
            client_secret=self.config.get("client_secret", ""),
        )
        subscription_id = self.config.get("subscription_id", "")
        monitor_client = MonitorManagementClient(credential, subscription_id)

        from app.services.redis_client import redis_client

        # Azure publishes activity records 3-20 minutes late, so each poll looks back
        # past the last one and skips what it already stored (by eventDataId, in Redis).
        # shortcut: without Redis there is no dedupe, so no look-back and late records
        # can be missed; upgrade to a stored eventDataId column if that matters.
        dedupe = await redis_client.available()
        start_time = since or (datetime.now(timezone.utc) - timedelta(minutes=10))
        if dedupe:
            start_time -= LATE_ARRIVAL_WINDOW
        filter_str = (
            f"eventTimestamp ge '{start_time.isoformat()}'"
        )

        loop = asyncio.get_event_loop()
        count = 0
        try:
            activity_logs = await loop.run_in_executor(
                None,
                lambda: list(monitor_client.activity_logs.list(filter=filter_str)),
            )
            for log in activity_logs:
                seen_key = None
                event_id = getattr(log, "event_data_id", None)
                if dedupe and event_id:
                    seen_key = f"azure-activity-seen:{subscription_id}:{event_id}"
                    if await redis_client.get(seen_key):
                        continue
                try:
                    await store_event(db, activity_log_to_event(log))
                    count += 1
                    if seen_key:
                        await redis_client.set(seen_key, "1", ex=SEEN_TTL_SECONDS)
                except Exception as exc:
                    if dedupe:
                        # fail the poll so the checkpoint stays put; the retry skips
                        # what was already stored
                        raise
                    logger.warning("Azure event storage failed: %s", exc)
        except Exception as exc:
            logger.error("Azure activity log polling failed: %s", exc)
            raise

        return count
