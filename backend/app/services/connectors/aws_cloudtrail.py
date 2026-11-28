"""AWS CloudTrail connector."""
import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.services.connectors.base import BaseConnector

logger = logging.getLogger(__name__)


class AWSCloudTrailConnector(BaseConnector):

    async def poll(self, db: AsyncSession, since: Optional[datetime] = None) -> int:
        """
        Fetches AWS CloudTrail events starting at `since` (or the last 10 minutes) and stores them in the event store.
        
        Parameters:
            db (AsyncSession): Async database session used to persist events.
            since (Optional[datetime]): Earliest event timestamp to query. If omitted, defaults to now minus ten minutes (UTC).
        
        Returns:
            int: Number of events successfully stored.
        """
        try:
            import boto3
        except ImportError:
            logger.warning("boto3 not installed — AWS CloudTrail connector disabled")
            return 0

        from app.services.event_store import store_event

        loop = asyncio.get_event_loop()
        client = boto3.client(
            "cloudtrail",
            region_name=self.config.get("region", "us-east-1"),
            aws_access_key_id=self.config.get("access_key"),
            aws_secret_access_key=self.config.get("secret_key"),
        )

        start_time = since or (datetime.now(timezone.utc) - timedelta(minutes=10))

        try:
            response = await loop.run_in_executor(
                None,
                lambda: client.lookup_events(
                    StartTime=start_time,
                    MaxResults=100,
                ),
            )
        except Exception as exc:
            logger.error("CloudTrail lookup_events failed: %s", exc)
            raise

        from app.services.parsers import LogParser

        parser = LogParser()
        events = response.get("Events", [])
        count = 0
        for evt in events:
            try:
                # Each lookup_events item carries the full record as a JSON
                # string in CloudTrailEvent; parse that so detections see the
                # same fields as CloudTrail log files and EventBridge.
                for parsed in parser.parse_records(evt, log_source="aws_cloudtrail"):
                    await store_event(db, parser.normalize(parsed), log_source="aws_cloudtrail")
                    count += 1
            except Exception as exc:
                logger.debug("CloudTrail event storage failed: %s", exc)

        return count
