"""UEBA baseline computation service."""
import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import AsyncSessionLocal
from app.models.event import SecurityEvent
from app.models.ueba import UserBehaviorProfile

logger = logging.getLogger(__name__)


class BaselineService:

    async def compute_baseline(
        self, db: AsyncSession, username: str, tenant_id: Optional[str] = None
    ) -> UserBehaviorProfile:
        """
        Compute and persist the 30-day behavioral baseline for the specified user.
        
        Loads security events for the user from the last 30 days and updates (or creates) the user's
        UserBehaviorProfile with baseline_login_hours, baseline_source_ips, baseline_event_rate_per_hour,
        and baseline_computed_at. If no events exist, an empty profile is created and baseline_computed_at
        is still stamped.
        
        Parameters:
            db (AsyncSession): Database session used for queries and persistence.
            username (str): The username whose baseline should be computed.
        
        Returns:
            UserBehaviorProfile: The created or updated user profile containing the baseline fields.
        """
        since = datetime.now(timezone.utc) - timedelta(days=30)
        from app.services import tenancy
        tenant_id = tenant_id or tenancy.current() or tenancy.DEFAULT

        result = await db.execute(
            select(SecurityEvent).where(
                SecurityEvent.tenant_id == tenant_id,
                SecurityEvent.user == username,
                SecurityEvent.timestamp >= since,
            )
        )
        events = result.scalars().all()

        if not events:
            # Upsert empty profile
            profile = await self._get_or_create_profile(db, username, tenant_id)
            profile.baseline_computed_at = datetime.now(timezone.utc)
            await db.flush()
            return profile

        # Compute baseline hours
        login_hours = sorted(set(e.timestamp.hour for e in events if e.timestamp))

        # Compute baseline source IPs
        source_ips = list({e.source_ip for e in events if e.source_ip})

        # Compute average events per hour
        total_hours = 30 * 24
        avg_rate = len(events) / total_hours

        profile = await self._get_or_create_profile(db, username, tenant_id)
        profile.baseline_login_hours = login_hours
        profile.baseline_source_ips = source_ips
        profile.baseline_event_rate_per_hour = avg_rate
        profile.baseline_computed_at = datetime.now(timezone.utc)
        await db.flush()
        return profile

    async def _get_or_create_profile(
        self, db: AsyncSession, username: str, tenant_id: str
    ) -> UserBehaviorProfile:
        """
        Retrieve a UserBehaviorProfile for the given username or create one if none exists.
        
        If a profile does not exist, a new UserBehaviorProfile is instantiated with a generated UUID4 `id`, assigned the provided `username`, and added to the session before being returned.
        
        Returns:
            The existing or newly created UserBehaviorProfile instance.
        """
        result = await db.execute(
            select(UserBehaviorProfile).where(
                UserBehaviorProfile.username == username,
                UserBehaviorProfile.tenant_id == tenant_id,
            )
        )
        profile = result.scalar_one_or_none()
        if profile is None:
            import uuid
            profile = UserBehaviorProfile(
                id=str(uuid.uuid4()),
                tenant_id=tenant_id,
                username=username,
            )
            db.add(profile)
        return profile

    async def run_nightly_update(self, db: AsyncSession) -> int:
        """
        Recompute baseline profiles for users with events in the past 30 days.
        
        For each distinct, non-empty username that has a SecurityEvent timestamped within the last 30 days, attempts to recompute that user's baseline; per-user failures are logged and skipped. The database session is committed before returning.
        
        Returns:
            int: Number of distinct usernames processed.
        """
        since = datetime.now(timezone.utc) - timedelta(days=30)
        from app.services import tenancy
        requested_tenant = tenancy.current()
        tenant_filter = requested_tenant if requested_tenant not in (None, tenancy.ALL) else None
        distinct_users = await db.execute(
            select(SecurityEvent.tenant_id, SecurityEvent.user).where(
                SecurityEvent.timestamp >= since,
                SecurityEvent.user.isnot(None),
                *([SecurityEvent.tenant_id == tenant_filter] if tenant_filter else []),
            ).distinct()
        )
        identities = [(row[0], row[1]) for row in distinct_users if row[0] and row[1]]
        # End the discovery transaction before switching RLS tenant context.
        await db.commit()
        for tenant_id, username in identities:
            try:
                with tenancy.scope(tenant_id):
                    await self.compute_baseline(db, username, tenant_id)
                    await db.commit()
            except Exception as exc:
                await db.rollback()
                logger.warning("Baseline computation failed for tenant %s user %s: %s", tenant_id, username, exc)
        logger.info("Updated baselines for %d tenant users", len(identities))
        return len(identities)

    async def start_baseline_loop(self) -> None:
        """
        Start a non-blocking background loop that performs nightly baseline recomputations.
        
        This schedules a background task that repeatedly runs the service's nightly update routine (once every 24 hours) without blocking the caller.
        """
        asyncio.create_task(self._loop())

    async def _loop(self) -> None:
        """
        Continuously schedules and runs the nightly baseline update once every 24 hours.
        
        Runs an infinite loop that waits 24 hours between iterations, creates a new async database session for each run, invokes the nightly baseline recomputation, and logs any exceptions encountered without stopping the loop.
        """
        while True:
            await asyncio.sleep(86400)  # 24 hours
            try:
                async with AsyncSessionLocal() as db:
                    await self.run_nightly_update(db)
            except Exception as exc:
                logger.error("Nightly baseline update failed: %s", exc)


baseline_service = BaselineService()
