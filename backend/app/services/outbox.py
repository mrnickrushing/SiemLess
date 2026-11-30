"""At-least-once delivery worker for database-committed side effects."""
import asyncio
import logging
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, or_, select

from app.database import AsyncSessionLocal
from app.models.alert import Alert
from app.models.outbox import OutboxMessage
from app.models.rule import CorrelationRule

logger = logging.getLogger(__name__)


class OutboxWorker:
    def __init__(self) -> None:
        self._task: asyncio.Task | None = None

    async def start(self) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._run(), name="siemless-outbox")

    async def stop(self) -> None:
        if self._task is not None and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self._task = None

    async def _claim_one(self) -> str | None:
        now = datetime.now(timezone.utc)
        async with AsyncSessionLocal() as db:
            row = (await db.execute(
                select(OutboxMessage)
                .where(
                    OutboxMessage.attempts < 12,
                    OutboxMessage.available_at <= now,
                    or_(
                        OutboxMessage.status == "pending",
                        (OutboxMessage.status == "processing") & (OutboxMessage.locked_until < now),
                    ),
                )
                .order_by(OutboxMessage.available_at, OutboxMessage.created_at)
                .with_for_update(skip_locked=True)
                .limit(1)
            )).scalar_one_or_none()
            if row is None:
                return None
            row.status = "processing"
            row.locked_until = now + timedelta(minutes=5)
            await db.commit()
            return row.id

    async def _deliver(self, row_id: str) -> None:
        async with AsyncSessionLocal() as db:
            row = await db.get(OutboxMessage, row_id)
            if row is None:
                return
            kind, payload = row.kind, dict(row.payload or {})
        if kind in ("alert_push", "action_push"):
            from app.services.push import push_service
            await push_service.deliver(kind, payload)
            return
        if kind == "push_receipts":
            from app.services.push import push_service
            await push_service.check_receipts(payload)
            return
        alert_id = payload.get("alert_id")
        if not alert_id:
            raise ValueError("Outbox payload is missing alert_id")
        try:
            alert_uuid = uuid.UUID(str(alert_id))
        except ValueError as exc:
            raise ValueError("Outbox payload contains an invalid alert_id") from exc

        async with AsyncSessionLocal() as db:
            alert = (await db.execute(select(Alert).where(Alert.id == alert_uuid))).scalar_one_or_none()
            if alert is None:
                return  # Alert was explicitly deleted; there is no work left.
            if kind == "alert_notification":
                from app.services.alerting import alert_service
                rule = (await db.execute(
                    select(CorrelationRule).where(CorrelationRule.id == alert.rule_id)
                )).scalar_one_or_none() if alert.rule_id else None
                delivered = payload.get("delivered")  # channels an earlier attempt reached
                await alert_service.send_alert(alert, rule, **({"skip": delivered} if delivered else {}))
            elif kind == "alert_playbook":
                from app.services.playbook_engine import playbook_engine
                await playbook_engine.evaluate_alert(db, alert)
            else:
                raise ValueError(f"Unsupported outbox message kind: {kind}")

    async def process_one(self) -> bool:
        row_id = await self._claim_one()
        if row_id is None:
            return False
        try:
            await self._deliver(row_id)
        except Exception as exc:
            logger.exception("Outbox delivery failed for %s", row_id)
            async with AsyncSessionLocal() as db:
                row = await db.get(OutboxMessage, row_id)
                if row is not None:
                    from app.services.metrics import OUTBOX_DELIVERIES
                    OUTBOX_DELIVERIES.labels(kind=row.kind, result="failed").inc()
                    row.attempts += 1
                    row.last_error = str(exc)[:4000]
                    delivered = getattr(exc, "delivered", None)
                    if delivered:
                        row.payload = {**(row.payload or {}), "delivered": list(delivered)}
                    row.status = "failed" if row.attempts >= 12 else "pending"
                    row.available_at = datetime.now(timezone.utc) + timedelta(
                        seconds=min(3600, 2 ** min(row.attempts, 11))
                    )
                    row.locked_until = None
                    await db.commit()
        else:
            async with AsyncSessionLocal() as db:
                row = await db.get(OutboxMessage, row_id)
                if row is not None:
                    from app.services.metrics import OUTBOX_DELIVERIES
                    OUTBOX_DELIVERIES.labels(kind=row.kind, result="delivered").inc()
                    row.status = "completed"
                    row.completed_at = datetime.now(timezone.utc)
                    row.locked_until = None
                    row.last_error = None
                    await db.commit()
        return True

    async def _run(self) -> None:
        last_prune = datetime.now(timezone.utc)
        while True:
            processed = False
            try:
                # Bound each burst so event ingestion and API queries retain pool capacity.
                for _ in range(20):
                    if not await self.process_one():
                        break
                    processed = True
            except Exception:
                logger.exception("Outbox polling cycle failed")
            if datetime.now(timezone.utc) - last_prune >= timedelta(hours=1):
                try:
                    async with AsyncSessionLocal() as db:
                        await db.execute(delete(OutboxMessage).where(
                            OutboxMessage.status == "completed",
                            OutboxMessage.completed_at < datetime.now(timezone.utc) - timedelta(days=30),
                        ))
                        await db.commit()
                except Exception:
                    logger.exception("Could not prune completed outbox rows")
                last_prune = datetime.now(timezone.utc)
            await asyncio.sleep(0.1 if processed else 2.0)


outbox_worker = OutboxWorker()
