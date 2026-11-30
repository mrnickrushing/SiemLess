"""
Push notifications to the iOS app, through Expo's push service or straight to Apple's APNs.

* Off unless EXPO_PUSH is on (Expo), or APNS_TEAM_ID, APNS_KEY_ID and APNS_PRIVATE_KEY are set (Apple). Nothing is
  queued while off. The two use different device tokens: a device registered for the other one is left alone until
  the app registers it again, which it does at its next launch.
* A device belongs to a native app session. Only devices whose session is unrevoked and unexpired, and whose
  account still exists and is active, are notified.
* Notifications pass through Apple (and Expo), so by default they say only that there is something to look at. The alert's
  title is included for devices that chose "show details".
* Delivery runs in the outbox worker: it retries, and a retry skips the devices that were already reached.
* Expo only says later whether Apple took a notification, so its receipts are read 15 minutes after sending.
"""
from __future__ import annotations

import asyncio
import base64
import logging
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Optional

import httpx
import jwt
from sqlalchemy import delete, or_, select

from app.config import settings
from app.models.alert import Alert
from app.models.mobile_session import MobileSession
from app.models.outbox import OutboxMessage
from app.models.push_device import PushDevice

logger = logging.getLogger(__name__)

SEVERITIES = ("low", "medium", "high", "critical")
STALE = timedelta(hours=1)        # after an outage, do not ring for old alerts
BURST, BURST_SECONDS = 20, 600    # at most this many notifications per device in this time
_TOKEN_SECONDS = 2400             # Apple wants provider tokens renewed every 20 to 60 minutes
_EXPO = "https://exp.host/--/api/v2/push/"
_RECEIPTS_AFTER = timedelta(minutes=15)
_ACTIONS = {"block_ip": "Block IP", "disable_user": "Disable user", "isolate_host": "Isolate host",
            "revoke_sessions": "Revoke sessions"}


class PushError(RuntimeError):
    """Some devices could not be reached; worth retrying."""

    def __init__(self, message: str, delivered=()) -> None:
        super().__init__(message)
        self.delivered = sorted(delivered)


def provider() -> Optional[str]:
    if settings.EXPO_PUSH:
        return "expo"
    return "apns" if settings.APNS_TEAM_ID and settings.APNS_KEY_ID and settings.APNS_PRIVATE_KEY else None


def enabled() -> bool:
    return provider() is not None


def token_provider(token: str) -> str:
    return "expo" if token.startswith("Expo") else "apns"


def enqueue_alert(db, alert: Alert) -> None:
    """Queue a notification with the transaction that creates the alert (flushed, so that it has an id)."""
    if enabled():
        db.add(OutboxMessage(kind="alert_push", payload={"alert_id": str(alert.id)}))


def enqueue_action(db, action) -> None:
    if enabled():
        db.add(OutboxMessage(kind="action_push", payload={"action_id": str(action.id)}))


def private_key() -> str:
    """The .p8 key however the environment carries it: PEM, PEM with escaped newlines, or base64 of either."""
    raw = (settings.APNS_PRIVATE_KEY or "").strip().strip('"').replace("\\n", "\n")
    if "-----BEGIN" in raw:
        return raw
    plain = "".join(raw.split())
    try:
        decoded = base64.b64decode(plain, validate=True)
    except ValueError:
        raise PushError("APNS_PRIVATE_KEY is not a .p8 key") from None
    if b"-----BEGIN" in decoded:
        return decoded.decode()
    return "-----BEGIN PRIVATE KEY-----\n" + plain + "\n-----END PRIVATE KEY-----\n"


def _expo_error(item: dict) -> str:
    details = item.get("details")
    return str(details.get("error") or "")[:60] if isinstance(details, dict) else ""


class PushService:
    def __init__(self) -> None:
        self._client: Optional[httpx.AsyncClient] = None
        self._token: tuple[float, str] = (0.0, "")
        self._recent: dict[str, deque] = defaultdict(deque)
        self._expo_slots = asyncio.Semaphore(6)  # Expo asks for few connections at a time

    def client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(http2=True, timeout=15)
        return self._client

    async def close(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()

    def _provider_token(self) -> str:
        made, token = self._token
        if not token or time.monotonic() - made > _TOKEN_SECONDS:
            token = jwt.encode({"iss": settings.APNS_TEAM_ID, "iat": int(time.time())}, private_key(),
                               algorithm="ES256", headers={"kid": settings.APNS_KEY_ID})
            self._token = (time.monotonic(), token)
        return token

    async def send(self, device: PushDevice, title: str, body: str, data: dict, *, key: str,
                   urgent: bool = False, tickets: Optional[dict] = None) -> str:
        """'sent', 'gone' (the device no longer accepts notifications), or PushError to retry.
        Through Expo, 'sent' means accepted for delivery: `tickets` collects {receipt id: session id} to check."""
        if token_provider(device.token) == "expo":
            return await self._send_expo(device, title, body, data, key, urgent, {} if tickets is None else tickets)
        host = "api.sandbox.push.apple.com" if device.sandbox else "api.push.apple.com"
        aps = {"alert": {"title": title, "body": body}, "sound": "default", "thread-id": data.get("type", "siemless")}
        headers = {"authorization": "bearer " + self._provider_token(), "apns-topic": settings.APNS_TOPIC,
                   "apns-push-type": "alert", "apns-priority": "10" if urgent else "5", "apns-collapse-id": key[:64],
                   "apns-expiration": str(int(time.time() + STALE.total_seconds()))}
        try:
            r = await self.client().post(f"https://{host}/3/device/{device.token}", json={"aps": aps, **data},
                                         headers=headers)
        except httpx.HTTPError as exc:
            raise PushError(f"APNs: {type(exc).__name__}") from None
        if r.status_code == 200:
            return "sent"
        try:
            reason = str(r.json().get("reason", ""))[:60]
        except ValueError:
            reason = ""
        if r.status_code == 410 or reason in ("BadDeviceToken", "DeviceTokenNotForTopic", "Unregistered"):
            return "gone"
        if r.status_code == 403:
            self._token = (0.0, "")  # expired or rejected: sign a new one next time
        raise PushError(f"APNs answered {r.status_code} {reason}".strip())

    async def _expo(self, path: str, body) -> dict:
        headers = {"accept": "application/json"}
        if settings.EXPO_ACCESS_TOKEN:
            headers["authorization"] = "Bearer " + settings.EXPO_ACCESS_TOKEN
        try:
            async with self._expo_slots:
                r = await self.client().post(_EXPO + path, json=body, headers=headers)
        except httpx.HTTPError as exc:
            raise PushError(f"Expo: {type(exc).__name__}") from None
        try:
            answer = r.json()
        except ValueError:
            answer = None
        if not isinstance(answer, dict):
            raise PushError(f"Expo answered {r.status_code}")
        errors = answer.get("errors")
        if r.status_code != 200 or errors:
            code = errors[0].get("code", "") if isinstance(errors, list) and errors and isinstance(errors[0], dict) else ""
            raise PushError(f"Expo answered {r.status_code} {str(code)[:60]}".strip())
        return answer

    async def _send_expo(self, device: PushDevice, title: str, body: str, data: dict, key: str, urgent: bool,
                         tickets: dict) -> str:
        answer = await self._expo("send", {
            "to": device.token, "title": title, "body": body, "data": data, "sound": "default",
            "priority": "high" if urgent else "normal", "ttl": int(STALE.total_seconds()), "collapseId": key[:64],
            "threadId": data.get("type", "siemless")})
        ticket = answer.get("data")
        if isinstance(ticket, list):
            ticket = ticket[0] if ticket else None
        if not isinstance(ticket, dict):
            raise PushError("Expo gave no answer for the notification")
        if ticket.get("status") == "ok":
            if ticket.get("id"):
                tickets[str(ticket["id"])] = device.session_id
            return "sent"
        reason = _expo_error(ticket)
        if reason == "DeviceNotRegistered":
            return "gone"
        raise PushError(f"Expo: {reason or 'the notification was refused'}")

    async def receipts(self, ids) -> dict[str, str]:
        """What became of the notifications that have a receipt: '' if Apple took it, or Expo's error."""
        data = (await self._expo("getReceipts", {"ids": list(ids)})).get("data")
        if not isinstance(data, dict):
            return {}
        return {i: "" if r.get("status") == "ok" else _expo_error(r) or "unknown"
                for i, r in data.items() if isinstance(r, dict)}

    async def check_receipts(self, payload: dict) -> None:
        from app.database import AsyncSessionLocal
        from app.services import tenancy

        tickets = payload.get("tickets") or {}
        if not tickets or provider() != "expo":
            return
        found = await self.receipts(tickets)
        failed = [e for e in found.values() if e and e != "DeviceNotRegistered"]
        if failed:
            logger.error("Push: Apple did not take %d of %d notification(s): %s", len(failed), len(tickets),
                         ", ".join(sorted(set(failed))))
        gone = [tickets[i] for i, e in found.items() if e == "DeviceNotRegistered" and i in tickets]
        if gone:
            # A device registered again since then has a newer token, which the receipt says nothing about.
            sent_at = datetime.fromisoformat(payload["sent_at"])
            with tenancy.scope(None):
                async with AsyncSessionLocal() as db:
                    await db.execute(delete(PushDevice).where(PushDevice.session_id.in_(gone),
                                                              PushDevice.updated_at <= sent_at))
                    await db.commit()

    def _burst(self, session_id: str) -> bool:
        now, recent = time.monotonic(), self._recent[session_id]
        while recent and now - recent[0] > BURST_SECONDS:
            recent.popleft()
        if len(recent) >= BURST:
            return True
        recent.append(now)
        return False

    async def _recipients(self, db, tenant_id: Optional[str]) -> list[tuple[PushDevice, MobileSession]]:
        from app.services.accounts import is_deactivated, session_still_valid

        query = select(PushDevice, MobileSession).join(MobileSession, MobileSession.id == PushDevice.session_id).where(
            MobileSession.revoked_at.is_(None), MobileSession.expires_at > datetime.now(timezone.utc))
        if settings.MULTI_TENANT:
            # A customer's alerts go to that customer and to the provider's staff, never to another customer.
            query = query.where(MobileSession.tenant_id.in_({tenant_id or settings.PROVIDER_TENANT,
                                                            settings.PROVIDER_TENANT}))
        out = []
        for device, session in (await db.execute(query)).all():
            if (token_provider(device.token) == provider() and not await is_deactivated(session.username, session.tenant_id)
                    and await session_still_valid(db, session.username, session.tenant_id)):
                out.append((device, session))
        return out

    async def _is_analyst(self, db, session: MobileSession) -> bool:
        from app.models.rbac import OrgUser
        if session.username == settings.ADMIN_USERNAME:
            return True
        query = select(OrgUser.role).where(OrgUser.username == session.username, OrgUser.deleted_at.is_(None))
        if session.tenant_id:
            query = query.where(OrgUser.org_id == session.tenant_id)
        roles = (await db.execute(query.limit(2))).scalars().all()
        return len(roles) == 1 and roles[0] in ("analyst", "admin")

    async def deliver(self, kind: str, payload: dict) -> None:
        from app.database import AsyncSessionLocal
        from app.models.agent import AgentAction
        from app.services import tenancy

        if not enabled():
            return
        reached = set(payload.get("delivered") or [])
        now = datetime.now(timezone.utc)
        with tenancy.scope(None):
            async with AsyncSessionLocal() as db:
                # Sessions ended elsewhere (password change, deactivation, expiry) leave no token behind.
                await db.execute(delete(PushDevice).where(PushDevice.session_id.in_(select(MobileSession.id).where(
                    or_(MobileSession.revoked_at.isnot(None), MobileSession.expires_at < now)))))
                await db.commit()
                if kind == "alert_push":
                    alert = await db.get(Alert, uuid.UUID(str(payload["alert_id"])))
                    if alert is None or alert.status in ("resolved", "false_positive") or now - alert.created_at > STALE:
                        return
                    level = SEVERITIES.index(alert.severity) if alert.severity in SEVERITIES else 0
                    people = [(d, s) for d, s in await self._recipients(db, alert.tenant_id)
                              if level >= SEVERITIES.index(d.min_severity)]
                    plain = (f"{alert.severity.capitalize()} alert", "Open SiemLess to see it.")
                    detailed = (plain[0], alert.title[:180])
                    data, key = {"type": "alert", "id": str(alert.id)}, f"alert-{alert.id}"
                    urgent = alert.severity in ("critical", "high")
                else:
                    action = await db.get(AgentAction, uuid.UUID(str(payload["action_id"])))
                    if action is None or action.status != "pending_approval" or (
                            action.expires_at and action.expires_at < now) or now - action.created_at > STALE:
                        return
                    tenant = None
                    if action.alert_id:
                        about = await db.get(Alert, uuid.UUID(action.alert_id))
                        tenant = about.tenant_id if about is not None else None
                    people = [(d, s) for d, s in await self._recipients(db, tenant)
                              if d.approvals and await self._is_analyst(db, s)]
                    plain = ("Approval needed", "A response action is waiting for your decision.")
                    detailed = (plain[0], f"{_ACTIONS.get(action.action, action.action)}: {action.target}"[:180])
                    data, key, urgent = {"type": "action", "id": str(action.id)}, f"action-{action.id}", True
                people = [(d, s) for d, s in people if d.session_id not in reached]
                if not people:
                    return
                allowed = [d for d, _ in people if not self._burst(d.session_id)]
                if len(allowed) < len(people):
                    logger.warning("Push: %d device(s) over the burst limit, skipped", len(people) - len(allowed))
                tickets: dict[str, str] = {}
                results = await asyncio.gather(
                    *(self.send(d, *(detailed if d.show_details else plain), data, key=key, urgent=urgent,
                                tickets=tickets) for d in allowed), return_exceptions=True)
                if tickets:
                    sent_at = datetime.now(timezone.utc)
                    db.add(OutboxMessage(kind="push_receipts", available_at=sent_at + _RECEIPTS_AFTER,
                                         payload={"tickets": tickets, "sent_at": sent_at.isoformat()}))
                    await db.commit()
                gone = [d.session_id for d, r in zip(allowed, results) if r == "gone"]
                if gone:
                    await db.execute(delete(PushDevice).where(PushDevice.session_id.in_(gone)))
                    await db.commit()
                failed = [r for r in results if isinstance(r, BaseException)]
                if failed:
                    reached.update(d.session_id for d, r in zip(allowed, results) if not isinstance(r, BaseException))
                    for d, r in zip(allowed, results):
                        if isinstance(r, BaseException) and self._recent[d.session_id]:
                            self._recent[d.session_id].pop()  # it did not ring, so it does not count
                    raise PushError(f"{len(failed)} of {len(allowed)} notifications failed: {failed[0]}", reached)


push_service = PushService()
