"""Push notification settings of the native app session that calls (see app/services/push.py)."""
import asyncio
import logging
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import delete, select

from app.deps import require_human
from app.models.mobile_session import MobileSession
from app.models.push_device import PushDevice
from app.services import push, tenancy
from app.services.push import PushError, push_service

router = APIRouter(prefix="/push", tags=["push"], dependencies=[Depends(require_human)])
logger = logging.getLogger(__name__)
_RECEIPT_WAIT = 1.5  # seconds


class DeviceIn(BaseModel):
    token: str = Field(max_length=200, pattern=r"^([0-9a-fA-F]{64,200}|Expo(nent)?PushToken\[[A-Za-z0-9_-]{10,100}\])$")
    sandbox: bool = False
    min_severity: Literal["low", "medium", "high", "critical"] = "critical"
    approvals: bool = True
    show_details: bool = False


def _session():
    from app.database import AsyncSessionLocal
    return AsyncSessionLocal()


async def _live(db, request: Request, username: str) -> str:
    """The caller's app session. An access token outlives a revoked session by minutes, so check the session."""
    sid = getattr(request.state, "session_id", None)
    row = await db.get(MobileSession, sid) if sid else None
    if row is None or row.username != username or row.revoked_at or row.expires_at <= datetime.now(timezone.utc):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail="Sign in again in the app to manage its notifications.")
    return row.id


def _out(d: PushDevice | None) -> dict:
    return {"enabled": push.enabled(), "provider": push.provider(), "device": None if d is None else {
        "min_severity": d.min_severity, "approvals": d.approvals, "show_details": d.show_details}}


@router.get("", summary="Does this server send push notifications, and to this device?")
async def get_push(request: Request, username: str = Depends(require_human)) -> dict:
    with tenancy.scope(None):
        async with _session() as db:
            sid = await _live(db, request, username)
            return _out(await db.get(PushDevice, sid))


@router.put("/device", summary="Register this device, or change what it is notified about")
async def put_device(body: DeviceIn, request: Request, username: str = Depends(require_human)) -> dict:
    if not push.enabled():
        raise HTTPException(status_code=409, detail="This server is not set up for push notifications.")
    if push.token_provider(body.token) != push.provider():
        raise HTTPException(status_code=409, detail="Update the app to get notifications from this server.")
    with tenancy.scope(None):
        async with _session() as db:
            sid = await _live(db, request, username)
            token = body.token if push.token_provider(body.token) == "expo" else body.token.lower()
            # A phone belongs to whoever signed in on it last.
            await db.execute(delete(PushDevice).where(PushDevice.token == token, PushDevice.session_id != sid))
            device = (await db.execute(select(PushDevice).where(PushDevice.session_id == sid))).scalar_one_or_none()
            if device is None:
                device = PushDevice(session_id=sid)
                db.add(device)
            device.token, device.sandbox = token, body.sandbox
            device.min_severity, device.approvals = body.min_severity, body.approvals
            device.show_details = body.show_details
            await db.commit()
            return _out(device)


@router.delete("/device", status_code=status.HTTP_204_NO_CONTENT, summary="Stop notifying this device")
async def delete_device(request: Request, username: str = Depends(require_human)) -> None:
    with tenancy.scope(None):
        async with _session() as db:
            sid = await _live(db, request, username)
            await db.execute(delete(PushDevice).where(PushDevice.session_id == sid))
            await db.commit()


async def _receipt(tickets: dict) -> str:
    """Expo's error for a notification just sent, if it is known within a few seconds."""
    for _ in range(4 if tickets else 0):
        await asyncio.sleep(_RECEIPT_WAIT)
        try:
            found = await push_service.receipts(tickets)
        except PushError:
            return ""  # it was sent; only the check failed
        if found:
            return next(iter(found.values()))
    return ""


@router.post("/test", summary="Send a test notification to this device")
async def test_device(request: Request, username: str = Depends(require_human)) -> dict:
    if not push.enabled():
        raise HTTPException(status_code=409, detail="This server is not set up for push notifications.")
    with tenancy.scope(None):
        async with _session() as db:
            sid = await _live(db, request, username)
            device = await db.get(PushDevice, sid)
            if device is None:
                raise HTTPException(status_code=404, detail="Turn notifications on first.")
            if push.token_provider(device.token) != push.provider():
                raise HTTPException(status_code=409, detail="Turn notifications off and on again.")
            if push_service._burst(sid):
                raise HTTPException(status_code=429, detail="Too many notifications. Try again in a few minutes.")
            tickets: dict[str, str] = {}
            try:
                result = await push_service.send(device, "SiemLess", "Notifications are working.", {"type": "test"},
                                                 key="test", urgent=True, tickets=tickets)
                error = await _receipt(tickets)
                if error == "DeviceNotRegistered":
                    result = "gone"
                elif error:
                    raise PushError(error)
            except PushError as exc:
                logger.warning("Test notification failed: %s", exc)
                raise HTTPException(status_code=502, detail=f"{'Expo' if push.provider() == 'expo' else 'Apple'} did not accept the notification ({exc}).") from None
            except (ValueError, TypeError) as exc:  # an unusable signing key
                logger.error("APNs key is not usable: %s", type(exc).__name__)
                raise HTTPException(status_code=502, detail="The server's push key is not usable.") from None
            if result == "gone":
                await db.delete(device)
                await db.commit()
                raise HTTPException(status_code=410, detail="Apple no longer accepts this device. Turn notifications on again.")
    return {"detail": "Sent"}
