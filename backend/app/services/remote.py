"""
Remote control: the server's part, which is to pass things on.

It is not trusted with more. An agent does only what its own config lists, and only with an approval it can check
itself: a proof from a phone that shares a secret with that agent, or a session with a computer whose key the agent
knows. None of those secrets and keys ever comes here, and what a session carries is encrypted between its two ends.
So this module cannot make an approval. It can ask, refuse, write down and stop.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import secrets
import time
import uuid
from datetime import timedelta
from typing import Optional

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.endpoint import Endpoint, EndpointCommand
from app.models.remote import RemoteUse
from app.services.network_probe import _raise, host_name, now_utc

ACTION_TTL = timedelta(minutes=5)      # as long as the agent accepts an approval
ACTION_LOST = timedelta(minutes=15)
CODE_TTL = timedelta(minutes=5)
SESSION_LOST = timedelta(minutes=70)
KEEP = timedelta(days=365)
OPEN = ("waiting", "sent", "running")
SESSIONS_AT_ONCE = 4                   # per tenant
CHUNK = 64 * 1024
ROOM = 4 * CHUNK
WAIT_S = 20.0
SILENT_S = 90.0
LIMIT_S = 65 * 60


def enabled() -> bool:
    """Off unless it was switched on, and never in the demo."""
    return bool(settings.REMOTE_CONTROL) and not settings.DEMO_MODE


# ---------------------------------------------------------------------------
# what agents offer
# ---------------------------------------------------------------------------

def _names(v, n: int = 30, size: int = 100) -> list[str]:
    return [x for x in v if isinstance(x, str) and 0 < len(x) <= size and x.isprintable()][:n] if isinstance(v, list) else []


def offers(ep: Endpoint) -> Optional[dict]:
    """What the agent says can be asked of it. Only for showing: the agent decides."""
    r = (ep.capabilities or {}).get("remote")
    if not isinstance(r, dict):
        return None
    return {"services": _names(r.get("services")), "commands": _names(r.get("commands"), size=32), "reboot": r.get("reboot") is True,
            "terminal": r.get("terminal") is True, "tunnels": _names(r.get("tunnels"), size=60), "phones": _names(r.get("phones"), 8, 32),
            "computers": _names(r.get("computers"), 8, 32)}


def offered(o: Optional[dict], kind: str, target: str, approver: str) -> bool:
    if o is None or approver not in o["phones"]:
        return False
    return target in o["services"] if kind == "restart" else target in o["commands"] if kind == "run" else o["reboot"] and target == ""


# ---------------------------------------------------------------------------
# the relay: bytes of a session between its two ends, in memory only
# ---------------------------------------------------------------------------

class Gone(Exception):
    pass


class Pipe:
    """One direction. Positions make a repeated request harmless."""

    def __init__(self) -> None:
        self.data, self.base, self.closed, self.changed = bytearray(), 0, False, asyncio.Condition()

    async def send(self, at: int, chunk: bytes) -> bool:
        async with self.changed:
            if not await self._until(lambda: self.closed or at < self.base + len(self.data) or len(self.data) < ROOM):
                return False
            if self.closed:
                raise Gone
            end = self.base + len(self.data)
            if at != end:
                if at + len(chunk) <= end:
                    return True          # it had arrived already
                raise ValueError("not where this left off")
            self.data += chunk
            self.changed.notify_all()
            return True

    async def recv(self, after: int) -> bytes:
        async with self.changed:
            if not self.base <= after <= self.base + len(self.data):
                raise ValueError("not where this left off")
            if after > self.base:        # so the rest has arrived
                del self.data[:after - self.base]
                self.base = after
                self.changed.notify_all()
            await self._until(lambda: self.closed or len(self.data) > 0)
            if not self.data and self.closed:
                raise Gone
            if self.base != after:       # another request of the same side went on meanwhile
                raise ValueError("not where this left off")
            return bytes(self.data[:CHUNK])

    async def close(self) -> None:
        async with self.changed:
            self.closed = True
            self.changed.notify_all()

    async def _until(self, done) -> bool:
        try:
            await asyncio.wait_for(self.changed.wait_for(done), WAIT_S)
        except asyncio.TimeoutError:
            return False
        return True


class Relay:
    def __init__(self, use_id: str, endpoint_id: str, tenant: str, code: str) -> None:
        self.id, self.endpoint_id, self.tenant = use_id, endpoint_id, tenant
        self.code = hashlib.sha256(code.encode()).digest()
        self.made, self.joined, self.ended = time.monotonic(), False, False
        self.seen = {"computer": self.made, "agent": self.made}
        self.to = {"computer": Pipe(), "agent": Pipe()}
        self.bytes = 0
        self.lock = asyncio.Lock()

    def over(self) -> bool:
        now = time.monotonic()
        if not self.joined:
            return now - self.made > CODE_TTL.total_seconds()
        return now - self.made > LIMIT_S + CODE_TTL.total_seconds() or min(self.seen.values()) < now - SILENT_S

    async def send(self, side: str, at: int, chunk: bytes) -> bool:
        self.seen[side] = time.monotonic()
        ok = await self.to["agent" if side == "computer" else "computer"].send(at, chunk)
        self.bytes += len(chunk) if ok else 0
        self.seen[side] = time.monotonic()
        return ok

    async def recv(self, side: str, after: int) -> bytes:
        self.seen[side] = time.monotonic()
        try:
            return await self.to[side].recv(after)
        finally:
            self.seen[side] = time.monotonic()

    async def end(self) -> None:
        self.ended = True
        for p in self.to.values():
            await p.close()


RELAYS: dict[str, Relay] = {}


def relay_for(use_id: str, *, endpoint_id: Optional[str] = None, code: Optional[str] = None) -> Optional[Relay]:
    """The relay, for somebody who may use it."""
    r = RELAYS.get(use_id)
    if r is None:
        return None
    if endpoint_id is not None:
        return r if r.joined and r.endpoint_id == endpoint_id else None
    return r if code and hmac.compare_digest(hashlib.sha256(code.encode()).digest(), r.code) else None


# ---------------------------------------------------------------------------
# uses
# ---------------------------------------------------------------------------

def _command(ep_id: str, tenant: str, kind: str, params: dict, by: str, reason: str) -> EndpointCommand:
    return EndpointCommand(id=str(uuid.uuid4()), tenant_id=tenant, endpoint_id=ep_id, kind=kind, params=params, status="pending",
                           requested_by=by[:255], reason=reason)


async def ask(db: AsyncSession, ep: Endpoint, item: dict, by: str, reason: str, batch: str) -> RemoteUse:
    """Pass an approval on to the agent it is for."""
    cmd = _command(ep.id, ep.tenant_id, "remote_action", {k: item[k] for k in ("approver", "action", "target", "at", "proof")}, by, reason)
    use = RemoteUse(id=str(uuid.uuid4()), tenant_id=ep.tenant_id, endpoint_id=ep.id, command_id=cmd.id, batch_id=batch, kind=item["action"],
                    target=item["target"], approver=item["approver"], status="sent", requested_by=by[:255], reason=reason,
                    created_at=now_utc())
    db.add_all([cmd, use])
    return use


async def open_session(db: AsyncSession, ep: Endpoint, by: str, reason: str) -> tuple[RemoteUse, str]:
    await tidy(db)
    if sum(r.tenant == ep.tenant_id for r in RELAYS.values()) >= SESSIONS_AT_ONCE:
        raise ValueError("There are too many sessions at once. Stop one first.")
    use = RemoteUse(id=str(uuid.uuid4()), tenant_id=ep.tenant_id, endpoint_id=ep.id, batch_id=str(uuid.uuid4()), kind="session",
                    status="waiting", requested_by=by[:255], reason=reason, created_at=now_utc())
    code = secrets.token_urlsafe(32)
    db.add(use)
    await db.commit()
    RELAYS[use.id] = Relay(use.id, ep.id, ep.tenant_id, code)
    return use, f"{use.id}.{code}"


async def join(db: AsyncSession, r: Relay) -> bool:
    """The computer is there, so now the agent is called."""
    async with r.lock:
        if r.joined:
            return not r.ended
        if r.ended or r.over() or not enabled():
            return False
        use = await db.get(RemoteUse, r.id, with_for_update=True)
        ep = await db.get(Endpoint, r.endpoint_id)
        if use is None or use.status != "waiting" or ep is None or ep.revoked:
            return False
        cmd = _command(ep.id, ep.tenant_id, "remote_open", {"session_id": r.id}, use.requested_by, use.reason)
        db.add(cmd)
        use.status, use.command_id = "sent", cmd.id
        host = host_name(ep.hostname) or "a computer"
        await _raise(db, ep.tenant_id, f"remote-session:{use.id}", f"Remote session on {host}",
                     f"Asked for by {use.requested_by[:80]}. Reason: {use.reason[:200]} If you did not expect this, stop it in Network, Remote, "
                     "and change the password of that account.", "medium", [])
        await db.commit()
        r.made = r.seen["agent"] = r.seen["computer"] = time.monotonic()
        r.joined = True
        return True


async def began(r: Relay, db: AsyncSession) -> None:
    await db.execute(update(RemoteUse).where(RemoteUse.id == r.id, RemoteUse.status == "sent").values(status="running", began_at=now_utc()))
    await db.commit()


async def finished(db: AsyncSession, c: EndpointCommand, ok: bool, output: str, details: dict) -> None:
    """The agent's own account of what it did. c.result was stored already."""
    use = (await db.execute(select(RemoteUse).where(RemoteUse.command_id == c.id).with_for_update())).scalars().first()
    if use is None or use.ended_at is not None:
        return
    refused = not ok and details.get("refused") is True
    if use.status != "stopped":
        use.status = "refused" if refused else "done" if ok else "failed"
    use.ended_at = now_utc()
    if use.kind == "session":
        use.approver = str(details.get("approver") or "")[:32] or None
        use.target = " ".join(str(details.get(k) or "") for k in ("kind", "target")).strip()[:100]
        use.result = {"output": output[:500]}
        await _end(use)
    else:
        use.result = {"output": output[-16000:]}
    if refused:
        ep = await db.get(Endpoint, use.endpoint_id)
        host = host_name(ep.hostname) if ep else ""
        await _raise(db, use.tenant_id, f"remote-refused:{use.endpoint_id}", f"{host or 'A computer'} refused remote control",
                     f"It was asked to: {use.kind} {use.target}. Asked for by {use.requested_by[:80]}. The approval was not valid, too old, used "
                     "before, or for something its config does not allow. If nobody was trying this, the account or the server may be misused.",
                     "high", [])
    await db.commit()


async def _end(use: RemoteUse) -> None:
    r = RELAYS.pop(use.id, None)
    if r is not None:
        use.transferred = r.bytes // 1024
        await r.end()


async def stop(db: AsyncSession, use: RemoteUse, by: str) -> None:
    """End a session, or take back what the agent has not fetched yet."""
    if use.status not in OPEN:
        return
    taken = None
    if use.command_id:
        taken = (await db.execute(update(EndpointCommand).where(EndpointCommand.id == use.command_id, EndpointCommand.status == "pending")
                                  .values(status="expired", finished_at=now_utc(), params={}).returning(EndpointCommand.id))).scalar()
    if use.kind != "session" and taken is None:
        raise ValueError("The computer is already carrying it out.")
    use.status, use.stopped_by = "stopped", by[:255]
    if use.kind != "session" or taken or use.command_id is None:
        use.ended_at = now_utc()
    await _end(use)
    await db.commit()


async def tidy(db: AsyncSession) -> None:
    """End what is over. Relays live in memory, so after a restart of the server their sessions are over, too."""
    for r in [r for r in RELAYS.values() if r.over()]:
        use = await db.get(RemoteUse, r.id)
        if use is not None and use.ended_at is None:
            if use.status in OPEN:
                use.status = "done" if r.joined else "expired"
            use.ended_at = now_utc()
            await _end(use)
        RELAYS.pop(r.id, None)
        await r.end()
    now = now_utc()
    for kind, age in ((RemoteUse.kind == "session", SESSION_LOST), (RemoteUse.kind != "session", ACTION_LOST)):
        lost = (await db.execute(select(RemoteUse).where(kind, RemoteUse.ended_at.is_(None), RemoteUse.created_at < now - age))).scalars().all()
        for use in lost:
            if use.status in OPEN:
                use.status = "expired"
            use.ended_at = now
            await _end(use)
    await db.execute(update(EndpointCommand).where(EndpointCommand.kind == "remote_action", EndpointCommand.status == "pending",
                                                   EndpointCommand.created_at < now - ACTION_TTL)
                     .values(status="expired", finished_at=now, params={}))
    await db.commit()


async def clean_up(db: AsyncSession) -> None:
    await db.execute(delete(RemoteUse).where(RemoteUse.created_at < now_utc() - KEEP))
    await db.commit()


def use_dict(u: RemoteUse, host: str) -> dict:
    return {"id": u.id, "endpoint_id": u.endpoint_id, "host": host, "batch_id": u.batch_id, "kind": u.kind, "target": u.target,
            "approver": u.approver, "status": u.status, "requested_by": u.requested_by, "reason": u.reason,
            "created_at": u.created_at.isoformat(), "began_at": u.began_at.isoformat() if u.began_at else None,
            "ended_at": u.ended_at.isoformat() if u.ended_at else None, "stopped_by": u.stopped_by, "transferred_kb": u.transferred,
            "output": (u.result or {}).get("output", "")}
