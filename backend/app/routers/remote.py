"""Remote control. See app/services/remote.py for why this can pass approvals on but not make them."""
from __future__ import annotations

import uuid
from typing import Annotated, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

import app.database as database
from app.database import get_db
from app.deps import get_principal
from app.models.endpoint import Endpoint
from app.models.remote import RemoteUse
from app.services import remote, tenancy
from app.services.network_probe import host_name
from app.services.rbac import rbac_service
from app.services.scopes import Principal

router = APIRouter(prefix="/remote", tags=["remote"])
relay_router = APIRouter(tags=["remote"])


async def _person(principal: Principal, db: AsyncSession, role: str) -> str:
    """Somebody who signed in: no API token, no AI agent, no demo."""
    if not principal.is_human or principal.token_id is not None:
        raise HTTPException(status_code=403, detail="This needs a person who is signed in")
    if not await rbac_service.has_role(db, principal.username, role):
        raise HTTPException(status_code=403, detail=f"{role} role required")
    return principal.username


async def analyst(principal: Principal = Depends(get_principal), db: AsyncSession = Depends(get_db)) -> str:
    return await _person(principal, db, "analyst")


async def admin(principal: Principal = Depends(get_principal), db: AsyncSession = Depends(get_db)) -> str:
    if not remote.enabled():
        raise HTTPException(status_code=403, detail="Remote control is switched off on this server")
    return await _person(principal, db, "admin")


def _ep(ep: Endpoint) -> dict:
    from app.routers.endpoints import online
    return {"id": ep.id, "hostname": host_name(ep.hostname), "os": ep.os, "online": online(ep), "offers": remote.offers(ep)}


@router.get("", summary="Computers that allow remote control, and what was done")
async def overview(endpoint_id: Optional[str] = Query(None, max_length=36), db: AsyncSession = Depends(get_db),
                   user: str = Depends(analyst)) -> dict:
    eps = (await db.execute(select(Endpoint).where(Endpoint.revoked == False).order_by(Endpoint.hostname))).scalars().all()  # noqa: E712
    names = {e.id: host_name(e.hostname) for e in eps}
    q = select(RemoteUse).order_by(RemoteUse.created_at.desc()).limit(50)
    if endpoint_id:
        q = q.where(RemoteUse.endpoint_id == endpoint_id)
    uses = (await db.execute(q)).scalars().all()
    return {"enabled": remote.enabled(), "may_use": remote.enabled() and await rbac_service.has_role(db, user, "admin"),
            "computers": [_ep(e) for e in eps if remote.offers(e) is not None and endpoint_id in (None, e.id)],
            "uses": [remote.use_dict(u, names.get(u.endpoint_id, "")) for u in uses]}


class Reasoned(BaseModel):
    reason: str = Field(..., min_length=3, max_length=500)

    @field_validator("reason")
    @classmethod
    def one_line(cls, v: str) -> str:
        v = " ".join(v.split())
        if len(v) < 3 or not v.isprintable():
            raise ValueError("say why")
        return v


class Item(BaseModel):
    endpoint_id: str = Field(..., pattern=r"^[0-9a-f-]{36}$")
    approver: str = Field(..., pattern=r"^[a-z0-9][a-z0-9-]{0,31}$")
    action: Literal["restart", "reboot", "run"]
    target: str = Field("", pattern=r"^[A-Za-z0-9_.@-]{0,100}$")
    at: int = Field(..., ge=0, lt=2 ** 53)
    proof: str = Field(..., pattern=r"^[0-9a-f]{64}$")


class ActionsIn(Reasoned):
    items: list[Item] = Field(..., min_length=1, max_length=20)


@router.post("/actions", summary="Pass approved actions on to agents, which check the approvals themselves")
async def actions(body: ActionsIn, db: AsyncSession = Depends(get_db), user: str = Depends(admin)) -> dict:
    if len({i.endpoint_id for i in body.items}) != len(body.items):
        raise HTTPException(status_code=422, detail="One action for each computer at a time")
    batch = str(uuid.uuid4())
    eps = {}
    for i in body.items:  # all or nothing
        ep = await db.get(Endpoint, i.endpoint_id)
        if ep is None or ep.revoked:
            raise HTTPException(status_code=404, detail="Computer not found")
        if not remote.offered(remote.offers(ep), i.action, i.target, i.approver):
            raise HTTPException(status_code=409, detail=f"{host_name(ep.hostname)} does not allow that")
        eps[i.endpoint_id] = ep
    uses = [await remote.ask(db, eps[i.endpoint_id], i.model_dump(), user, body.reason, batch) for i in body.items]
    await db.commit()
    return {"batch_id": batch, "uses": [remote.use_dict(u, host_name(eps[u.endpoint_id].hostname)) for u in uses]}


class SessionIn(Reasoned):
    endpoint_id: str = Field(..., pattern=r"^[0-9a-f-]{36}$")


@router.post("/sessions", summary="Make a code with which a computer can open a terminal or a tunnel")
async def session(body: SessionIn, db: AsyncSession = Depends(get_db), user: str = Depends(admin)) -> dict:
    ep = await db.get(Endpoint, body.endpoint_id)
    if ep is None or ep.revoked:
        raise HTTPException(status_code=404, detail="Computer not found")
    o = remote.offers(ep)
    if o is None or not o["computers"] or not (o["terminal"] or o["tunnels"]):
        raise HTTPException(status_code=409, detail=f"{host_name(ep.hostname)} does not allow that")
    try:
        use, code = await remote.open_session(db, ep, user, body.reason)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    return {"id": use.id, "code": code, "minutes": int(remote.CODE_TTL.total_seconds() // 60)}


@router.post("/uses/{use_id}/stop", summary="End a session, or take back what has not begun")
async def stop(use_id: str, db: AsyncSession = Depends(get_db), user: str = Depends(analyst)) -> dict:
    use = (await db.execute(select(RemoteUse).where(RemoteUse.id == use_id).with_for_update())).scalars().first()
    if use is None:
        raise HTTPException(status_code=404, detail="Not found")
    try:
        await remote.stop(db, use, user)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    return {"status": use.status}


# ---------------------------------------------------------------------------
# the relay. No database is held while waiting.
# ---------------------------------------------------------------------------

async def _chunk(request: Request) -> bytes:
    b = bytearray()
    async for part in request.stream():
        b += part
        if len(b) > remote.CHUNK:
            raise HTTPException(status_code=413, detail="too much at once")
    if not b:
        raise HTTPException(status_code=422, detail="nothing")
    return bytes(b)


async def _pass(r: remote.Relay, side: str, what: str, pos: int, request: Request) -> Response:
    try:
        if what == "send":
            return Response(status_code=200 if await r.send(side, pos, await _chunk(request)) else 204)
        data = await r.recv(side, pos)
        return Response(content=data, media_type="application/octet-stream") if data else Response(status_code=204)
    except remote.Gone:
        raise HTTPException(status_code=410, detail="The session is over") from None
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None


Pos = Annotated[int, Query(ge=0, lt=2 ** 53)]


async def _agent(use_id: str, principal: Principal) -> remote.Relay:
    if principal.scope != "endpoint" or not principal.username.startswith("endpoint:"):
        raise HTTPException(status_code=403, detail="endpoint token required")
    r = remote.relay_for(use_id, endpoint_id=principal.username.split(":", 1)[1])
    if r is None or r.over():
        raise HTTPException(status_code=410, detail="The session is over")
    if not getattr(r, "began", False):
        r.began = True
        async with database.AsyncSessionLocal() as db:
            await remote.began(r, db)
    return r


@relay_router.post("/endpoints/self/relay/{use_id}/send", summary="A session's bytes, from the agent (endpoint token)")
async def agent_send(use_id: str, request: Request, at: Pos, principal: Principal = Depends(get_principal)) -> Response:
    return await _pass(await _agent(use_id, principal), "agent", "send", at, request)


@relay_router.get("/endpoints/self/relay/{use_id}/recv", summary="A session's bytes, to the agent (endpoint token)")
async def agent_recv(use_id: str, request: Request, after: Pos, principal: Principal = Depends(get_principal)) -> Response:
    return await _pass(await _agent(use_id, principal), "agent", "recv", after, request)


@relay_router.post("/endpoints/self/relay/{use_id}/end", summary="The agent ended a session (endpoint token)")
async def agent_end(use_id: str, principal: Principal = Depends(get_principal)) -> Response:
    await (await _agent(use_id, principal)).end()
    return Response(status_code=204)


async def _computer(use_id: str, request: Request, call: bool = True) -> remote.Relay:
    """The code is all it takes to send bytes, and bytes are all it can send: the agent wants a key as well."""
    scheme, _, code = request.headers.get("authorization", "").partition(" ")
    r = remote.relay_for(use_id, code=code if scheme.lower() == "bearer" else "") if remote.enabled() else None
    if r is None:
        raise HTTPException(status_code=404, detail="No such session")
    if r.joined and r.over():
        raise HTTPException(status_code=410, detail="The session is over")
    if call and not r.joined:
        token = tenancy.CURRENT.set(r.tenant)
        try:
            async with database.AsyncSessionLocal() as db:
                if not await remote.join(db, r):
                    raise HTTPException(status_code=410, detail="The session is over")
        finally:
            tenancy.CURRENT.reset(token)
    return r


@relay_router.post("/remote/relay/{use_id}/send", summary="A session's bytes, from the computer (code)")
async def computer_send(use_id: str, request: Request, at: Pos) -> Response:
    return await _pass(await _computer(use_id, request), "computer", "send", at, request)


@relay_router.get("/remote/relay/{use_id}/recv", summary="A session's bytes, to the computer (code)")
async def computer_recv(use_id: str, request: Request, after: Pos) -> Response:
    return await _pass(await _computer(use_id, request), "computer", "recv", after, request)


@relay_router.post("/remote/relay/{use_id}/end", summary="The computer ended a session (code)")
async def computer_end(use_id: str, request: Request) -> Response:
    await (await _computer(use_id, request, call=False)).end()
    return Response(status_code=204)
