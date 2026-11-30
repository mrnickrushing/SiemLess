"""
The network section: devices found by probes, what is watched, scans and tools.

Probes are endpoint agents with networks in their own config (agent/README.md). Nothing here contacts a device.
"""
import uuid
from datetime import timedelta
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.deps import get_current_user, require_analyst, require_human
from app.models.alert import Alert
from app.models.asset import Asset, NetworkScan, NetworkScanHost
from app.models.endpoint import Endpoint, EndpointCommand
from app.models.network import NetworkDevice, NetworkProbe, NetworkSample
from app.routers.endpoints import online
from app.services import network_probe as service

router = APIRouter(prefix="/network", tags=["network"], dependencies=[Depends(get_current_user)])
WRITE = [Depends(require_human), Depends(require_analyst)]
MAX_PENDING_TOOLS = 5


def _port_list(ports: list[int]) -> list[int]:
    if any(not 1 <= p <= 65535 for p in ports):
        raise ValueError("ports are numbers from 1 to 65535")
    return sorted(set(ports))


def _probe_dict(p: NetworkProbe, ep: Endpoint, counts: dict, scan: Optional[NetworkScan]) -> dict:
    return {"id": ep.id, "hostname": ep.hostname, "online": online(ep), "isolated": ep.isolated, "networks": p.networks or [],
            "last_seen": ep.last_seen.isoformat() if ep.last_seen else None,
            "scan_interval_hours": p.scan_interval_hours, "alert_new": p.alert_new, "internet_up": p.internet_up,
            "internet_latency_ms": p.internet_latency_ms, "outages": p.outages or [], "devices": counts.get(ep.id, 0),
            "scan": service.scan_dict(scan) if scan else None}


@router.get("", summary="Probes and counts")
async def overview(db: AsyncSession = Depends(get_db)) -> dict:
    rows = (await db.execute(select(NetworkProbe, Endpoint).join(Endpoint, Endpoint.id == NetworkProbe.endpoint_id)
                             .where(Endpoint.revoked.is_(False)).order_by(Endpoint.hostname))).all()
    ids = [ep.id for _, ep in rows]
    counts: dict = {}
    summary = {"devices": 0, "online": 0, "new": 0, "down": 0, "watched": 0}
    for ep_id, n, up, new, down, watched in (await db.execute(select(
            NetworkDevice.endpoint_id, func.count(), func.count().filter(NetworkDevice.online.is_(True)),
            func.count().filter(NetworkDevice.known.is_(False)), func.count().filter(NetworkDevice.down_since.is_not(None)),
            func.count().filter(NetworkDevice.watched.is_(True)))
            .where(NetworkDevice.endpoint_id.in_(ids)).group_by(NetworkDevice.endpoint_id))).all():
        counts[ep_id] = n
        for k, v in zip(summary, (n, up, new, down, watched)):
            summary[k] += v
    scans = (await db.execute(select(NetworkScan).where(NetworkScan.endpoint_id.in_(ids)).distinct(NetworkScan.endpoint_id)
                              .order_by(NetworkScan.endpoint_id, NetworkScan.created_at.desc()))).scalars().all()
    latest = {s.endpoint_id: s for s in scans}
    return {"probes": [_probe_dict(p, ep, counts, latest.get(ep.id)) for p, ep in rows], "summary": summary}


class ProbeIn(BaseModel):
    scan_interval_hours: Optional[Literal[0, 1, 6, 24]] = None
    alert_new: Optional[bool] = None


@router.patch("/probes/{endpoint_id}", dependencies=WRITE, summary="How often a probe scans, and whether new devices alert")
async def change_probe(endpoint_id: str, body: ProbeIn, db: AsyncSession = Depends(get_db)) -> dict:
    p = await db.get(NetworkProbe, endpoint_id)
    if p is None:
        raise HTTPException(status_code=404, detail="Probe not found")
    if body.scan_interval_hours is not None:
        p.scan_interval_hours = body.scan_interval_hours
    if body.alert_new is not None:
        p.alert_new = body.alert_new
    await db.commit()
    return {"scan_interval_hours": p.scan_interval_hours, "alert_new": p.alert_new}


@router.get("/probes/{endpoint_id}/history", summary="A probe's internet connection over the last day")
async def probe_history(endpoint_id: str, db: AsyncSession = Depends(get_db)) -> list[dict]:
    if await db.get(NetworkProbe, endpoint_id) is None:
        raise HTTPException(status_code=404, detail="Probe not found")
    return await service.history(db, endpoint_id)


@router.get("/devices", summary="Devices on the networks")
async def devices(show: Literal["all", "new", "down", "watched", "online", "risky"] = "all",
                  search: Optional[str] = Query(None, max_length=100), endpoint_id: Optional[str] = None,
                  page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200),
                  db: AsyncSession = Depends(get_db)) -> dict:
    D = NetworkDevice
    q = select(D).join(Endpoint, Endpoint.id == D.endpoint_id).where(Endpoint.revoked.is_(False))
    if endpoint_id:
        q = q.where(D.endpoint_id == endpoint_id)
    q = {"new": lambda: q.where(D.known.is_(False)), "down": lambda: q.where(D.down_since.is_not(None)),
         "watched": lambda: q.where(D.watched.is_(True)), "online": lambda: q.where(D.online.is_(True))}.get(show, lambda: q)()
    if search and search.strip():
        like = "%" + search.strip().replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_") + "%"
        q = q.where(or_(D.name.ilike(like), D.hostname.ilike(like), D.ip_address.ilike(like), D.mac_address.ilike(like)))
    # Bounded by MAX_DEVICES per probe. Risk and address order are not things SQL can compare here.
    rows = (await db.execute(q)).scalars().all()
    if show == "risky":
        rows = [d for d in rows if any(p in service.RISKS for p in d.open_ports or [])]
    rows = sorted(rows, key=lambda d: (d.down_since is None, d.known, not d.online,
                                       tuple(int(x) for x in d.ip_address.split("."))))
    return {"total": len(rows), "page": page, "page_size": page_size,
            "items": [service.device_dict(d) for d in rows[(page - 1) * page_size:page * page_size]]}


class KnownIn(BaseModel):
    ids: list[str] = Field(..., min_length=1, max_length=1000)


@router.post("/devices/known", dependencies=WRITE, summary="Mark devices as known")
async def mark_known(body: KnownIn, db: AsyncSession = Depends(get_db)) -> dict:
    done = await db.execute(update(NetworkDevice).where(NetworkDevice.id.in_(body.ids), NetworkDevice.known.is_(False))
                            .values(known=True).execution_options(synchronize_session=False))
    await db.commit()
    return {"marked": done.rowcount}


async def _device(db: AsyncSession, device_id: str) -> NetworkDevice:
    d = await db.get(NetworkDevice, device_id)
    if d is None:
        raise HTTPException(status_code=404, detail="Device not found")
    return d


@router.get("/devices/{device_id}", summary="One device with its history")
async def device(device_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    d = await _device(db, device_id)
    ep = await db.get(Endpoint, d.endpoint_id)
    asset = None
    if d.hostname:
        asset = (await db.execute(select(Asset).where(
            Asset.tenant_id == d.tenant_id, func.lower(Asset.hostname).in_({d.hostname.lower(), d.hostname.lower().split(".")[0]}))
            .limit(1))).scalars().first()
    alerts = (await db.execute(select(Alert).where(
        Alert.tenant_id == d.tenant_id, Alert.dedup_key.in_((f"network-new:{d.id}", f"network-down:{d.id}")))
        .order_by(Alert.created_at.desc()).limit(5))).scalars()
    return {**service.device_dict(d), "probe": ep.hostname if ep else None, "probe_online": bool(ep and online(ep)),
            "history": await service.history(db, d.id),
            "asset": {"id": asset.id, "hostname": asset.hostname, "cve_count": asset.cve_count} if asset else None,
            "alerts": [{"id": str(a.id), "title": a.title, "severity": a.severity, "status": a.status,
                        "created_at": a.created_at.isoformat()} for a in alerts]}


class DeviceIn(BaseModel):
    name: Optional[str] = Field(None, max_length=120)
    known: Optional[bool] = None
    watched: Optional[bool] = None
    watch_port: Optional[int] = Field(None, ge=0, le=65535)  # 0: the device itself


@router.patch("/devices/{device_id}", dependencies=WRITE, summary="Name, know or watch a device")
async def change_device(device_id: str, body: DeviceIn, db: AsyncSession = Depends(get_db)) -> dict:
    d = await _device(db, device_id)
    if body.watched and not d.watched:
        n = (await db.execute(select(func.count()).select_from(NetworkDevice).where(
            NetworkDevice.endpoint_id == d.endpoint_id, NetworkDevice.watched.is_(True)))).scalar()
        if n >= service.MAX_WATCHED:
            raise HTTPException(status_code=409, detail=f"A probe can watch {service.MAX_WATCHED} devices at most.")
    if body.name is not None:
        d.name = service.clean(body.name, 120)
    if body.known is not None:
        d.known = body.known
    changed = body.watched is not None and body.watched != d.watched
    if body.watched is not None:
        d.watched = body.watched
    if body.watch_port is not None and (body.watch_port or None) != d.watch_port:
        d.watch_port, changed = body.watch_port or None, True
    if changed and (d.failures or d.down_since):  # what is being checked changed, so the count starts over
        if d.down_since is not None:
            await service.recovered(db, d.tenant_id, f"network-down:{d.id}", "The check was changed or switched off.")
        d.failures, d.down_since = 0, None
    await db.commit()
    return service.device_dict(d)


@router.delete("/devices/{device_id}", dependencies=WRITE, status_code=status.HTTP_204_NO_CONTENT, summary="Forget a device")
async def forget_device(device_id: str, db: AsyncSession = Depends(get_db)) -> None:
    d = await _device(db, device_id)
    await service.recovered(db, d.tenant_id, f"network-down:{d.id}", "The device was removed.")
    await db.execute(NetworkSample.__table__.delete().where(NetworkSample.subject_id == d.id))
    await db.delete(d)
    await db.commit()


class ScanIn(BaseModel):
    endpoint_id: str
    cidr: str = Field(..., max_length=18)
    ports: list[int] = Field(default_factory=list, max_length=200)
    _ports = field_validator("ports")(_port_list)


async def _ask(coro):
    try:
        return await coro
    except LookupError:
        raise HTTPException(status_code=404, detail="Probe not found") from None
    except service.Refused as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None


@router.post("/scans", dependencies=WRITE, status_code=status.HTTP_202_ACCEPTED, summary="Have a probe scan one of its networks")
async def start_scan(body: ScanIn, db: AsyncSession = Depends(get_db), username: str = Depends(get_current_user)) -> dict:
    return service.scan_dict(await _ask(service.start_scan(db, body.endpoint_id, body.cidr, body.ports or None, username)))


@router.get("/scans", summary="Scans by probes, latest first")
async def scans(limit: int = Query(20, ge=1, le=100), db: AsyncSession = Depends(get_db)) -> list[dict]:
    return [service.scan_dict(s) for s in (await db.execute(select(NetworkScan).where(NetworkScan.endpoint_id.is_not(None))
            .order_by(NetworkScan.created_at.desc()).limit(limit))).scalars()]


@router.get("/scans/{scan_id}", summary="One scan and what it found")
async def scan(scan_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    s = await db.get(NetworkScan, scan_id)
    if s is None or s.endpoint_id is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    hosts = (await db.execute(select(NetworkScanHost).where(NetworkScanHost.scan_id == s.id))).scalars()
    return {**service.scan_dict(s), "hosts": [
        {"ip": h.ip_address, "mac": h.mac_address, "hostname": h.hostname, "ports": h.open_ports or []} for h in hosts]}


class ToolIn(BaseModel):
    endpoint_id: str
    tool: Literal["ping", "dns", "port"]
    target: str = Field(..., min_length=1, max_length=253, pattern=r"^[A-Za-z0-9_][A-Za-z0-9_.:-]*$")
    ports: list[int] = Field(default_factory=list, max_length=32)
    _ports = field_validator("ports")(_port_list)


def _tool_dict(c: EndpointCommand) -> dict:
    r = c.result or {}
    expired = c.status in ("pending", "sent") and service.now_utc() - c.created_at > timedelta(minutes=2)
    return {"id": c.id, "tool": (c.params or {}).get("tool"), "target": (c.params or {}).get("target"),
            "status": "failed" if expired else c.status, "result": r.get("details") if r.get("ok") else None,
            "error": "The agent did not answer." if expired else (
                service.clean(r.get("output"), 500) or "That did not work." if c.status == "failed" else None)}


@router.post("/tools", dependencies=WRITE, status_code=status.HTTP_202_ACCEPTED, summary="Ping, look up or try ports from a probe")
async def run_tool(body: ToolIn, db: AsyncSession = Depends(get_db), username: str = Depends(get_current_user)) -> dict:
    if body.tool == "port" and not body.ports:
        raise HTTPException(status_code=422, detail="Choose at least one port.")
    ep, _ = await _ask(service.ready(db, body.endpoint_id))
    waiting = (await db.execute(select(func.count()).select_from(EndpointCommand).where(
        EndpointCommand.endpoint_id == ep.id, EndpointCommand.kind == "net_tool", EndpointCommand.status == "pending",
        EndpointCommand.created_at > service.now_utc() - timedelta(minutes=2)))).scalar()
    if waiting >= MAX_PENDING_TOOLS:
        raise HTTPException(status_code=429, detail="This probe has enough to do. Try again in a moment.")
    c = EndpointCommand(id=str(uuid.uuid4()), tenant_id=ep.tenant_id, endpoint_id=ep.id, kind="net_tool", status="pending",
                        requested_by=username[:255], created_at=service.now_utc(),
                        params={"tool": body.tool, "target": body.target, "ports": body.ports})
    db.add(c)
    await db.commit()
    return _tool_dict(c)


@router.get("/tools/{command_id}", summary="What a tool answered")
async def tool_result(command_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    c = await db.get(EndpointCommand, command_id)
    if c is None or c.kind != "net_tool":
        raise HTTPException(status_code=404, detail="Not found")
    return _tool_dict(c)
