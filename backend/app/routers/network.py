"""
The network section: devices found by probes, what is watched, scans and tools.

Probes are endpoint agents with networks in their own config (agent/README.md). Nothing here contacts a device.
"""
import uuid
from datetime import timedelta
from ipaddress import IPv4Address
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
from app.models.network import NetworkCve, NetworkDevice, NetworkHealth, NetworkInspection, NetworkProbe, NetworkSample
from app.routers.endpoints import online
from app.services import (cloud_apps, computers, network_config as config_service, network_cve, network_health as health_service, network_inspect,
                          network_probe as service, network_traffic as traffic_service)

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
            "scan_interval_hours": p.scan_interval_hours, "alert_new": p.alert_new, "cve_daily": p.cve_daily,
            **{k: bool((ep.capabilities or {}).get(k)) for k in ("snmp", "flows", "configs", "wifi", "inspect")}, "internet_up": p.internet_up,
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
    agents = (await db.execute(select(Endpoint.capabilities).where(Endpoint.revoked.is_(False)))).scalars().all()
    return {"probes": [_probe_dict(p, ep, counts, latest.get(ep.id)) for p, ep in rows], "summary": summary,
            "computers": sum(1 for c in agents if (c or {}).get("computer")), "apps": sum(1 for c in agents if (c or {}).get("apps"))}


@router.get("/computers", summary="How the machines with an agent are doing")
async def list_computers(db: AsyncSession = Depends(get_db)) -> list[dict]:
    return await computers.listing(db)


@router.get("/computers/{endpoint_id}", summary="One machine, and its history")
async def get_computer(endpoint_id: str, hours: Literal["1", "24", "168"] = "24", db: AsyncSession = Depends(get_db)) -> dict:
    out = await computers.detail(db, endpoint_id, int(hours))
    if out is None:
        raise HTTPException(status_code=404, detail="Computer not found")
    return out


@router.get("/apps", summary="Cloud apps that were looked up or are installed")
async def list_apps(db: AsyncSession = Depends(get_db)) -> dict:
    return await cloud_apps.listing(db)


# Who uses what is about people.
@router.get("/apps/{app_id}", dependencies=WRITE, summary="Which devices looked an app up")
async def get_app(app_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    out = await cloud_apps.detail(db, app_id)
    if out is None:
        raise HTTPException(status_code=404, detail="App not found")
    return out


class AppIn(BaseModel):
    state: Literal["new", "approved", "blocked"]


@router.patch("/apps/{app_id}", dependencies=WRITE, summary="Whether an app is allowed")
async def change_app(app_id: str, body: AppIn, db: AsyncSession = Depends(get_db), username: str = Depends(require_human)) -> dict:
    if not await cloud_apps.decide(db, app_id, body.state, username):
        raise HTTPException(status_code=404, detail="App not found")
    return {"id": app_id, "state": body.state}


class ProbeIn(BaseModel):
    scan_interval_hours: Optional[Literal[0, 1, 6, 24]] = None
    alert_new: Optional[bool] = None
    cve_daily: Optional[bool] = None


@router.patch("/probes/{endpoint_id}", dependencies=WRITE, summary="How often a probe scans, and whether new devices alert")
async def change_probe(endpoint_id: str, body: ProbeIn, db: AsyncSession = Depends(get_db)) -> dict:
    p = await db.get(NetworkProbe, endpoint_id)
    if p is None:
        raise HTTPException(status_code=404, detail="Probe not found")
    if body.scan_interval_hours is not None:
        p.scan_interval_hours = body.scan_interval_hours
    if body.alert_new is not None:
        p.alert_new = body.alert_new
    if body.cve_daily is not None:
        p.cve_daily = body.cve_daily
    await db.commit()
    return {"scan_interval_hours": p.scan_interval_hours, "alert_new": p.alert_new, "cve_daily": p.cve_daily}


@router.get("/probes/{endpoint_id}/map", summary="What is connected to what, as far as anything says so")
async def network_map(endpoint_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    p, ep = await db.get(NetworkProbe, endpoint_id), await db.get(Endpoint, endpoint_id)
    if p is None or ep is None or ep.revoked:
        raise HTTPException(status_code=404, detail="Probe not found")
    return await health_service.topology(db, ep, p)


@router.get("/probes/{endpoint_id}/traffic", summary="What routers and switches counted, by device and service")
async def network_traffic(endpoint_id: str, hours: Literal["1", "24", "168"] = "24", exporter: Optional[IPv4Address] = None,
                          device: Optional[IPv4Address] = None, db: AsyncSession = Depends(get_db)) -> dict:
    p, ep = await db.get(NetworkProbe, endpoint_id), await db.get(Endpoint, endpoint_id)
    if p is None or ep is None or ep.revoked:
        raise HTTPException(status_code=404, detail="Probe not found")
    return await traffic_service.view(db, ep, int(hours), str(exporter) if exporter else None, str(device) if device else None)


@router.get("/probes/{endpoint_id}/history", summary="A probe's internet connection over the last day")
async def probe_history(endpoint_id: str, db: AsyncSession = Depends(get_db)) -> list[dict]:
    if await db.get(NetworkProbe, endpoint_id) is None:
        raise HTTPException(status_code=404, detail="Probe not found")
    return await service.history(db, endpoint_id)


@router.get("/devices", summary="Devices on the networks")
async def devices(show: Literal["all", "new", "down", "watched", "online", "risky", "problems"] = "all",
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
    health = {h.device_id: h for h in (await db.execute(select(NetworkHealth).join(
        Endpoint, Endpoint.id == NetworkHealth.endpoint_id).where(Endpoint.revoked.is_(False)))).scalars()}
    cves = await health_service.cve_counts(db, list(health))
    if show == "problems":
        rows = [d for d in rows if d.id in health and (health_service.problems(health[d.id]) or cves.get(d.id, {}).get("exploited"))]
    rows = sorted(rows, key=lambda d: (d.down_since is None, d.known, not d.online,
                                       tuple(int(x) for x in d.ip_address.split("."))))
    return {"total": len(rows), "page": page, "page_size": page_size,
            "items": [{**service.device_dict(d), "kind": health_service.kind(d, health.get(d.id)),
                       "health": health_service.summary(health.get(d.id), cves.get(d.id))} for d in rows[(page - 1) * page_size:page * page_size]]}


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
        Alert.tenant_id == d.tenant_id, or_(
            Alert.dedup_key.in_([f"network-{k}:{d.id}" for k in ("new", "down", "snmp", "restart", "cpu", "mem", "backup")]),
            Alert.dedup_key.like(f"network-config:{d.id}:%"),
            Alert.dedup_key.like(f"network-port:{d.id}:%"), Alert.dedup_key.like(f"network-cve:{d.id}:%")))
        .order_by(Alert.created_at.desc()).limit(5))).scalars()
    h = await db.get(NetworkHealth, d.id)
    return {**service.device_dict(d), "kind": health_service.kind(d, h),
            "inspect": bool(ep and (ep.capabilities or {}).get("inspect")),
            "inspection": network_inspect.summary(await db.get(NetworkInspection, d.id)),
            "health": await health_service.detail(db, d, h) if h else None, "config": await config_service.detail(db, d), "probe": ep.hostname if ep else None, "probe_online": bool(ep and online(ep)),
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
    return {**service.device_dict(d), "kind": health_service.kind(d, await db.get(NetworkHealth, d.id))}


class InspectIn(BaseModel):
    every: bool = False  # all 65,535 ports


@router.post("/devices/{device_id}/inspect", dependencies=WRITE, status_code=status.HTTP_202_ACCEPTED,
             summary="Ask a device everything it tells anybody")
async def inspect_device(device_id: str, body: InspectIn, db: AsyncSession = Depends(get_db), username: str = Depends(get_current_user)) -> dict:
    d = await _device(db, device_id)
    return network_inspect.summary(await _ask(network_inspect.start(db, d, body.every, username)))


@router.delete("/devices/{device_id}", dependencies=WRITE, status_code=status.HTTP_204_NO_CONTENT, summary="Forget a device")
async def forget_device(device_id: str, db: AsyncSession = Depends(get_db)) -> None:
    d = await _device(db, device_id)
    for key in (await db.execute(select(Alert.dedup_key).where(
            Alert.tenant_id == d.tenant_id, Alert.dedup_key.like(f"network-%:{d.id}%"), Alert.status == "open").distinct())).scalars().all():
        await service.recovered(db, d.tenant_id, key, "The device was removed.")
    await db.execute(NetworkSample.__table__.delete().where(NetworkSample.subject_id == d.id))
    await db.delete(d)
    await db.commit()


async def _health(db: AsyncSession, device_id: str) -> tuple[NetworkDevice, NetworkHealth]:
    d = await _device(db, device_id)
    h = (await db.execute(select(NetworkHealth).where(NetworkHealth.device_id == d.id).with_for_update())).scalar_one_or_none()
    if h is None:
        raise HTTPException(status_code=404, detail="This device is not read over SNMP.")
    return d, h


@router.get("/devices/{device_id}/ports/{index}", summary="A port's traffic over the last day")
async def port_traffic(device_id: str, index: int, db: AsyncSession = Depends(get_db)) -> list[dict]:
    return await health_service.traffic(db, await _device(db, device_id), index)


class PortWatchIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    watched: bool


@router.post("/devices/{device_id}/ports", dependencies=WRITE, summary="Alert when a port goes down, or stop")
async def watch_port(device_id: str, body: PortWatchIn, db: AsyncSession = Depends(get_db)) -> dict:
    _, h = await _health(db, device_id)
    names = [n for n in h.watched_ports or [] if n != body.name]
    if body.watched:
        if not any(p["name"] == body.name for p in h.ports or []):
            raise HTTPException(status_code=404, detail="No such port")
        if len(names) >= health_service.MAX_WATCHED_PORTS:
            raise HTTPException(status_code=409, detail=f"At most {health_service.MAX_WATCHED_PORTS} ports of a device can be watched.")
        names.append(body.name)
    h.watched_ports = names
    await db.commit()
    return {"watched": names}


class ProductIn(BaseModel):
    product: str = Field(..., max_length=180)  # a CPE; empty to let the device speak for itself


@router.put("/devices/{device_id}/product", dependencies=WRITE, summary="Say which product a device is")
async def set_product(device_id: str, body: ProductIn, db: AsyncSession = Depends(get_db)) -> dict:
    _, h = await _health(db, device_id)
    product = network_cve.normalize(body.product) if body.product.strip() else None
    if body.product.strip() and product is None:
        raise HTTPException(status_code=422, detail="That is not a product name with a version, like cpe:2.3:o:mikrotik:routeros:7.14.2")
    if product != h.product:
        h.product = product
        await db.execute(NetworkCve.__table__.delete().where(NetworkCve.device_id == device_id))
        h.cve_state = h.cve_product = h.cve_at = None  # they were another product's
    await db.commit()
    return {"product": product}


@router.post("/devices/{device_id}/cves", dependencies=WRITE, status_code=status.HTTP_202_ACCEPTED,
             summary="Look a device's product and version up in the NVD")
async def check_cves(device_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    _, h = await _health(db, device_id)
    product, why = network_cve.identify(h)
    if product is None:
        raise HTTPException(status_code=409, detail=why)
    if h.cve_state not in ("queued", "checking"):
        h.cve_state = "queued"
    await db.commit()
    return {"state": h.cve_state}


class IgnoreIn(BaseModel):
    ignored: bool


@router.patch("/devices/{device_id}/cves/{cve_id}", dependencies=WRITE, summary="Set a vulnerability aside, or bring it back")
async def ignore_cve(device_id: str, cve_id: str, body: IgnoreIn, db: AsyncSession = Depends(get_db)) -> dict:
    c = await db.get(NetworkCve, (device_id, cve_id))
    if c is None:
        raise HTTPException(status_code=404, detail="Not found")
    c.ignored = body.ignored
    await db.commit()
    return {"ignored": c.ignored}


@router.post("/devices/{device_id}/configs", dependencies=WRITE, status_code=status.HTTP_202_ACCEPTED,
             summary="Have the agent back up a device's configuration now")
async def back_up(device_id: str, db: AsyncSession = Depends(get_db), username: str = Depends(get_current_user)) -> dict:
    d = await _device(db, device_id)
    await _ask(config_service.back_up_now(db, d, username))
    return {"waiting": True}


# Configurations say how a network is defended, so reading one takes an analyst, like changing something does.
@router.get("/devices/{device_id}/configs/{version_id}", dependencies=WRITE, summary="One version, and what it changed")
async def config_version(device_id: str, version_id: str, against: Optional[str] = Query(None, max_length=36),
                         db: AsyncSession = Depends(get_db)) -> dict:
    found = await config_service.version(db, await _device(db, device_id), version_id, against)
    if found is None:
        raise HTTPException(status_code=404, detail="No such version")
    return found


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


class WifiIn(BaseModel):
    endpoint_id: str


def _wifi_dict(c: EndpointCommand) -> dict:
    d = _tool_dict(c)
    return {"id": c.id, "status": d["status"], "error": d["error"], "stations": service.stations(d["result"]) if d["result"] else None}


@router.post("/wifi", dependencies=WRITE, status_code=status.HTTP_202_ACCEPTED, summary="The Wi-Fi routers a probe has in reach")
async def ask_wifi(body: WifiIn, db: AsyncSession = Depends(get_db), username: str = Depends(get_current_user)) -> dict:
    return _wifi_dict(await _ask(service.ask_wifi(db, body.endpoint_id, username)))


@router.get("/wifi/{command_id}", dependencies=WRITE, summary="The Wi-Fi routers it found")
async def wifi_result(command_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    c = await db.get(EndpointCommand, command_id)
    if c is None or c.kind != "net_tool" or (c.params or {}).get("tool") != "wifi":
        raise HTTPException(status_code=404, detail="Not found")
    return _wifi_dict(c)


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
    if c is None or c.kind != "net_tool" or (c.params or {}).get("tool") == "wifi":
        raise HTTPException(status_code=404, detail="Not found")
    return _tool_dict(c)
