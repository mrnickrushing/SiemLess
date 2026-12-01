"""
Endpoint agents: enrolment, heartbeat, command queue, inventory, and the
analyst-facing fleet view with isolate / unisolate.

Trust model
* Hosts enrol with an ``enroll``-scoped token and receive their own
  ``endpoint``-scoped token, which reaches only ``/endpoints/self/*`` and
  ``POST /ingest/lines``. Revoking an endpoint deletes that token.
* Commands are a fixed set (``isolate``, ``unisolate``, ``inventory``,
  ``atomic``, ``net_scan``, ``net_tool``, ``net_config``, ``remote_action``, ``remote_open``). The agent implements each one itself;
  the server never sends a command line. The network ones name an address, which
  the agent refuses unless its own config lists that network. The remote ones carry an
  approval that the agent checks with keys the server does not have. ``atomic`` sends a test id from the agent's built-in catalog,
  and the agent refuses it unless it was started with ``--allow-atomic``.
* Isolation is containment: humans (analyst or admin, never an AI agent
  token) or an approval-gated playbook can request it.
"""
from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address
from typing import Annotated, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.deps import get_current_user, get_principal, require_human
from app.models.endpoint import Endpoint, EndpointCommand
from app.models.rbac import APIToken
from app.services.rbac import rbac_service

router = APIRouter(prefix="/endpoints", tags=["endpoints"], dependencies=[Depends(get_current_user)])

POLL_SECONDS = 15
COMMAND_TTL = timedelta(hours=1)
COMMAND_KINDS = ("isolate", "unisolate", "inventory", "atomic")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def online(ep: Endpoint) -> bool:
    return bool(ep.last_seen and _now() - ep.last_seen < timedelta(seconds=POLL_SECONDS * 4))


def endpoint_dict(ep: Endpoint) -> dict:
    return {"id": ep.id, "hostname": ep.hostname, "os": ep.os, "os_version": ep.os_version, "arch": ep.arch,
            "agent_version": ep.agent_version, "ip_addresses": ep.ip_addresses or [],
            "enrolled_at": ep.enrolled_at.isoformat() if ep.enrolled_at else None,
            "last_seen": ep.last_seen.isoformat() if ep.last_seen else None, "online": online(ep),
            "isolated": ep.isolated, "atomic_enabled": ep.atomic_enabled, "capabilities": ep.capabilities or {},
            "status": ep.status_detail or {}, "tags": ep.tags or [], "revoked": ep.revoked}


def command_dict(c: EndpointCommand) -> dict:
    # Shown in /remote and /network/wifi, to those who may see it.
    remote = c.kind.startswith("remote_") or (c.params or {}).get("tool") == "wifi"
    return {"id": c.id, "endpoint_id": c.endpoint_id, "kind": c.kind, "params": {} if remote else c.params or {}, "status": c.status,
            "requested_by": c.requested_by, "reason": c.reason,
            "created_at": c.created_at.isoformat() if c.created_at else None,
            "finished_at": c.finished_at.isoformat() if c.finished_at else None, "result": None if remote else c.result}


async def queue_command(db: AsyncSession, ep: Endpoint, kind: str, *, requested_by: str,
                        params: Optional[dict] = None, reason: Optional[str] = None) -> EndpointCommand:
    if kind not in COMMAND_KINDS:
        raise ValueError(f"unknown command {kind!r}")
    if ep.revoked:
        raise ValueError("endpoint is revoked")
    cmd = EndpointCommand(id=str(uuid.uuid4()), endpoint_id=ep.id, kind=kind, params=params or {},
                          status="pending", requested_by=requested_by[:255], reason=(reason or "")[:2000] or None)
    db.add(cmd)
    await db.commit()
    return cmd


# ---------------------------------------------------------------------------
# agent-facing
# ---------------------------------------------------------------------------

class EnrollIn(BaseModel):
    hostname: str = Field(..., min_length=1, max_length=255)
    os: str = Field(..., pattern=r"^(linux|windows|darwin)$")
    os_version: Optional[str] = Field(None, max_length=200)
    arch: Optional[str] = Field(None, max_length=20)
    agent_version: Optional[str] = Field(None, max_length=40)
    ip_addresses: list[str] = Field(default_factory=list, max_length=32)
    capabilities: dict = Field(default_factory=dict)
    atomic_opt_in: bool = False


@router.post("/enroll", summary="Enrol an endpoint agent (enroll-scoped token)")
async def enroll(body: EnrollIn, db: AsyncSession = Depends(get_db), principal=Depends(get_principal)) -> dict:
    if principal.scope not in ("enroll", "full"):
        raise HTTPException(status_code=403, detail="enrolment needs an enroll-scoped token")
    from app.models.tenant_mixin import write_tenant
    tenant = write_tenant()  # the enrolling token's tenant; the agent stays in it
    ep = Endpoint(id=str(uuid.uuid4()), tenant_id=tenant, hostname=body.hostname, os=body.os, os_version=body.os_version,
                  arch=body.arch, agent_version=body.agent_version, ip_addresses=body.ip_addresses[:32],
                  capabilities=body.capabilities, atomic_enabled=body.atomic_opt_in, last_seen=_now())
    raw = "sle_" + secrets.token_urlsafe(32)
    token = APIToken(id=str(uuid.uuid4()), username=f"endpoint:{ep.id}", scope="endpoint", tenant_id=tenant,
                     token_hash=hashlib.sha256(raw.encode()).hexdigest(),
                     description=f"endpoint agent on {body.hostname}"[:500])
    ep.token_id = token.id
    db.add_all([ep, token])
    await db.commit()
    return {"endpoint_id": ep.id, "token": raw, "poll_seconds": POLL_SECONDS}


async def current_endpoint(principal=Depends(get_principal), db: AsyncSession = Depends(get_db)) -> Endpoint:
    if principal.scope != "endpoint" or not principal.username.startswith("endpoint:"):
        raise HTTPException(status_code=403, detail="endpoint token required")
    ep = await db.get(Endpoint, principal.username.split(":", 1)[1])
    if ep is None or ep.revoked:
        raise HTTPException(status_code=401, detail="endpoint is revoked")
    return ep


class HeartbeatIn(BaseModel):
    agent_version: Optional[str] = Field(None, max_length=40)
    os_version: Optional[str] = Field(None, max_length=200)
    ip_addresses: list[str] = Field(default_factory=list, max_length=32)
    isolated: bool = False
    capabilities: dict = Field(default_factory=dict)
    stats: dict = Field(default_factory=dict)


@router.post("/self/heartbeat", summary="Agent heartbeat (endpoint token)")
async def heartbeat(body: HeartbeatIn, ep: Endpoint = Depends(current_endpoint),
                    db: AsyncSession = Depends(get_db)) -> dict:
    ep.last_seen = _now()
    ep.agent_version = body.agent_version or ep.agent_version
    ep.os_version = body.os_version or ep.os_version
    if body.ip_addresses:
        ep.ip_addresses = body.ip_addresses[:32]
    ep.isolated = body.isolated            # the agent's report of its own firewall state is authoritative
    ep.capabilities = body.capabilities or ep.capabilities
    # Atomic tests follow what the running agent reports (it enforces --allow-atomic locally anyway).
    ep.atomic_enabled = bool((body.capabilities or {}).get("atomic"))
    ep.status_detail = {k: v for k, v in list(body.stats.items())[:40]}
    await db.commit()
    pending = (await db.execute(select(EndpointCommand.id).where(
        EndpointCommand.endpoint_id == ep.id, EndpointCommand.status == "pending"))).all()
    return {"ok": True, "pending_commands": len(pending), "poll_seconds": POLL_SECONDS}


@router.get("/self/commands", summary="Fetch pending commands (endpoint token)")
async def fetch_commands(ep: Endpoint = Depends(current_endpoint), db: AsyncSession = Depends(get_db)) -> list:
    from app.services import remote

    now = _now()
    rows = (await db.execute(select(EndpointCommand).where(
        EndpointCommand.endpoint_id == ep.id, EndpointCommand.status == "pending")
        .order_by(EndpointCommand.created_at).with_for_update(skip_locked=True))).scalars().all()
    out = []
    for c in rows:
        if c.created_at and now - c.created_at > COMMAND_TTL:
            c.status, c.finished_at = "expired", now
            continue
        if c.kind == "remote_action" and now - c.created_at > remote.ACTION_TTL:
            c.status, c.finished_at, c.params = "expired", now, {}
            continue
        c.status, c.sent_at = "sent", now
        out.append({"id": c.id, "kind": c.kind, "params": c.params or {}})
        if c.kind == "remote_action":
            c.params = {}  # an approval is not kept
    await db.commit()
    return out


class ResultIn(BaseModel):
    ok: bool
    output: str = Field("", max_length=20000)
    details: Optional[dict] = None  # agents before 1.2.0 send null when there are none


@router.post("/self/commands/{command_id}/result", summary="Report a command result (endpoint token)")
async def command_result(command_id: str, body: ResultIn, ep: Endpoint = Depends(current_endpoint),
                         db: AsyncSession = Depends(get_db)) -> dict:
    c = await db.get(EndpointCommand, command_id)
    if c is None or c.endpoint_id != ep.id:
        raise HTTPException(status_code=404, detail="no such command for this endpoint")
    if c.kind.startswith("remote_"):
        from app.services import remote
        c.status, c.finished_at = "done" if body.ok else "failed", _now()
        await remote.finished(db, c, body.ok, body.output, body.details or {})
        await db.commit()
        return {"ok": True}
    c.status = "done" if body.ok else "failed"
    c.finished_at = _now()
    c.result = {"ok": body.ok, "output": body.output[-20000:], "details": body.details or {}}
    if body.ok and c.kind == "isolate":
        ep.isolated = True
    elif body.ok and c.kind == "unisolate":
        ep.isolated = False
    if c.kind == "net_tool" and (c.params or {}).get("tool") == "inspect":
        from app.services import network_inspect
        await network_inspect.finished(db, c)
    await db.commit()
    if c.kind == "atomic":
        from app.services.purple import record_atomic_result
        await record_atomic_result(db, c)
    return {"ok": True}


class OutageIn(BaseModel):
    start: AwareDatetime
    end: AwareDatetime


class InternetIn(BaseModel):
    up: bool
    latency_ms: float = Field(0, ge=0, le=600_000)
    outages: list[OutageIn] = Field(default_factory=list, max_length=50)


class CheckIn(BaseModel):
    id: str = Field(..., max_length=36)
    up: bool
    latency_ms: float = Field(0, ge=0, le=600_000)


class NetworkIn(BaseModel):
    networks: list[str] = Field(default_factory=list, max_length=16)
    internet: Optional[InternetIn] = None
    checks: list[CheckIn] = Field(default_factory=list, max_length=100)


@router.post("/self/network", summary="A probe's report; answers with what to watch (endpoint token)")
async def network_report(body: NetworkIn, ep: Endpoint = Depends(current_endpoint),
                         db: AsyncSession = Depends(get_db)) -> dict:
    from app.services import network_probe

    return await network_probe.report(db, ep, body.networks, body.internet.model_dump() if body.internet else None,
                                      [c.model_dump() for c in body.checks])


_MAC = r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$"


class PortIn(BaseModel):
    index: int = Field(..., ge=0, le=2**31 - 1)
    name: str = Field("", max_length=100)
    alias: str = Field("", max_length=100)
    type: int = Field(0, ge=0, le=9999)
    mac: Optional[str] = Field(None, pattern=_MAC)
    enabled: bool
    up: bool
    speed: int = Field(0, ge=0, le=10**14)
    in_bps: Optional[float] = Field(None, ge=0, le=1e15)
    out_bps: Optional[float] = Field(None, ge=0, le=1e15)
    errors: Optional[int] = Field(None, ge=0, le=2**63)


class NeighbourIn(BaseModel):
    port: int = Field(..., ge=0, le=2**32)
    protocol: Literal["lldp", "cdp"]
    name: str = Field("", max_length=255)
    mac: Optional[str] = Field(None, pattern=_MAC)
    ip: Optional[IPv4Address] = None
    remote_port: str = Field("", max_length=100)
    descr: str = Field("", max_length=255)


class LearnedIn(BaseModel):
    port: int = Field(..., ge=0, le=2**31 - 1)
    mac: str = Field(..., pattern=_MAC)


class DeviceHealthIn(BaseModel):
    name: str = Field("", max_length=255)
    descr: str = Field("", max_length=500)
    object_id: str = Field("", max_length=255, pattern=r"^[0-9.]*$")
    services: int = Field(0, ge=0, le=127)
    uptime: int = Field(0, ge=0, le=2**40)
    model: str = Field("", max_length=100)
    firmware: str = Field("", max_length=100)
    serial: str = Field("", max_length=100)
    cpu: Optional[float] = Field(None, ge=0, le=100)
    mem_used: Optional[int] = Field(None, ge=0, le=2**60)
    mem_total: Optional[int] = Field(None, ge=0, le=2**60)
    ports: list[PortIn] = Field(default_factory=list, max_length=256)
    mapped: bool = False
    neighbours: list[NeighbourIn] = Field(default_factory=list, max_length=128)
    learned: list[LearnedIn] = Field(default_factory=list, max_length=2000)


class HealthIn(BaseModel):
    ip: IPv4Address
    error: Optional[str] = Field(None, max_length=500)
    health: Optional[DeviceHealthIn] = None


@router.post("/self/network/health", summary="What a device answered over SNMP (endpoint token)")
async def network_health_report(body: HealthIn, ep: Endpoint = Depends(current_endpoint),
                                db: AsyncSession = Depends(get_db)) -> dict:
    from app.services import network_health, network_probe

    if not any(body.ip in net for net in network_probe.PRIVATE):
        raise HTTPException(status_code=422, detail="not a private address")
    data = body.health.model_dump(mode="json") if body.health else None
    if not await network_health.report(db, ep, str(body.ip), body.error, data):
        raise HTTPException(status_code=409, detail="this probe has too many devices")
    return {"ok": True}


_Bytes = Annotated[int, Field(ge=0, le=2**50)]


class FlowRowIn(BaseModel):
    device: IPv4Address
    peer: Optional[IPv4Address] = None
    proto: int = Field(..., ge=0, le=255)
    port: int = Field(..., ge=0, le=65535)
    in_: _Bytes = Field(..., alias="in")
    out: _Bytes


class ExporterIn(BaseModel):
    exporter: IPv4Address
    format: str = Field("", max_length=20, pattern=r"^[A-Za-z0-9 .]*$")
    sampled: bool = False
    bad: _Bytes = 0
    in_: _Bytes = Field(0, alias="in")
    out: _Bytes = 0
    internal: _Bytes = 0
    v6: _Bytes = 0
    other: _Bytes = 0
    rows: list[FlowRowIn] = Field(default_factory=list, max_length=1000)


class TrafficIn(BaseModel):
    id: str = Field(..., pattern=r"^[0-9a-f]{32}$")
    age_s: int = Field(0, ge=0, le=7 * 86400)
    seconds: int = Field(..., ge=1, le=3600)
    peers: bool = False
    exporters: list[ExporterIn] = Field(default_factory=list, max_length=8)


@router.post("/self/network/traffic", summary="What routers and switches counted (endpoint token)")
async def network_traffic_report(body: TrafficIn, ep: Endpoint = Depends(current_endpoint),
                                 db: AsyncSession = Depends(get_db)) -> dict:
    from app.services import network_traffic

    await network_traffic.report(db, ep, body.id, body.age_s, body.seconds, body.peers,
                                 [x.model_dump(by_alias=True) for x in body.exporters])
    return {"ok": True}


class ConfigIn(BaseModel):
    ip: IPv4Address
    type: Literal["ios", "nxos", "eos", "junos", "routeros", "fortios", "openwrt", "pfsense", "opnsense"]
    error: Optional[str] = Field(None, max_length=500)
    text: Optional[str] = Field(None, max_length=512 * 1024)


@router.post("/self/network/config", summary="A device's configuration without its secrets (endpoint token)")
async def network_config_report(body: ConfigIn, ep: Endpoint = Depends(current_endpoint),
                                db: AsyncSession = Depends(get_db)) -> dict:
    from app.services import network_config, network_probe

    if not any(body.ip in net for net in network_probe.PRIVATE):
        raise HTTPException(status_code=422, detail="not a private address")
    if not await network_config.report(db, ep, str(body.ip), body.type, body.error, body.text):
        raise HTTPException(status_code=409, detail="this probe has too many devices")
    return {"ok": True}


class ScanHostIn(BaseModel):
    ip: IPv4Address
    mac: Optional[str] = Field(None, pattern=_MAC)
    hostname: Optional[str] = Field(None, max_length=255)
    latency_ms: float = Field(0, ge=0, le=600_000)
    ports: list[Annotated[int, Field(ge=1, le=65535)]] = Field(default_factory=list, max_length=200)


class ScanUpdateIn(BaseModel):
    scanned: int = Field(0, ge=0, le=4096)
    total: int = Field(0, ge=0, le=4096)
    final: bool = False
    error: Optional[str] = Field(None, max_length=2000)
    hosts: list[ScanHostIn] = Field(default_factory=list, max_length=4096)


@router.post("/self/network/scans/{scan_id}", summary="Progress or outcome of a network scan (endpoint token)")
async def network_scan_update(scan_id: str, body: ScanUpdateIn, ep: Endpoint = Depends(current_endpoint),
                              db: AsyncSession = Depends(get_db)) -> dict:
    from app.services import network_probe

    hosts = [{**h.model_dump(), "ip": str(h.ip)} for h in body.hosts]
    if not await network_probe.scan_update(db, ep, scan_id, body.scanned, body.total, body.final, body.error, hosts):
        raise HTTPException(status_code=404, detail="no such scan for this endpoint")
    return {"ok": True}


_Size = Annotated[int, Field(ge=0, le=2**60)]
_Ms = Annotated[float, Field(ge=0, le=600_000)]
_Percent = Annotated[float, Field(ge=0, le=100)]
_Rate = Annotated[float, Field(ge=0, le=1e15)]


class DiskIn(BaseModel):
    name: str = Field(..., max_length=200)
    used: _Size
    total: _Size


class ServiceIn(BaseModel):
    name: str = Field(..., max_length=100)
    state: Literal["running", "stopped", "changing", "missing", "unknown"]


class ProcessIn(BaseModel):
    name: str = Field(..., max_length=100)
    cpu: _Percent
    mem: _Size


class WifiIn(BaseModel):
    name: str = Field("", max_length=100)
    signal: int = Field(..., ge=0, le=100)
    rate: float = Field(0, ge=0, le=1e6)


class WayIn(BaseModel):
    gateway_ms: Optional[_Ms] = None
    internet_ms: Optional[_Ms] = None


class ComputerIn(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)

    always_on: bool = False
    os: str = Field("", max_length=200)
    uptime: int = Field(0, ge=0, le=2**40)
    cores: int = Field(0, ge=0, le=4096)
    cpu: Optional[_Percent] = None
    mem_used: _Size = 0
    mem_total: _Size = 0
    swap_used: _Size = 0
    swap_total: _Size = 0
    disks: list[DiskIn] = Field(default_factory=list, max_length=16)
    in_bps: Optional[_Rate] = None
    out_bps: Optional[_Rate] = None
    services: list[ServiceIn] = Field(default_factory=list, max_length=20)
    processes: list[ProcessIn] = Field(default_factory=list, max_length=10)
    wifi: Optional[WifiIn] = None
    way: Optional[WayIn] = None
    mbps: Optional[float] = Field(None, ge=0, le=1e6)


@router.post("/self/computer", summary="How the machine itself is doing (endpoint token)")
async def computer_report(body: ComputerIn, ep: Endpoint = Depends(current_endpoint), db: AsyncSession = Depends(get_db)) -> dict:
    from app.services import computers

    await computers.report(db, ep, body.model_dump())
    return {"ok": True}


class AppUseIn(BaseModel):
    device: Optional[IPv4Address] = None
    app: str = Field(..., pattern=r"^[a-z0-9]{1,30}$")


class AppsIn(BaseModel):
    uses: list[AppUseIn] = Field(default_factory=list, max_length=5000)


@router.post("/self/apps", summary="Cloud apps that were looked up (endpoint token)")
async def apps_report(body: AppsIn, ep: Endpoint = Depends(current_endpoint), db: AsyncSession = Depends(get_db)) -> dict:
    from app.services import cloud_apps

    await cloud_apps.report(db, ep, [u.model_dump() for u in body.uses])
    return {"ok": True}


class Package(BaseModel):
    name: str = Field(..., max_length=500)
    version: Optional[str] = Field(None, max_length=100)


class InventoryIn(BaseModel):
    packages: list[Package] = Field(default_factory=list, max_length=20000)


@router.post("/self/inventory", summary="Upload installed software (endpoint token)")
async def inventory(body: InventoryIn, ep: Endpoint = Depends(current_endpoint),
                    db: AsyncSession = Depends(get_db)) -> dict:
    from app.models.asset import Asset, AssetSoftware

    asset = (await db.execute(select(Asset).where(Asset.hostname == ep.hostname))).scalars().first()
    if asset is None:
        asset = Asset(id=str(uuid.uuid4()), hostname=ep.hostname, asset_type="endpoint",
                      ip_addresses=ep.ip_addresses or [], os_type=ep.os, os_version=ep.os_version)
        db.add(asset)
        await db.flush()
    else:
        asset.os_type, asset.os_version = ep.os, ep.os_version or asset.os_version
        asset.ip_addresses = ep.ip_addresses or asset.ip_addresses
        asset.last_seen = _now()
    await db.execute(delete(AssetSoftware).where(AssetSoftware.asset_id == asset.id))
    seen = set()
    for p in body.packages:
        key = (p.name, p.version)
        if key in seen:
            continue
        seen.add(key)
        db.add(AssetSoftware(id=str(uuid.uuid4()), asset_id=asset.id, name=p.name, version=p.version))
    await db.commit()
    return {"asset_id": asset.id, "packages": len(seen)}


# ---------------------------------------------------------------------------
# analyst-facing
# ---------------------------------------------------------------------------

async def _require_role(db: AsyncSession, username: str, role: str) -> None:
    if not await rbac_service.has_role(db, username, role):
        raise HTTPException(status_code=403, detail=f"{role} role required")


@router.get("", summary="Endpoint fleet")
async def list_endpoints(db: AsyncSession = Depends(get_db)) -> list:
    rows = (await db.execute(select(Endpoint).where(Endpoint.revoked == False)  # noqa: E712
                             .order_by(Endpoint.hostname))).scalars()
    return [endpoint_dict(e) for e in rows]


@router.get("/{endpoint_id}", summary="One endpoint with its recent commands")
async def get_endpoint(endpoint_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    ep = await db.get(Endpoint, endpoint_id)
    if ep is None:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    cmds = (await db.execute(select(EndpointCommand).where(EndpointCommand.endpoint_id == ep.id)
                             .order_by(EndpointCommand.created_at.desc()).limit(50))).scalars()
    return {**endpoint_dict(ep), "commands": [command_dict(c) for c in cmds]}


class ActionIn(BaseModel):
    reason: str = Field(..., min_length=3, max_length=2000)


@router.post("/{endpoint_id}/isolate", summary="Network-isolate the host (it keeps talking to SiemLess)")
async def isolate(endpoint_id: str, body: ActionIn, db: AsyncSession = Depends(get_db),
                  username: str = Depends(require_human)) -> dict:
    await _require_role(db, username, "analyst")
    ep = await db.get(Endpoint, endpoint_id)
    if ep is None:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    cmd = await queue_command(db, ep, "isolate", requested_by=username, reason=body.reason)
    return command_dict(cmd)


@router.post("/{endpoint_id}/unisolate", summary="Lift network isolation")
async def unisolate(endpoint_id: str, body: ActionIn, db: AsyncSession = Depends(get_db),
                    username: str = Depends(require_human)) -> dict:
    await _require_role(db, username, "analyst")
    ep = await db.get(Endpoint, endpoint_id)
    if ep is None:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    return command_dict(await queue_command(db, ep, "unisolate", requested_by=username, reason=body.reason))


@router.post("/{endpoint_id}/inventory", summary="Ask the agent for a fresh software inventory")
async def refresh_inventory(endpoint_id: str, db: AsyncSession = Depends(get_db),
                            username: str = Depends(require_human)) -> dict:
    await _require_role(db, username, "analyst")
    ep = await db.get(Endpoint, endpoint_id)
    if ep is None:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    return command_dict(await queue_command(db, ep, "inventory", requested_by=username))


@router.delete("/{endpoint_id}", summary="Revoke an endpoint (its token stops working immediately)")
async def revoke(endpoint_id: str, db: AsyncSession = Depends(get_db),
                 username: str = Depends(require_human)) -> dict:
    await _require_role(db, username, "admin")
    ep = await db.get(Endpoint, endpoint_id)
    if ep is None:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    ep.revoked = True
    if ep.token_id:
        await db.execute(delete(APIToken).where(APIToken.id == ep.token_id))
    await db.commit()
    return {"revoked": ep.id}
