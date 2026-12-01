"""
Health of the machines agents run on: load, disks, services, Wi-Fi and how well they reach the internet.

An agent reports this only if its own config has a "computer" block, which also names the services. Nothing here reaches
out to a machine or changes anything on it. What a machine says about itself is bounded and cleaned, never trusted.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import delete, func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.computer import Computer, ComputerMetric
from app.models.endpoint import Endpoint
from app.services import remote
from app.services.network_probe import BUCKET_SECONDS, HISTORY, OFFLINE_AFTER, _minutes, _raise, clean, host_name, now_utc, recovered

HIGH_CPU, CALM_CPU = 95, 85      # percent
HIGH_MEM, CALM_MEM = 95, 90
HIGH_AFTER = 5                   # reports in a row, about ten minutes
STOPPED_AFTER = 3
STALE = timedelta(minutes=10)
FORGET = timedelta(days=30)
POINTS = 96
GB = 10 ** 9
SERIES = ("cpu", "mem", "signal", "in_bps", "out_bps", "gateway_ms", "internet_ms", "mbps")


def percent(used: int, total: int) -> float:
    return round(min(100.0, used / total * 100), 1) if total > 0 else 0.0


def is_full(d: dict, was: bool) -> bool:
    """A tenth of a large disk is a lot of space, so the percentage alone does not decide. Once full, it takes more to end."""
    p, free = percent(d["used"], d["total"]), max(0, d["total"] - d["used"])
    if was:
        return p >= 93 or (p >= 88 and free < 12 * GB)
    return p >= 95 or (p >= 90 and free < 10 * GB)


async def report(db: AsyncSession, ep: Endpoint, x: dict) -> None:
    now = now_utc()
    await db.execute(insert(Computer).values(
        endpoint_id=ep.id, tenant_id=ep.tenant_id, reported_at=now, disks=[], services=[], processes=[], full=[], stopped={})
        .on_conflict_do_nothing(index_elements=["endpoint_id"]))
    # Locked: reports of one machine are handled one after the other.
    c = (await db.execute(select(Computer).where(Computer.endpoint_id == ep.id).with_for_update()
                          .execution_options(populate_existing=True))).scalar_one()
    name = host_name(ep.hostname) or "A computer"
    if c.offline_since is not None:
        await recovered(db, ep.tenant_id, f"computer-offline:{ep.id}", f"{name} reports again, after {_minutes(c.offline_since)}.")
        c.offline_since = None
    if x["always_on"] and 0 < x["uptime"] < c.uptime_s:
        await _raise(db, ep.tenant_id, f"computer-restart:{ep.id}:{int(now.timestamp()) - x['uptime']}", f"{name} restarted",
                     f"{name} has been running for {_span(x['uptime'])}. Before that, it had been running for {_span(c.uptime_s)}.", "low", _ips(ep))
    way, wifi = x["way"] or {}, x["wifi"]
    c.reported_at, c.always_on, c.os_name, c.uptime_s, c.cores = now, x["always_on"], clean(x["os"], 100), x["uptime"], x["cores"]
    c.cpu, c.mem_used, c.mem_total, c.swap_used, c.swap_total = x["cpu"], x["mem_used"], x["mem_total"], x["swap_used"], x["swap_total"]
    c.in_bps, c.out_bps, c.gateway_ms, c.internet_ms = x["in_bps"], x["out_bps"], way.get("gateway_ms"), way.get("internet_ms")
    c.wifi = {"name": clean(wifi["name"], 64), "signal": wifi["signal"], "rate": wifi["rate"]} if wifi else None
    c.processes = [{"name": n, "cpu": p["cpu"], "mem": p["mem"]} for p in x["processes"] if (n := clean(p["name"], 60))]
    if x["mbps"] is not None:
        c.mbps, c.mbps_at = x["mbps"], now
    disks = {n: {"name": n, "used": min(d["used"], d["total"]), "total": d["total"]} for d in x["disks"] if (n := clean(d["name"], 200))}
    services = {n: {"name": n, "state": s["state"]} for s in x["services"] if (n := clean(s["name"], 100))}
    await _disks(db, ep, c, name, disks)
    await _services(db, ep, c, name, services)
    mem = percent(c.mem_used, c.mem_total) if c.mem_total else None
    c.high_cpu = await _load(db, ep, f"computer-cpu:{ep.id}", f"{name}: processor busy", c.cpu, c.high_cpu, HIGH_CPU, CALM_CPU, c)
    c.high_mem = await _load(db, ep, f"computer-mem:{ep.id}", f"{name}: memory almost full", mem, c.high_mem, HIGH_MEM, CALM_MEM, c)
    at = int(now.timestamp())
    row = insert(ComputerMetric).values(
        endpoint_id=ep.id, tenant_id=ep.tenant_id, bucket=datetime.fromtimestamp(at - at % BUCKET_SECONDS, timezone.utc), cpu=c.cpu, mem=mem,
        signal=wifi["signal"] if wifi else None, in_bps=c.in_bps, out_bps=c.out_bps, gateway_ms=c.gateway_ms, internet_ms=c.internet_ms, mbps=x["mbps"])
    await db.execute(row.on_conflict_do_update(index_elements=["endpoint_id", "bucket"], set_={
        k: func.coalesce(row.excluded[k], getattr(ComputerMetric, k)) for k in SERIES}))
    await db.commit()


def _ips(ep: Endpoint) -> list[str]:
    return [str(i)[:45] for i in (ep.ip_addresses or [])[:8]]


def _span(s: int) -> str:
    return f"{s // 60} min" if s < 7200 else f"{s // 3600} h" if s < 172800 else f"{s // 86400} days"


async def _disks(db: AsyncSession, ep: Endpoint, c: Computer, name: str, disks: dict[str, dict]) -> None:
    full = []
    for n, d in disks.items():
        was, key = n in (c.full or []), f"computer-disk:{ep.id}:{n}"[:255]
        if is_full(d, was):
            full.append(n)
            if not was:
                p, free = percent(d["used"], d["total"]), (d["total"] - d["used"]) / GB
                await _raise(db, ep.tenant_id, key, f"{name}: {n} is almost full", f"{n} on {name} is {p:g}% full, with {free:.1f} GB left.",
                             "high" if p >= 98 else "medium", _ips(ep))
        elif was:
            await recovered(db, ep.tenant_id, key, f"{n} has space again.")
    for n in set(c.full or []) - set(disks):
        await recovered(db, ep.tenant_id, f"computer-disk:{ep.id}:{n}"[:255], f"{n} is no longer there.")
    c.disks, c.full = list(disks.values()), full


async def _services(db: AsyncSession, ep: Endpoint, c: Computer, name: str, services: dict[str, dict]) -> None:
    before, stopped = c.stopped or {}, {}
    for n, s in services.items():
        key, count = f"computer-service:{ep.id}:{n}"[:255], before.get(n, 0)
        if s["state"] in ("stopped", "missing", "changing"):
            stopped[n] = min(count + 1, 1000)
            if stopped[n] == STOPPED_AFTER:
                why = {"missing": f"There is no service called {n} on {name}.", "changing": f"The service {n} on {name} does not come up."}
                await _raise(db, ep.tenant_id, key, f"{name}: {n} is not running", why.get(s["state"], f"The service {n} on {name} is stopped."),
                             "high", _ips(ep))
        elif s["state"] == "unknown":  # says nothing either way
            if count:
                stopped[n] = count
        elif count >= STOPPED_AFTER:
            await recovered(db, ep.tenant_id, key, f"{n} is running again.")
    for n in set(before) - set(services):
        if before[n] >= STOPPED_AFTER:
            await recovered(db, ep.tenant_id, f"computer-service:{ep.id}:{n}"[:255], f"The agent's config no longer names {n}.")
    c.services, c.stopped = list(services.values()), stopped


async def _load(db: AsyncSession, ep: Endpoint, key: str, title: str, value: Optional[float], count: int, high: float, calm: float, c: Computer) -> int:
    if value is None:
        return count
    if value >= high:
        count = min(count + 1, 1000)
        if count == HIGH_AFTER:
            await _raise(db, ep.tenant_id, key, title, f"At {value:.0f}% for about {HIGH_AFTER * 2} minutes.", "medium" if c.always_on else "low", _ips(ep))
        return count
    if count >= HIGH_AFTER:
        if value >= calm:
            return count  # not yet calm
        await recovered(db, ep.tenant_id, key, f"Down to {value:.0f}%.")
    return 0


def computer_dict(c: Computer, ep: Endpoint) -> dict:
    stopped = [n for n, k in (c.stopped or {}).items() if k >= STOPPED_AFTER]
    stale = c.reported_at < now_utc() - STALE
    problems = [f"{n} is not running" for n in stopped] + [f"{n} is almost full" for n in c.full or []]
    problems += ["processor busy"] if c.high_cpu >= HIGH_AFTER else []
    problems += ["memory almost full"] if c.high_mem >= HIGH_AFTER else []
    if c.offline_since:
        problems.insert(0, "stopped reporting")
    worst = max((percent(d["used"], d["total"]) for d in c.disks or []), default=None)
    return {"id": ep.id, "hostname": host_name(ep.hostname), "os": c.os_name, "always_on": c.always_on, "stale": stale,
            "reported_at": c.reported_at.isoformat(), "uptime_s": c.uptime_s, "cpu": c.cpu,
            "mem": percent(c.mem_used, c.mem_total) if c.mem_total else None, "disk": worst, "wifi": c.wifi, "isolated": ep.isolated,
            "problems": problems}


async def listing(db: AsyncSession) -> list[dict]:
    rows = (await db.execute(select(Computer, Endpoint).join(Endpoint, Endpoint.id == Computer.endpoint_id)
                             .where(Endpoint.revoked.is_(False)).order_by(Endpoint.hostname, Endpoint.id))).all()
    out = [computer_dict(c, ep) for c, ep in rows]
    return sorted(out, key=lambda x: (not x["problems"], x["stale"], x["hostname"] or ""))


async def detail(db: AsyncSession, endpoint_id: str, hours: int) -> Optional[dict]:
    row = (await db.execute(select(Computer, Endpoint).join(Endpoint, Endpoint.id == Computer.endpoint_id)
                            .where(Endpoint.id == endpoint_id, Endpoint.revoked.is_(False)))).first()
    if row is None:
        return None
    c, ep = row
    M, step = ComputerMetric, max(hours * 3600 // POINTS, BUCKET_SECONDS)
    start = int((now_utc() - timedelta(hours=hours)).timestamp())
    slot = func.floor(func.extract("epoch", M.bucket) / step).label("slot")
    rows = (await db.execute(select(slot, *(func.avg(getattr(M, k)) for k in SERIES)).where(
        M.endpoint_id == ep.id, M.bucket >= datetime.fromtimestamp(start - start % step, timezone.utc)).group_by("slot").order_by("slot"))).all()
    return {**computer_dict(c, ep), "cores": c.cores, "mem_used": c.mem_used, "mem_total": c.mem_total, "swap_used": c.swap_used,
            "swap_total": c.swap_total, "in_bps": c.in_bps, "out_bps": c.out_bps, "gateway_ms": c.gateway_ms, "internet_ms": c.internet_ms,
            "mbps": c.mbps, "mbps_at": c.mbps_at.isoformat() if c.mbps_at else None,
            "disks": [{**d, "percent": percent(d["used"], d["total"]), "full": d["name"] in (c.full or [])} for d in c.disks or []],
            "services": c.services or [], "processes": c.processes or [], "ip_addresses": _ips(ep), "agent_version": ep.agent_version,
            "remote": remote.offers(ep) is not None, "hours": hours, "step_s": step,
            "series": [{"at": datetime.fromtimestamp(int(r[0]) * step, timezone.utc).isoformat(),
                        **{k: round(float(v), 1) if v is not None else None for k, v in zip(SERIES, r[1:])}} for r in rows]}


async def sweep(db: AsyncSession) -> int:
    """Alert about servers that stopped reporting. Where the agent also watches networks, that is already alerted about."""
    cutoff, count = now_utc() - OFFLINE_AFTER, 0
    rows = (await db.execute(select(Computer, Endpoint).join(Endpoint, Endpoint.id == Computer.endpoint_id).where(
        Endpoint.revoked.is_(False), Computer.always_on.is_(True), Computer.offline_since.is_(None), Endpoint.last_seen < cutoff))).all()
    for _, ep in rows:
        caps = ep.capabilities or {}
        if caps.get("network") or not caps.get("computer"):
            continue
        ep_id, tenant, name, last, ips = ep.id, ep.tenant_id, host_name(ep.hostname), ep.last_seen, _ips(ep)
        claimed = (await db.execute(update(Computer).where(Computer.endpoint_id == ep_id, Computer.offline_since.is_(None))
                                    .values(offline_since=last).returning(Computer.endpoint_id)
                                    .execution_options(synchronize_session=False))).first()
        if claimed:
            await _raise(db, tenant, f"computer-offline:{ep_id}", f"{name} stopped reporting",
                         f"The agent on {name} has not been heard from since {last:%Y-%m-%d %H:%M} UTC. Its config says it is always on.", "high", ips)
            count += 1
    await db.commit()
    return count


async def clean_up(db: AsyncSession) -> None:
    await db.execute(delete(ComputerMetric).where(ComputerMetric.bucket < func.now() - HISTORY))
    # No longer in its agent's config, or gone. A server that went quiet stays, so that its alert can end by itself.
    await db.execute(delete(Computer).where(Computer.reported_at < func.now() - FORGET, Computer.offline_since.is_(None)))
