"""
Device health over SNMP, and the map of what is connected to what.

The agent reads the devices named in its own config, with credentials that stay there. This module never contacts a
device and never learns a community or a password. Everything a device says about itself or its neighbours can be made
up by that device, so it is bounded and cleaned here, and the map says how it knows each connection.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.endpoint import Endpoint
from app.models.network import NetworkCve, NetworkDevice, NetworkHealth, NetworkMetric, NetworkProbe
from app.services import network_probe as probes
from app.services.network_probe import clean, host_name, label, now_utc

HIGH_CPU, CALM_CPU = 90, 80      # percent
HIGH_MEM, CALM_MEM = 95, 90
HIGH_AFTER = 5                   # reports in a row, about ten minutes
SILENT_AFTER = 5
MAX_WATCHED_PORTS = 64
TICK_WRAP = 2 ** 32 // 100       # seconds until sysUpTime starts over
STALE = timedelta(minutes=10)
MAP_LEAVES = 1000


async def _device(db: AsyncSession, ep: Endpoint, ip: str) -> Optional[NetworkDevice]:
    D = NetworkDevice
    d = (await db.execute(select(D).where(D.endpoint_id == ep.id, D.ip_address == ip)
                          .order_by(D.last_seen.desc()).limit(1))).scalars().first()
    if d is not None:
        return d
    taken = (await db.execute(select(D.id).where(D.endpoint_id == ep.id))).scalars().all()
    if len(taken) >= probes.MAX_DEVICES:
        return None
    ident = f"ip:{ip}"
    d_id = str(uuid.uuid4())
    if (await db.execute(select(D.id).where(D.endpoint_id == ep.id, D.ident == ident))).first():
        ident = f"ip:{ip}:{d_id[:8]}"
    # Somebody wrote this address into the agent's config, so it is not a stranger.
    d = D(id=d_id, tenant_id=ep.tenant_id, endpoint_id=ep.id, ident=ident, ip_address=ip, known=True, watched=False,
          online=True, failures=0, open_ports=[], first_seen=now_utc(), last_seen=now_utc())
    db.add(d)
    await db.flush()
    return d


async def report(db: AsyncSession, ep: Endpoint, ip: str, error: Optional[str], data: Optional[dict]) -> bool:
    """What one device answered, or that it did not."""
    await probes._probe(db, ep)  # locked, so scans and other reports of this probe wait
    d = await _device(db, ep, ip)
    if d is None:
        return False
    now = now_utc()
    await db.execute(insert(NetworkHealth).values(
        device_id=d.id, endpoint_id=ep.id, tenant_id=ep.tenant_id, reported_at=now, ports=[], watched_ports=[], ports_down={},
        neighbours=[], learned={}).on_conflict_do_nothing(index_elements=["device_id"]))
    h = (await db.execute(select(NetworkHealth).where(NetworkHealth.device_id == d.id).with_for_update()
                          .execution_options(populate_existing=True))).scalar_one()
    h.reported_at = now
    if data is None:
        await _silent(db, ep, d, h, clean(error, 300) or "The device did not answer.")
    else:
        await _answered(db, ep, d, h, data, now)
    await db.commit()
    return True


async def _silent(db: AsyncSession, ep: Endpoint, d: NetworkDevice, h: NetworkHealth, error: str) -> None:
    h.error, h.failures = error, h.failures + 1
    # Below the limit the count starts over. Beyond it there is an alert, which a later normal reading has to close.
    h.high_cpu, h.high_mem = (n if n >= HIGH_AFTER else 0 for n in (h.high_cpu, h.high_mem))
    # A device that is down already has its own alert, and one that never answered is a matter of its settings.
    if h.failures == SILENT_AFTER and h.answered_at is not None and d.down_since is None:
        await probes._raise(db, ep.tenant_id, f"network-snmp:{d.id}", f"{label(d)} stopped answering SNMP",
                            f"{label(d)} ({d.ip_address}) has not answered {host_name(ep.hostname)} since "
                            f"{h.answered_at:%Y-%m-%d %H:%M} UTC: {error}. Its load and ports are not being watched.",
                            "medium", [d.ip_address])


async def _answered(db: AsyncSession, ep: Endpoint, d: NetworkDevice, h: NetworkHealth, data: dict, now: datetime) -> None:
    if h.failures >= SILENT_AFTER:
        await probes.recovered(db, ep.tenant_id, f"network-snmp:{d.id}", f"{label(d)} answers SNMP again.")
    before, was = h.answered_at, h.uptime_s
    h.error, h.failures, h.answered_at = None, 0, now
    h.sys_name, h.descr = host_name(data["name"]), clean(data["descr"], 500)
    h.object_id, h.services = data["object_id"] or None, data["services"]
    h.model, h.firmware, h.serial = (clean(data[k], 100) for k in ("model", "firmware", "serial"))
    h.uptime_s, h.cpu, h.mem_used, h.mem_total = data["uptime"], data["cpu"], data["mem_used"], data["mem_total"]
    if h.mem_total is None or h.mem_used is None or h.mem_used > h.mem_total:
        h.mem_used = h.mem_total = None
    d.hostname = d.hostname or h.sys_name
    if d.down_since is None:
        d.online = True
    d.last_seen = now
    if before is not None and was is not None and h.uptime_s < was and was < TICK_WRAP - 86400:
        await probes._raise(db, ep.tenant_id, f"network-restart:{d.id}", f"{label(d)} restarted",
                            f"{label(d)} ({d.ip_address}), or at least its SNMP service, restarted. It had been running for "
                            f"{_span(was)}.", "low", [d.ip_address])
    h.high_cpu = await _load(db, ep, d, h.high_cpu, h.cpu, HIGH_CPU, CALM_CPU, "cpu", "processor")
    h.high_mem = await _load(db, ep, d, h.high_mem, memory(h), HIGH_MEM, CALM_MEM, "mem", "memory")
    ports = []
    names: set[str] = set()
    for p in data["ports"]:
        name = clean(p["name"], 100) or f"Port {p['index']}"
        if name in names:  # what a person chose to watch is remembered by name, so it has to be one port's
            name = f"{name} #{p['index']}"
        names.add(name)
        ports.append({**p, "name": name, "alias": clean(p["alias"], 100)})
    if data["mapped"]:
        _remap(h, data, ports, now)
    await _ports(db, ep, d, h, ports, now)
    h.ports = ports
    await _measure(db, ep, d, h, now)


async def _load(db: AsyncSession, ep: Endpoint, d: NetworkDevice, count: int, value: Optional[float], high: int, calm: int,
                key: str, what: str) -> int:
    if value is None:
        return count
    key = f"network-{key}:{d.id}"
    if value >= high:
        if count + 1 == HIGH_AFTER:
            await probes._raise(db, ep.tenant_id, key, f"{label(d)}: {what} at {value:.0f}%",
                                f"The {what} of {label(d)} ({d.ip_address}) has been above {high}% for about ten minutes.",
                                "medium", [d.ip_address])
        return min(count + 1, 1_000_000)
    if value < calm:
        if count >= HIGH_AFTER:
            await probes.recovered(db, ep.tenant_id, key, f"The {what} is back to {value:.0f}%.")
        return 0
    return count if count >= HIGH_AFTER else 0


def _remap(h: NetworkHealth, data: dict, ports: list[dict], now: datetime) -> None:
    index = {p["index"] for p in ports}
    new = [{"port": n["port"], "protocol": n["protocol"], "name": host_name(n["name"]), "mac": n["mac"],
            "ip": n["ip"], "remote_port": clean(n["remote_port"], 100), "descr": clean(n["descr"], 255)} for n in data["neighbours"]]
    # A cable that was pulled takes its neighbour along. Until the port is back, the map keeps showing what was there. That
    # includes the round in which it happened: what the port led to decides whether anybody is told.
    up_before = {p["name"] for p in h.ports or [] if p["up"]}
    gone = {p["index"] for p in ports if p["enabled"] and not p["up"] and (p["name"] in (h.ports_down or {}) or p["name"] in up_before)}
    kept = [n for n in h.neighbours or [] if n["port"] in gone and not any(x["port"] == n["port"] for x in new)]
    h.neighbours = (new + kept)[:256]
    learned: dict[str, list[str]] = {}
    for x in data["learned"]:
        if x["port"] in index:
            learned.setdefault(str(x["port"]), []).append(x["mac"])
    h.learned, h.mapped_at = learned, now


async def _ports(db: AsyncSession, ep: Endpoint, d: NetworkDevice, h: NetworkHealth, ports: list[dict], now: datetime) -> None:
    """Alert when a port that matters goes down: one a person chose, or one that leads to another network device."""
    up_before = {p["name"] for p in h.ports or [] if p["up"]}
    matters = set(h.watched_ports or []) | {p["name"] for p in ports if any(n["port"] == p["index"] for n in h.neighbours or [])}
    down, seen = {}, {p["name"]: p for p in ports}
    for name, p in seen.items():
        was = (h.ports_down or {}).get(name)
        if p["up"] or not p["enabled"] or (name not in matters and was is None):
            continue
        if was is None and name not in up_before:
            continue  # it was down when this started, so nothing happened
        since, told = was or [now.isoformat(), False]
        if was is not None and not told:  # down twice in a row
            told = True
            far = next((n["name"] or n["ip"] or n["mac"] for n in h.neighbours or [] if n["port"] == p["index"]), None)
            await probes._raise(db, ep.tenant_id, f"network-port:{d.id}:{p['index']}", f"{label(d)}: port {name} is down",
                                f"Port {name}{' (' + p['alias'] + ')' if p['alias'] else ''} of {label(d)} ({d.ip_address}) "
                                f"lost its connection{' to ' + far if far else ''}.", "high", [d.ip_address])
        down[name] = [since, told]
    for name, (since, told) in (h.ports_down or {}).items():
        if told and name not in down:
            p = seen.get(name) or next((x for x in h.ports or [] if x["name"] == name), None)
            if p is not None:
                why = "is back" if p["up"] and name in seen else "was switched off or removed"
                await probes.recovered(db, ep.tenant_id, f"network-port:{d.id}:{p['index']}",
                                       f"Port {name} {why}, after {probes._minutes(datetime.fromisoformat(since))}.")
    h.ports_down = down


async def _measure(db: AsyncSession, ep: Endpoint, d: NetworkDevice, h: NetworkHealth, now: datetime) -> None:
    t = int(now.timestamp())
    bucket = datetime.fromtimestamp(t - t % probes.BUCKET_SECONDS, timezone.utc)
    m = await db.get(NetworkMetric, (d.id, bucket))
    if m is None:
        m = NetworkMetric(device_id=d.id, bucket=bucket, tenant_id=ep.tenant_id, ports={})
        db.add(m)
    top = lambda a, b: b if a is None else a if b is None else max(a, b)  # noqa: E731  (the highest of the five minutes)
    m.cpu, m.mem = top(m.cpu, h.cpu), top(m.mem, memory(h))
    traffic = dict(m.ports or {})
    for p in h.ports:
        if p["in_bps"] is not None and p["out_bps"] is not None and (p["in_bps"] or p["out_bps"]):
            old = traffic.get(str(p["index"]), [0, 0])
            traffic[str(p["index"])] = [max(old[0], round(p["in_bps"])), max(old[1], round(p["out_bps"]))]
    m.ports = traffic


def kind(d: NetworkDevice, h: Optional[NetworkHealth]) -> str:
    """What it looks like. A device that switches or routes says so, which beats guessing by its ports."""
    what = probes.kind(d.open_ports or [])
    if h is not None and what in ("unknown", "server"):
        return "router" if h.services & 4 else "switch" if h.services & 2 or h.learned else what
    return what


def memory(h: NetworkHealth) -> Optional[float]:
    return round(h.mem_used / h.mem_total * 100, 1) if h.mem_total and h.mem_used is not None else None


def _span(seconds: int) -> str:
    return f"{seconds // 86400} days" if seconds >= 172800 else f"{seconds // 3600} h" if seconds >= 7200 else f"{seconds // 60} min"


# ---------------------------------------------------------------------------
# what people see
# ---------------------------------------------------------------------------

def stale(h: NetworkHealth) -> bool:
    return h.answered_at is None or h.answered_at < now_utc() - STALE


def problems(h: NetworkHealth) -> list[str]:
    out = []
    if h.answered_at is None:
        return ["Does not answer SNMP"] if h.error else []
    if h.failures >= SILENT_AFTER or stale(h):
        return ["Stopped answering SNMP"]
    if h.high_cpu >= HIGH_AFTER:
        out.append("Processor load was high" if h.cpu is None else f"Processor at {h.cpu:.0f}%")
    if h.high_mem >= HIGH_AFTER:
        mem = memory(h)
        out.append("Memory use was high" if mem is None else f"Memory at {mem:.0f}%")
    down = [n for n, (_, told) in (h.ports_down or {}).items() if told]
    if len(down) > 2:
        out.append(f"{len(down)} ports down")
    else:
        out += [f"Port {n} is down" for n in down]
    return out


async def cve_counts(db: AsyncSession, ids: list[str]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for device_id, severity, exploited in (await db.execute(select(
            NetworkCve.device_id, NetworkCve.severity, NetworkCve.exploited).where(
            NetworkCve.device_id.in_(ids), NetworkCve.ignored.is_(False)))).all():
        c = out.setdefault(device_id, {"total": 0, "exploited": 0, "critical": 0, "high": 0})
        c["total"] += 1
        c["exploited"] += exploited
        if severity in c:
            c[severity] += 1
    return out


def summary(h: Optional[NetworkHealth], cves: Optional[dict]) -> Optional[dict]:
    """For lists."""
    if h is None:
        return None
    return {"cpu": h.cpu, "mem": memory(h), "stale": stale(h), "problems": problems(h), "cves": cves,
            "cve_state": h.cve_state}


async def detail(db: AsyncSession, d: NetworkDevice, h: NetworkHealth) -> dict:
    from app.services import network_cve

    since = now_utc() - timedelta(days=1)
    rows = (await db.execute(select(NetworkMetric.bucket, NetworkMetric.cpu, NetworkMetric.mem).where(
        NetworkMetric.device_id == d.id, NetworkMetric.bucket >= since).order_by(NetworkMetric.bucket))).all()
    leads: dict[int, list] = {}
    for n in h.neighbours or []:
        leads.setdefault(n["port"], []).append(n["name"] or n["ip"] or n["mac"])
    ports = [{**p, "watched": p["name"] in (h.watched_ports or []), "down_since": (h.ports_down.get(p["name"]) or [None])[0],
              "neighbours": [x for x in leads.get(p["index"], []) if x], "learned": len((h.learned or {}).get(str(p["index"]), []))}
             for p in h.ports or []]
    cves = (await db.execute(select(NetworkCve).where(NetworkCve.device_id == d.id))).scalars().all()
    cves = sorted(cves, key=lambda c: (c.ignored, not c.exploited, not c.versioned, c.conditional, -(c.score or 0), c.cve_id))
    product, why = network_cve.identify(h)
    return {"reported_at": h.reported_at.isoformat(), "answered_at": h.answered_at.isoformat() if h.answered_at else None,
            "stale": stale(h), "error": h.error, "problems": problems(h), "name": h.sys_name, "descr": h.descr, "model": h.model,
            "firmware": h.firmware, "serial": h.serial, "uptime_s": h.uptime_s, "cpu": h.cpu, "mem": memory(h),
            "mem_used": h.mem_used, "mem_total": h.mem_total, "ports": ports,
            "history": [{"at": b.isoformat(), "cpu": c, "mem": m} for b, c, m in rows],
            "cve": {"product": product, "product_name": network_cve.readable(product), "why": why, "given": bool(h.product),
                    "state": h.cve_state, "at": h.cve_at.isoformat() if h.cve_at else None, "partial": h.cve_partial,
                    "outdated": bool(h.cve_product and h.cve_product != product),
                    "items": [{"id": c.cve_id, "score": c.score, "severity": c.severity, "description": c.description,
                               "published": c.published, "exploited": c.exploited, "versioned": c.versioned,
                               "conditional": c.conditional, "ignored": c.ignored} for c in cves]}}


async def traffic(db: AsyncSession, d: NetworkDevice, index: int) -> list[dict]:
    rows = (await db.execute(select(NetworkMetric.bucket, NetworkMetric.ports).where(
        NetworkMetric.device_id == d.id, NetworkMetric.bucket >= now_utc() - timedelta(days=1))
        .order_by(NetworkMetric.bucket))).all()
    out = []
    for bucket, ports in rows:
        i, o = (ports or {}).get(str(index), (0, 0))
        out.append({"at": bucket.isoformat(), "in": i, "out": o})
    return out


# ---------------------------------------------------------------------------
# the map
# ---------------------------------------------------------------------------

async def topology(db: AsyncSession, ep: Endpoint, probe: NetworkProbe) -> dict:
    """A tree of what is connected to what, as far as anything says so.

    Each connection carries how it is known: "reported" (a device named its neighbour), "seen" (a switch has exactly this
    one address on the port), "shared" (several addresses on one port, so there is something in between, or they are
    behind an access point), and "unknown" (on the network, place unknown).
    """
    devices = (await db.execute(select(NetworkDevice).where(NetworkDevice.endpoint_id == ep.id))).scalars().all()
    health = {h.device_id: h for h in (await db.execute(select(NetworkHealth).where(
        NetworkHealth.endpoint_id == ep.id))).scalars()}
    cves = await cve_counts(db, list(health))
    by_id = {d.id: d for d in devices}
    by_ip = {d.ip_address: d.id for d in sorted(devices, key=lambda d: d.last_seen)}
    by_mac = {d.mac_address: d.id for d in devices if d.mac_address}
    by_name: dict[str, Optional[str]] = {}
    for i, h in health.items():
        for p in h.ports or []:
            if p["mac"]:
                by_mac.setdefault(p["mac"], i)
        if h.sys_name:
            k = h.sys_name.lower()
            by_name[k] = None if k in by_name else i  # two of the same name identify nobody

    links: dict[tuple, dict] = {}
    extra: dict[str, dict] = {}  # neighbours no scan has found

    def connect(a: str, port: Optional[int], b: str, how: str, far: Optional[str] = None) -> None:
        if a == b:
            return
        key = tuple(sorted((a, b)))
        p = next((x for x in health[a].ports or [] if x["index"] == port), None) if a in health else None
        if key in links:
            if p and links[key]["a"] == b and how == "reported":
                links[key]["far_port"] = p["name"]  # the other end's own word for its port
        else:
            links[key] = {"a": a, "b": b, "how": how, "port": p["name"] if p else None, "far_port": far,
                          "up": bool(p["up"]) if p else True, "speed": p["speed"] if p else 0,
                          "in_bps": p["in_bps"] if p else None, "out_bps": p["out_bps"] if p else None}

    behind: dict[tuple[str, int], Optional[str]] = {}  # a port that leads to another network device
    for i in sorted(health):
        for n in health[i].neighbours or []:
            to = by_mac.get(n["mac"]) or by_ip.get(n["ip"]) or (by_name.get(n["name"].lower()) if n["name"] else None)
            if to is None and not (n["name"] or n["ip"] or n["mac"]):
                continue
            if to is None:
                to = "x:" + (n["mac"] or n["ip"] or n["name"])
                extra[to] = {"label": n["name"] or n["ip"] or n["mac"], "ip": n["ip"], "mac": n["mac"]}
            connect(i, n["port"], to, "reported", n["remote_port"])
            # A neighbour that knows its own addresses places them itself. Otherwise all one can say is "behind it".
            behind[(i, n["port"])] = None if to in health and health[to].learned else to

    # An address shows up on every switch between here and there. It belongs where the fewest share its port.
    best: dict[str, tuple] = {}
    for i in sorted(health):
        for port, macs in (health[i].learned or {}).items():
            via = behind.get((i, int(port)), i)
            if via is None:
                continue
            for m in macs:
                to = by_mac.get(m)
                if to and to != i and to != via and (m not in best or len(macs) < best[m][0]):
                    best[m] = (len(macs), via, int(port), to)
    placed = {x for k in links for x in k}
    for m, (n, i, port, to) in sorted(best.items(), key=lambda x: (x[1][3] not in health, x[1][0], x[0])):
        if to in health and i in placed and to in placed:
            continue  # both are on the map already, and not necessarily next to each other
        if to in health or to not in placed:
            connect(i, port, to, "seen" if n == 1 and i in health and (i, port) not in behind else "shared")
            placed |= {i, to}

    near: dict[str, list[str]] = {}
    for a, b in links:
        near.setdefault(a, []).append(b)
        near.setdefault(b, []).append(a)

    def routes(i: str) -> tuple:
        h, d = health.get(i), by_id.get(i)
        router = bool(h and h.services & 4) or bool(d and probes.kind(d.open_ports or []) == "router")
        return (not router, -len(near.get(i, [])), i)

    def node(i: str) -> dict:
        d, h = by_id.get(i), health.get(i)
        if d is None:
            return {"id": i, "device_id": None, "label": extra[i]["label"], "ip": extra[i]["ip"], "kind": "unknown", "state": "unknown",
                    "problems": [], "cves": None, "managed": False}
        state = "down" if d.down_since else "new" if not d.known else "online" if d.online else "offline"
        return {"id": i, "device_id": i, "label": label(d), "ip": d.ip_address, "kind": kind(d, h), "state": state,
                "problems": problems(h) if h else [], "cves": cves.get(i), "managed": h is not None}

    nodes, seen, tree_links = [], set(), []

    def visit(root: str) -> None:
        queue = [(root, None, None, 0)]
        seen.add(root)
        while queue:
            i, parent, link, depth = queue.pop(0)
            nodes.append({**node(i), "parent": parent, "depth": depth, "link": link})
            for j in sorted(near.get(i, []), key=lambda x: (x not in health, routes(x))):
                if j not in seen:
                    seen.add(j)
                    tree_links.append(tuple(sorted((i, j))))
                    queue.append((j, i, _link(links[tuple(sorted((i, j)))], i), depth + 1))

    for i in sorted((i for i in near if i in health or i in by_id), key=routes):
        if i not in seen and (i in health):
            visit(i)
    loose = [i for i, h in health.items() if i not in seen and h.answered_at is not None]
    for i in sorted(loose, key=routes):
        visit(i)
    others = sorted((d for d in devices if d.id not in seen),
                    key=lambda d: tuple(int(x) for x in d.ip_address.split(".")))
    unplaced = [{**node(d.id), "parent": None, "depth": 0, "link": None} for d in others[:MAP_LEAVES]]
    loops = [{"from": k[0], "to": k[1], **_link(v, v["a"])} for k, v in links.items() if k not in tree_links]
    at = [h.mapped_at for h in health.values() if h.mapped_at]
    return {"probe": host_name(ep.hostname), "networks": probe.networks or [], "nodes": nodes, "unplaced": unplaced,
            "hidden": max(0, len(others) - MAP_LEAVES), "loops": loops, "managed": len(health),
            "mapped_at": max(at).isoformat() if at else None}


def _link(link: dict, start: str) -> dict:
    """The connection as seen from one end. Traffic is the reporting port's, so it turns around with it."""
    fwd = link["a"] == start
    return {"how": link["how"], "port": link["port"] if fwd else link["far_port"], "far_port": link["far_port"] if fwd else link["port"],
            "up": link["up"], "speed": link["speed"], "out_bps": link["out_bps"] if fwd else link["in_bps"],
            "in_bps": link["in_bps"] if fwd else link["out_bps"]}
