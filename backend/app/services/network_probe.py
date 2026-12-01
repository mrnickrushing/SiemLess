"""
Network discovery and monitoring through endpoint agents ("probes").

An agent becomes a probe when its own config lists networks. It is the only thing that contacts devices: the server
says which of those networks to scan and which devices to watch, and the agent refuses anything else. What comes back
(names, addresses) is written by whoever is on that network, so it is bounded here and never trusted.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import delete, func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alert import Alert
from app.models.asset import NetworkScan, NetworkScanHost
from app.models.endpoint import Endpoint, EndpointCommand
from app.models.network import NetworkDevice, NetworkMetric, NetworkProbe, NetworkSample
from app.models.outbox import OutboxMessage

logger = logging.getLogger(__name__)

PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
MIN_PREFIX = 20
MAX_WATCHED = 100          # per probe; the agent checks no more than this
MAX_DEVICES = 5000         # per probe
DOWN_AFTER = 3             # failed checks in a row (about three minutes)
OFFLINE_AFTER = timedelta(minutes=5)
SCAN_TTL = timedelta(minutes=35)
KEEP_SCANS = 50
HISTORY = timedelta(days=7)
BUCKET_SECONDS = 300
NEW_AT_ONCE = 5            # more new devices than this in one scan become one alert

SERVICES = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "Web", 110: "POP3", 111: "RPC", 135: "Windows RPC",
            139: "NetBIOS", 143: "IMAP", 389: "LDAP", 443: "Web (TLS)", 445: "File sharing (SMB)", 515: "Printer", 548: "AFP",
            554: "Camera (RTSP)", 587: "SMTP", 631: "Printer (IPP)", 636: "LDAPS", 993: "IMAPS", 1433: "SQL Server",
            1723: "PPTP", 1883: "MQTT", 2049: "NFS", 2375: "Docker", 3306: "MySQL", 3389: "Remote Desktop", 5060: "SIP",
            5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM", 6379: "Redis", 7547: "Router management", 8006: "Proxmox",
            8080: "Web", 8123: "Home Assistant", 8443: "Web (TLS)", 8883: "MQTT (TLS)", 9100: "Printer", 9200: "Elasticsearch",
            11211: "Memcached", 27017: "MongoDB", 32400: "Plex"}
RISKS = {21: "FTP sends passwords unencrypted.", 23: "Telnet sends everything unencrypted, passwords included.",
         1723: "PPTP is an outdated VPN that can be broken.", 2375: "Unprotected Docker control gives full access to the machine.",
         3389: "Remote Desktop is a common way in. Limit who can reach it.",
         5900: "VNC often has a weak password or none, and is usually unencrypted.",
         6379: "Redis often runs without a password.", 7547: "Router management (TR-069) should not be reachable from inside.",
         9200: "Elasticsearch often runs without a password.", 11211: "Memcached has no password.",
         27017: "MongoDB often runs without a password."}


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def private_network(cidr: str) -> Optional[ipaddress.IPv4Network]:
    """The network, if a probe could have it: private IPv4, at most a /20."""
    try:
        net = ipaddress.ip_network(str(cidr), strict=False)
    except ValueError:
        return None
    if net.version != 4 or net.prefixlen < MIN_PREFIX or not any(net.subnet_of(p) for p in PRIVATE):
        return None
    return net


def clean(text: Optional[str], limit: int) -> Optional[str]:
    """One printable line of text that came from the network."""
    out = "".join(c for c in str(text or "") if c.isprintable()).strip()[:limit]
    return out or None


def host_name(text: Optional[str]) -> Optional[str]:
    """A name a device or an agent gave itself. It ends up in alert titles, mails and chats."""
    return re.sub(r"[^A-Za-z0-9._-]", "", str(text or ""))[:255] or None


def private_mac(mac: Optional[str]) -> bool:
    """Phones and laptops make up an address per network, so it identifies them only there."""
    try:
        return bool(mac) and bool(int(mac[:2], 16) & 2)
    except ValueError:
        return False


def kind(ports: list[int]) -> str:
    p = set(ports)
    if p & {9100, 515, 631}:
        return "printer"
    if 554 in p:
        return "camera"
    if 8006 in p or p & {1433, 3306, 5432, 27017, 9200, 6379}:
        return "server"
    if p & {548, 2049} or {5000, 445} <= p:
        return "storage"
    if p & {135, 3389, 5985}:
        return "windows"
    if 53 in p and p & {80, 443}:
        return "router"
    if 22 in p:
        return "server"
    return "unknown"


def label(d: NetworkDevice) -> str:
    return d.name or d.hostname or d.ip_address


def device_dict(d: NetworkDevice) -> dict:
    from app.services import network_inspect

    ports = d.open_ports or []
    return {"id": d.id, "endpoint_id": d.endpoint_id, "label": label(d), "name": d.name, "hostname": d.hostname,
            "ip_address": d.ip_address, "mac_address": d.mac_address, "private_mac": private_mac(d.mac_address),
            "vendor": network_inspect.vendor(d.mac_address), "kind": kind(ports), "ports": [{"port": p, "service": SERVICES.get(p)} for p in ports],
            "risks": [{"port": p, "why": RISKS[p]} for p in ports if p in RISKS],
            "online": d.online, "latency_ms": d.latency_ms, "known": d.known, "watched": d.watched,
            "watch_port": d.watch_port, "down_since": d.down_since.isoformat() if d.down_since else None,
            "first_seen": d.first_seen.isoformat(), "last_seen": d.last_seen.isoformat()}


def scan_dict(s: NetworkScan) -> dict:
    return {"id": s.id, "endpoint_id": s.endpoint_id, "cidr": s.target_cidr, "status": s.status, "error": s.error,
            "created_by": s.created_by, "created_at": s.created_at.isoformat() if s.created_at else None,
            "finished_at": s.finished_at.isoformat() if s.finished_at else None, "scanned": s.hosts_scanned,
            "total": s.hosts_total, "devices": s.hosts_up, "open_ports": s.open_ports}


# ---------------------------------------------------------------------------
# alerts
# ---------------------------------------------------------------------------

async def _raise(db: AsyncSession, tenant: str, key: str, title: str, text: str, severity: str, ips: list[str]) -> None:
    from app.services import push

    active = (await db.execute(select(Alert).where(
        Alert.dedup_key == key, Alert.tenant_id == tenant, Alert.status.in_(("open", "investigating"))).limit(1))).scalars().first()
    if active is not None:
        active.hit_count = (active.hit_count or 1) + 1
        return
    alert = Alert(id=uuid.uuid4(), tenant_id=tenant, title=title[:500], description=text, severity=severity, status="open",
                  hit_count=1, dedup_key=key, event_ids=[], source_ips=ips)
    db.add(alert)
    await db.flush()
    push.enqueue_alert(db, alert)
    db.add(OutboxMessage(kind="alert_notification", payload={"alert_id": str(alert.id)}))  # e-mail, Slack, webhook


async def recovered(db: AsyncSession, tenant: str, key: str, note: str) -> None:
    """Close the alert about a problem that went away, unless somebody is already on it."""
    for a in (await db.execute(select(Alert).where(
            Alert.dedup_key == key, Alert.tenant_id == tenant, Alert.status.in_(("open", "investigating"))))).scalars():
        a.notes = f"{a.notes}\n{note}" if a.notes else note
        if a.status == "open":
            a.status, a.resolved_at = "resolved", now_utc()


def _minutes(since: datetime) -> str:
    m = max(1, round((now_utc() - since).total_seconds() / 60))
    return f"{m} min" if m < 120 else f"{m // 60} h"


# ---------------------------------------------------------------------------
# what the agent reports
# ---------------------------------------------------------------------------

async def _probe(db: AsyncSession, ep: Endpoint) -> NetworkProbe:
    await db.execute(insert(NetworkProbe).values(
        endpoint_id=ep.id, tenant_id=ep.tenant_id, networks=[], baselined=[], scan_queued={}, outages=[])
        .on_conflict_do_nothing(index_elements=["endpoint_id"]))
    # Locked: a report and a finished scan of the same probe are handled one after the other.
    return (await db.execute(select(NetworkProbe).where(NetworkProbe.endpoint_id == ep.id).with_for_update()
                             .execution_options(populate_existing=True))).scalar_one()


async def _sample(db: AsyncSession, ep: Endpoint, subject: str, up: bool, ms: float) -> None:
    now = int(now_utc().timestamp())
    bucket = datetime.fromtimestamp(now - now % BUCKET_SECONDS, timezone.utc)
    row = insert(NetworkSample).values(subject_id=subject, bucket=bucket, endpoint_id=ep.id, tenant_id=ep.tenant_id,
                                       ok=int(up), failed=int(not up), total_ms=ms if up else 0)
    await db.execute(row.on_conflict_do_update(index_elements=["subject_id", "bucket"], set_={
        "ok": NetworkSample.ok + row.excluded.ok, "failed": NetworkSample.failed + row.excluded.failed,
        "total_ms": NetworkSample.total_ms + row.excluded.total_ms}))


async def report(db: AsyncSession, ep: Endpoint, networks: list[str], internet: Optional[dict], checks: list[dict]) -> dict:
    """One round of a probe. Answers with what to watch in the next one."""
    probe, now = await _probe(db, ep), now_utc()
    probe.networks = list(dict.fromkeys(str(n) for n in map(private_network, networks[:16]) if n))
    probe.reported_at = now
    if probe.offline_since is not None:
        await recovered(db, ep.tenant_id, f"network-probe:{ep.id}",
                         f"{host_name(ep.hostname)} reports again, after {_minutes(probe.offline_since)}.")
        probe.offline_since = None
    if internet is not None:
        probe.internet_up, probe.internet_latency_ms = internet["up"], internet["latency_ms"]
        await _sample(db, ep, ep.id, internet["up"], internet["latency_ms"])
        fresh = [{"start": o["start"].isoformat(), "end": o["end"].isoformat()} for o in internet["outages"]
                 if o["start"] < o["end"]]
        if fresh:
            probe.outages = (list(reversed(fresh)) + list(probe.outages or []))[:20]
    results = {c["id"]: c for c in checks}
    watched = (await db.execute(select(NetworkDevice).where(
        NetworkDevice.endpoint_id == ep.id, NetworkDevice.watched.is_(True)).order_by(NetworkDevice.id))).scalars().all()
    for d in watched:
        if d.id in results:
            await _checked(db, ep, d, results[d.id]["up"], results[d.id]["latency_ms"])
    await _expire_scans(db, ep.id)
    await _schedule(db, ep, probe)
    plan = {"checks": [{"id": d.id, "ip": d.ip_address, "port": d.watch_port or 0} for d in watched[:MAX_WATCHED]]}
    await db.commit()
    return plan


async def _checked(db: AsyncSession, ep: Endpoint, d: NetworkDevice, up: bool, ms: float) -> None:
    await _sample(db, ep, d.id, up, ms)
    key = f"network-down:{d.id}"
    if up:
        if d.down_since is not None:
            await recovered(db, ep.tenant_id, key, f"{label(d)} is back, after {_minutes(d.down_since)}.")
        d.failures, d.down_since, d.online, d.last_seen = 0, None, True, now_utc()
        d.latency_ms = ms or d.latency_ms
        return
    d.failures += 1
    if d.failures >= DOWN_AFTER and d.down_since is None:
        d.down_since, d.online = now_utc(), False
        what = f"Port {d.watch_port} on {label(d)}" if d.watch_port else label(d)
        await _raise(db, ep.tenant_id, key, f"{what} is down",
                     f"{what} ({d.ip_address}) did not answer {DOWN_AFTER} checks in a row from {host_name(ep.hostname)}.",
                     "high", [d.ip_address])


async def _expire_scans(db: AsyncSession, endpoint_id: str) -> None:
    await db.execute(update(NetworkScan).where(
        NetworkScan.endpoint_id == endpoint_id, NetworkScan.status.in_(("queued", "running")),
        NetworkScan.created_at < now_utc() - SCAN_TTL).values(
            status="failed", error="The agent did not finish this scan.", finished_at=now_utc()))


async def _active_scan(db: AsyncSession, endpoint_id: str) -> bool:
    return (await db.execute(select(NetworkScan.id).where(
        NetworkScan.endpoint_id == endpoint_id, NetworkScan.status.in_(("queued", "running"))).limit(1))).first() is not None


async def _schedule(db: AsyncSession, ep: Endpoint, probe: NetworkProbe) -> None:
    if not probe.scan_interval_hours or await _active_scan(db, ep.id):
        return
    last, due = probe.scan_queued or {}, now_utc() - timedelta(hours=probe.scan_interval_hours)
    for cidr in probe.networks:
        at = last.get(cidr)
        if at is None or datetime.fromisoformat(at) <= due:
            await _queue_scan(db, ep, probe, cidr, "schedule", None)
            return  # one at a time


async def _queue_scan(db: AsyncSession, ep: Endpoint, probe: NetworkProbe, cidr: str, by: str,
                      ports: Optional[list[int]]) -> NetworkScan:
    scan = NetworkScan(id=str(uuid.uuid4()), tenant_id=ep.tenant_id, endpoint_id=ep.id, target_cidr=cidr, ports=ports or [],
                       status="queued", created_by=by, created_at=now_utc(), hosts_scanned=0, hosts_up=0, open_ports=0,
                       hosts_total=ipaddress.ip_network(cidr).num_addresses)
    db.add(scan)
    db.add(EndpointCommand(id=str(uuid.uuid4()), tenant_id=ep.tenant_id, endpoint_id=ep.id, kind="net_scan", status="pending",
                           requested_by=by, params={"scan_id": scan.id, "cidr": cidr, "ports": ports or []}))
    probe.scan_queued = {**{k: v for k, v in (probe.scan_queued or {}).items() if k in probe.networks},
                         **({cidr: now_utc().isoformat()} if cidr in probe.networks else {})}
    return scan


class Refused(ValueError):
    """The request cannot be carried out; the message is for the person who made it."""


async def ready(db: AsyncSession, endpoint_id: str) -> tuple[Endpoint, NetworkProbe]:
    from app.routers.endpoints import online

    ep = await db.get(Endpoint, endpoint_id)
    if ep is None or ep.revoked or (await db.get(NetworkProbe, ep.id)) is None:
        raise LookupError
    if not online(ep):
        raise Refused(f"{host_name(ep.hostname)} is offline.")
    if ep.isolated:
        raise Refused(f"{host_name(ep.hostname)} is isolated, so it reaches nothing.")
    return ep, await _probe(db, ep)


async def ask_wifi(db: AsyncSession, endpoint_id: str, by: str):
    """Asks for the Wi-Fi a probe has in reach. It tells where the probe is, so only the latest answer is kept."""
    from app.models.endpoint import EndpointCommand

    ep, _ = await ready(db, endpoint_id)
    if not (ep.capabilities or {}).get("wifi"):
        raise Refused(f"{host_name(ep.hostname)} does not show its Wi-Fi. It needs agent 1.8.0 and \"wifi\": true in its own config.")
    for old in (await db.execute(select(EndpointCommand).where(
            EndpointCommand.endpoint_id == ep.id, EndpointCommand.kind == "net_tool").order_by(
            EndpointCommand.created_at.desc()).limit(500))).scalars():
        if (old.params or {}).get("tool") == "wifi":
            await db.delete(old)
    c = EndpointCommand(id=str(uuid.uuid4()), tenant_id=ep.tenant_id, endpoint_id=ep.id, kind="net_tool", status="pending",
                        requested_by=by[:255], created_at=now_utc(), params={"tool": "wifi", "target": "", "ports": []})
    db.add(c)
    await db.commit()
    return c


def stations(details: dict) -> list[dict]:
    """What the agent sent, bounded: anybody in reach chooses a Wi-Fi name."""
    def num(v, most):
        return v if type(v) is int and 0 < v <= most else None

    found = details.get("stations")
    return [{"ssid": clean(x.get("ssid"), 32) or None, "bssid": clean(x.get("bssid"), 17), "security": clean(x.get("security"), 60),
             "channel": num(x.get("channel"), 233), "mhz": num(x.get("mhz"), 7200), "signal": num(x.get("signal"), 100),
             "joined": x.get("joined") is True}
            for x in (found if isinstance(found, list) else [])[:200] if isinstance(x, dict)]


async def start_scan(db: AsyncSession, endpoint_id: str, cidr: str, ports: Optional[list[int]], by: str) -> NetworkScan:
    ep, probe = await ready(db, endpoint_id)
    net = private_network(cidr)
    if net is None or not any(net.subnet_of(ipaddress.ip_network(n)) for n in probe.networks):
        raise Refused("That is not one of the networks in this agent's config.")
    await _expire_scans(db, ep.id)
    if await _active_scan(db, ep.id):
        raise Refused("A scan is already running.")
    scan = await _queue_scan(db, ep, probe, str(net), by, ports)
    await db.commit()
    return scan


async def scan_update(db: AsyncSession, ep: Endpoint, scan_id: str, scanned: int, total: int, final: bool,
                      error: Optional[str], hosts: list[dict]) -> bool:
    probe = await _probe(db, ep)
    scan = (await db.execute(select(NetworkScan).where(
        NetworkScan.id == scan_id, NetworkScan.endpoint_id == ep.id).with_for_update())).scalar_one_or_none()
    if scan is None:
        return False
    if scan.status not in ("queued", "running"):
        return True  # it was given up on, or this is a repeat
    now = now_utc()
    scan.started_at = scan.started_at or now
    scan.hosts_scanned, scan.hosts_total = scanned, total or scan.hosts_total
    if not final:
        scan.status = "running"
    elif error:
        scan.status, scan.error, scan.finished_at = "failed", clean(error, 500), now
    else:
        await _found(db, ep, probe, scan, hosts)
        scan.status, scan.finished_at = "completed", now
    if final:
        old = (await db.execute(select(NetworkScan.id).where(NetworkScan.endpoint_id == ep.id)
                                .order_by(NetworkScan.created_at.desc()).offset(KEEP_SCANS))).scalars().all()
        if old:
            await db.execute(delete(NetworkScan).where(NetworkScan.id.in_(old)))
    await db.commit()
    return True


async def _found(db: AsyncSession, ep: Endpoint, probe: NetworkProbe, scan: NetworkScan, hosts: list[dict]) -> None:
    net, now = ipaddress.ip_network(scan.target_cidr), now_utc()
    devices = (await db.execute(select(NetworkDevice).where(NetworkDevice.endpoint_id == ep.id)
                                .order_by(NetworkDevice.last_seen))).scalars().all()
    by_ident, by_ip = {d.ident: d for d in devices}, {d.ip_address: d for d in devices}  # latest at an address wins
    # The first scan of a network is what is there, not what is new.
    first = not any(net.subnet_of(ipaddress.ip_network(n)) for n in probe.baselined or [])
    new, seen, count, ips = [], set(), len(devices), set()
    for h in hosts:
        ip = h["ip"]
        if ip in ips or ipaddress.ip_address(ip) not in net:
            continue
        ips.add(ip)
        mac = h["mac"]
        there = by_ip.get(ip)
        d = by_ident.get(f"mac:{mac}") if mac else there
        if d is None and mac and there is not None and there.mac_address is None:
            d, there.ident = there, f"mac:{mac}"
            by_ident[there.ident] = there  # seen before, only without its hardware address
        ports = sorted(set(h["ports"]))
        if d is None:
            if count >= MAX_DEVICES:
                continue
            count += 1
            d = NetworkDevice(id=str(uuid.uuid4()), tenant_id=ep.tenant_id, endpoint_id=ep.id,
                              ident=f"mac:{mac}" if mac else f"ip:{ip}", ip_address=ip, first_seen=now, watched=False,
                              known=first or ip in (ep.ip_addresses or []), failures=0, open_ports=[])
            if not mac and d.ident in by_ident:
                d.ident = f"ip:{ip}:{d.id[:8]}"  # the device that used to be here has moved to another address
            db.add(d)
            by_ident[d.ident] = d
            if not d.known:
                new.append(d)
        if d.id in seen:
            continue
        seen.add(d.id)
        d.ip_address, d.mac_address = ip, mac or d.mac_address
        d.hostname = host_name(h["hostname"]) or d.hostname
        if not scan.ports:
            d.open_ports = ports
        else:  # a scan of chosen ports says nothing about the others
            d.open_ports = sorted({p for p in d.open_ports or [] if p not in scan.ports} | set(ports))
        d.latency_ms = h["latency_ms"] or d.latency_ms
        d.last_seen = now
        if d.down_since is None:  # only its own check ends an outage
            d.online = True
        db.add(NetworkScanHost(id=str(uuid.uuid4()), tenant_id=ep.tenant_id, scan_id=scan.id, ip_address=ip,
                               hostname=d.hostname, status="up", latency_ms=h["latency_ms"], open_ports=ports,
                               services=[{"port": p, "protocol": "tcp", "service": SERVICES.get(p, "unknown")} for p in ports],
                               mac_address=mac, scanned_at=now))
        scan.open_ports += len(ports)
    for d in devices:
        if d.id not in seen and not d.watched and ipaddress.ip_address(d.ip_address) in net:
            d.online = False
    scan.hosts_up = len(seen)
    if first:
        probe.baselined = [*(probe.baselined or []), str(net)]
    await db.flush()
    if new and probe.alert_new:
        await _announce(db, ep, scan, new)


async def _announce(db: AsyncSession, ep: Endpoint, scan: NetworkScan, new: list[NetworkDevice]) -> None:
    if len(new) > NEW_AT_ONCE:
        await _raise(db, ep.tenant_id, f"network-new:{scan.id}", f"{len(new)} new devices on {scan.target_cidr}",
                     "Seen for the first time by " + (host_name(ep.hostname) or "a probe") + ": "
                     + ", ".join(f"{label(d)} ({d.ip_address})" for d in new[:50]), "medium", [d.ip_address for d in new[:50]])
        return
    for d in new:
        extra = " It uses a private hardware address, as phones and laptops do." if private_mac(d.mac_address) else ""
        ports = ", ".join(str(p) for p in d.open_ports) or "none found"
        await _raise(db, ep.tenant_id, f"network-new:{d.id}", f"New device on {scan.target_cidr}: {label(d)}",
                     f"{d.ip_address} ({d.mac_address or 'hardware address unknown'}) was seen for the first time by "
                     f"{host_name(ep.hostname)}. Open ports: {ports}.{extra}",
                     "low" if private_mac(d.mac_address) else "medium", [d.ip_address])


async def history(db: AsyncSession, subject: str, since: timedelta = timedelta(days=1)) -> list[dict]:
    rows = (await db.execute(select(NetworkSample).where(
        NetworkSample.subject_id == subject, NetworkSample.bucket >= now_utc() - since).order_by(NetworkSample.bucket))).scalars()
    return [{"at": r.bucket.isoformat(), "ok": r.ok, "failed": r.failed,
             "ms": round(r.total_ms / r.ok, 1) if r.ok else None} for r in rows]


# ---------------------------------------------------------------------------
# what nobody reports: a probe that went quiet
# ---------------------------------------------------------------------------

async def sweep(db: AsyncSession) -> int:
    """Alert about probes that stopped reporting. Runs on every replica; one statement decides which of them alerts."""
    cutoff, count = now_utc() - OFFLINE_AFTER, 0
    rows = (await db.execute(select(NetworkProbe, Endpoint).join(Endpoint, Endpoint.id == NetworkProbe.endpoint_id).where(
        Endpoint.revoked.is_(False), Endpoint.isolated.is_(False), NetworkProbe.offline_since.is_(None),
        Endpoint.last_seen < cutoff))).all()
    for probe, ep in rows:
        if not (ep.capabilities or {}).get("network"):
            continue  # its config no longer lists networks
        if (ep.capabilities or {}).get("roams"):
            continue  # it travels and sleeps: that it went quiet means nothing
        ep_id, tenant, name, last = ep.id, ep.tenant_id, host_name(ep.hostname), ep.last_seen
        claimed = (await db.execute(update(NetworkProbe).where(
            NetworkProbe.endpoint_id == ep_id, NetworkProbe.offline_since.is_(None)).values(offline_since=last)
            .returning(NetworkProbe.endpoint_id).execution_options(synchronize_session=False))).first()
        if claimed:
            await _raise(db, tenant, f"network-probe:{ep_id}", f"{name} stopped reporting",
                         f"The agent on {name} has not been heard from since {last:%Y-%m-%d %H:%M} UTC. Its network may have "
                         "lost power or its internet connection. Devices there are not being watched.", "high", [])
            count += 1
    await db.commit()
    return count


async def sweep_loop() -> None:
    from app.database import AsyncSessionLocal
    from app.services import cloud_apps, computers, network_traffic, remote

    # After the server itself was away, give the probes time to report before calling them offline.
    await asyncio.sleep(OFFLINE_AFTER.total_seconds())
    rounds = 0
    while True:
        try:
            async with AsyncSessionLocal() as db:
                await sweep(db)
                await computers.sweep(db)
                await remote.tidy(db)
                if rounds % 60 == 0:
                    await db.execute(delete(NetworkSample).where(NetworkSample.bucket < func.now() - HISTORY))
                    await db.execute(delete(NetworkMetric).where(NetworkMetric.bucket < func.now() - HISTORY))
                    await network_traffic.clean(db)
                    await computers.clean_up(db)
                    await cloud_apps.clean_up(db)
                    await remote.clean_up(db)
                    await db.commit()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Network probe sweep failed: %s", exc)
        rounds += 1
        await asyncio.sleep(60)
