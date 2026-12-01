"""
Traffic by device and service.

The agent receives traffic summaries (NetFlow, IPFIX, sFlow) from the routers and switches in its own config, adds them up
and reports every five minutes. Whom devices talk to is only in there if that config says so. The same traffic passes
several routers, so what different exporters counted is never added together.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import delete, extract, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.endpoint import Endpoint
from app.models.network import NetworkDevice, NetworkExporter, NetworkFlow, NetworkTraffic
from app.services import network_probe as probes
from app.services.network_probe import BUCKET_SECONDS, HISTORY, SERVICES, label, now_utc

MAX_AGE = timedelta(hours=3)
MAX_EXPORTERS = 8
REMEMBERED = 48
TOP = 25
POINTS = 48
REST = "Everything else"
PROTOCOLS = {1: "Ping (ICMP)", 2: "Multicast (IGMP)", 6: "TCP", 17: "UDP", 47: "Tunnel (GRE)", 50: "VPN (IPsec)", 51: "VPN (IPsec)",
             58: "ICMPv6", 89: "Routing (OSPF)", 132: "SCTP"}
MORE = {67: "DHCP", 68: "DHCP", 69: "TFTP", 88: "Kerberos", 123: "Time (NTP)", 137: "NetBIOS", 138: "NetBIOS", 161: "SNMP",
        162: "SNMP", 465: "SMTP", 500: "VPN (IPsec)", 514: "Syslog", 853: "DNS (TLS)", 873: "rsync", 995: "POP3", 1194: "VPN (OpenVPN)",
        1900: "Discovery (SSDP)", 2055: "NetFlow", 3478: "Calls (STUN)", 3479: "Calls (STUN)", 3480: "Calls (Teams)", 4500: "VPN (IPsec)",
        5353: "Discovery (mDNS)", 5228: "Google push", 5223: "Apple push", 6343: "sFlow", 8801: "Zoom", 19302: "Calls (Google)",
        51820: "VPN (WireGuard)"}


def app_name(proto: int, port: int) -> str:
    """What a port is usually for. Inside an encrypted connection nobody can look, so a web app is just "Web (TLS)"."""
    if not proto and not port:
        return REST
    if not port:
        return PROTOCOLS.get(proto, f"IP protocol {proto}")
    if port == 443 and proto == 17:
        return "Web (QUIC)"
    name = SERVICES.get(port) or MORE.get(port)
    return name or f"{PROTOCOLS.get(proto, proto)} {port}"


async def report(db: AsyncSession, ep: Endpoint, report_id: str, age_s: int, seconds: int, peers: bool, exporters: list[dict]) -> None:
    probe = await probes._probe(db, ep)  # locked, so reports of one agent are handled one after the other
    nets = [n for n in map(probes.private_network, probe.networks or []) if n]
    now = now_utc()
    middle = now - min(timedelta(seconds=age_s), MAX_AGE) - timedelta(seconds=min(seconds, 3600) / 2)
    at = int(middle.timestamp())
    bucket = datetime.fromtimestamp(at - at % BUCKET_SECONDS, timezone.utc)
    known = {e.ip_address: e for e in (await db.execute(select(NetworkExporter).where(
        NetworkExporter.endpoint_id == ep.id))).scalars()}
    inside = lambda ip: any(ip in n for n in nets)  # noqa: E731
    for x in exporters:
        ip = str(x["exporter"])
        if not inside(x["exporter"]):
            continue
        e = known.get(ip)
        if e is None:
            if len(known) >= MAX_EXPORTERS:
                gone = [k for k, v in known.items() if v.reported_at < now - HISTORY]
                if not gone:
                    continue
                await db.delete(known.pop(gone[0]))
            e = known[ip] = NetworkExporter(endpoint_id=ep.id, tenant_id=ep.tenant_id, ip_address=ip, format="", reports=[], reported_at=now)
            db.add(e)
        if report_id in (e.reports or []):
            continue  # sent again because the answer got lost
        e.reports = [*(e.reports or []), report_id][-REMEMBERED:]
        e.format, e.sampled, e.peers, e.bad, e.reported_at = x["format"] or e.format, x["sampled"], peers, x["bad"], now
        key = {"endpoint_id": ep.id, "tenant_id": ep.tenant_id, "exporter": ip, "bucket": bucket}
        row = insert(NetworkTraffic).values(**key, bytes_in=x["in"], bytes_out=x["out"], internal=x["internal"], v6=x["v6"], other=x["other"])
        await db.execute(row.on_conflict_do_update(index_elements=["endpoint_id", "exporter", "bucket"], set_={
            c: getattr(NetworkTraffic, c) + row.excluded[c] for c in ("bytes_in", "bytes_out", "internal", "v6", "other")}))
        rows: dict[tuple, list[int]] = {}
        for r in x["rows"]:
            if not inside(r["device"]):
                continue
            k = (str(r["device"]), str(r["peer"]) if peers and r["peer"] else "", r["proto"], r["port"])
            have = rows.setdefault(k, [0, 0])
            have[0] += r["in"]
            have[1] += r["out"]
        if rows:
            many = insert(NetworkFlow).values([{**key, "device_ip": d, "peer_ip": p, "proto": pr, "port": po, "bytes_in": i, "bytes_out": o}
                                               for (d, p, pr, po), (i, o) in sorted(rows.items())])
            await db.execute(many.on_conflict_do_update(
                index_elements=["endpoint_id", "exporter", "bucket", "device_ip", "peer_ip", "proto", "port"],
                set_={c: getattr(NetworkFlow, c) + many.excluded[c] for c in ("bytes_in", "bytes_out")}))
    await db.commit()


async def view(db: AsyncSession, ep: Endpoint, hours: int, exporter: Optional[str], device: Optional[str]) -> dict:
    """What one exporter counted: over time, by device, by service and, if told, by peer."""
    T, F = NetworkTraffic, NetworkFlow
    now, step = now_utc(), max(hours * 3600 // POINTS, BUCKET_SECONDS)
    start = int((now - timedelta(hours=hours)).timestamp())
    since = datetime.fromtimestamp(start - start % step, timezone.utc)  # whole steps
    devices = {d.ip_address: d for d in (await db.execute(select(NetworkDevice).where(
        NetworkDevice.endpoint_id == ep.id).order_by(NetworkDevice.last_seen))).scalars()}
    name = lambda ip: label(devices[ip]) if ip in devices else ip  # noqa: E731
    all_ = (await db.execute(select(NetworkExporter).where(NetworkExporter.endpoint_id == ep.id))).scalars().all()
    totals = dict((await db.execute(select(T.exporter, func.sum(T.bytes_in + T.bytes_out + T.internal)).where(
        T.endpoint_id == ep.id, T.bucket >= since).group_by(T.exporter))).all())
    all_ = sorted(all_, key=lambda e: (-(totals.get(e.ip_address) or 0), e.ip_address))
    chosen = next((e for e in all_ if e.ip_address == exporter), all_[0] if all_ else None)
    out: dict = {"hours": hours, "exporter": chosen.ip_address if chosen else None, "device": None,
                 "exporters": [{"ip": e.ip_address, "label": name(e.ip_address), "format": e.format, "sampled": e.sampled, "peers": e.peers,
                                "bad": e.bad, "reported_at": e.reported_at.isoformat(),
                                "silent": e.reported_at < now - timedelta(minutes=20)} for e in all_],
                 "total": {"in": 0, "out": 0, "internal": 0, "v6": 0, "other": 0}, "series": [], "devices": [], "apps": [], "peers": []}
    out["step_s"] = step
    if chosen is None:
        return out
    slot = func.floor(extract("epoch", (T if device is None else F).bucket) / step).label("slot")
    mine = [F.endpoint_id == ep.id, F.exporter == chosen.ip_address, F.bucket >= since]
    n_in, n_out = func.sum(F.bytes_in), func.sum(F.bytes_out)
    if device is None:
        rows = (await db.execute(select(slot, func.sum(T.bytes_in), func.sum(T.bytes_out), func.sum(T.internal), func.sum(T.v6), func.sum(T.other))
                                 .where(T.endpoint_id == ep.id, T.exporter == chosen.ip_address, T.bucket >= since).group_by("slot").order_by("slot"))).all()
        for i, k in enumerate(("in", "out", "internal", "v6", "other"), 1):
            out["total"][k] = int(sum(r[i] for r in rows))
        out["devices"] = [{"ip": ip, "id": devices[ip].id if ip in devices else None, "label": name(ip), "in": int(i), "out": int(o)}
                          for ip, i, o in (await db.execute(select(F.device_ip, n_in, n_out).where(*mine).group_by(F.device_ip)
                                                            .order_by((n_in + n_out).desc(), F.device_ip).limit(TOP))).all()]
    else:
        out["device"] = {"ip": device, "id": devices[device].id if device in devices else None, "label": name(device)}
        mine.append(F.device_ip == device)
        rows = (await db.execute(select(slot, n_in, n_out).where(*mine).group_by("slot").order_by("slot"))).all()
        out["total"]["in"], out["total"]["out"] = int(sum(r[1] for r in rows)), int(sum(r[2] for r in rows))
    out["series"] = [{"at": datetime.fromtimestamp(int(r[0]) * step, timezone.utc).isoformat(), "in": int(r[1]), "out": int(r[2])} for r in rows]
    apps: dict[str, dict] = {}
    ports = (await db.execute(select(F.proto, F.port, n_in, n_out).where(*mine).group_by(F.proto, F.port)
                              .order_by((n_in + n_out).desc(), F.proto, F.port))).all()
    for proto, port, i, o in ports:
        a = apps.setdefault(app_name(proto, port), {"in": 0, "out": 0, "ports": []})
        a["in"], a["out"] = a["in"] + int(i), a["out"] + int(o)
        if port:
            a["ports"].append(f"{PROTOCOLS.get(proto, proto)} {port}")
    rest = apps.pop(REST, {"in": 0, "out": 0})
    ranked = sorted(apps.items(), key=lambda x: (-(x[1]["in"] + x[1]["out"]), x[0]))
    for _, v in ranked[TOP:]:
        rest["in"], rest["out"] = rest["in"] + v["in"], rest["out"] + v["out"]
    out["apps"] = [{"name": k, "ports": v["ports"][:6], "in": v["in"], "out": v["out"]} for k, v in ranked[:TOP]]
    if rest["in"] + rest["out"]:
        out["apps"].append({"name": REST, "ports": [], "in": rest["in"], "out": rest["out"]})
    if chosen.peers:
        out["peers"] = [{"ip": ip, "id": devices[ip].id if ip in devices else None, "label": name(ip), "in": int(i), "out": int(o)}
                        for ip, i, o in (await db.execute(select(F.peer_ip, n_in, n_out).where(*mine, F.peer_ip != "").group_by(F.peer_ip)
                                                          .order_by((n_in + n_out).desc(), F.peer_ip).limit(TOP))).all()]
    return out


async def clean(db: AsyncSession) -> None:
    for t in (NetworkTraffic, NetworkFlow):
        await db.execute(delete(t).where(t.bucket < func.now() - HISTORY))
