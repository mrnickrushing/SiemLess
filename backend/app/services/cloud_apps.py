"""
Cloud apps in use.

Agents recognize apps from a built-in list by the names that are looked up, and report only which ones. Which apps is the
whole record: no addresses, no other names, no times, only the day. A lookup does not prove that somebody used the app: a
page can load something from it. Installed software is compared with the same list.
"""
from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path
from typing import Optional

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alert import Alert
from app.models.asset import Asset, AssetSoftware
from app.models.computer import CloudApp, CloudAppUse
from app.models.endpoint import Endpoint
from app.models.network import NetworkDevice, NetworkProbe
from app.models.tenant_mixin import write_tenant
from app.services import network_probe as probes
from app.services.network_probe import _raise, host_name, label, now_utc

CATALOG = {a["id"]: a for a in json.loads((Path(__file__).parent.parent / "data" / "cloud_apps.json").read_text(encoding="utf-8"))}
KINDS = {"ai": "AI", "storage": "File storage", "transfer": "File transfer", "remote": "Remote access", "tunnel": "Tunnel or VPN",
         "chat": "Chat", "meetings": "Meetings", "office": "Mail and office", "work": "Projects and notes", "design": "Design",
         "code": "Development", "hosting": "Hosting", "customers": "Customers", "money": "Money", "people": "People", "access": "Sign-in"}
SENSITIVE = {"remote": "It lets people control a computer from elsewhere.", "tunnel": "It can carry traffic past the firewall.",
             "transfer": "It is often used to move files out."}
LEARNING = timedelta(days=1)     # what is seen at first is what is there, not what is new
KEEP = timedelta(days=30)


def installed(name: str) -> Optional[str]:
    """The app a piece of installed software belongs to."""
    n = name.lower().strip()
    for a in CATALOG.values():
        for s in a["software"]:
            if n == s or n.startswith(s + " ") or n in (f"{s}-desktop", f"{s}-client"):
                return a["id"]
    return None


async def report(db: AsyncSession, ep: Endpoint, uses: list[dict]) -> None:
    now = now_utc()
    today = now.date()
    # One report of an agent at a time.
    await db.execute(select(Endpoint.id).where(Endpoint.id == ep.id).with_for_update())
    probe = await db.get(NetworkProbe, ep.id)
    nets = [n for n in map(probes.private_network, (probe.networks if probe else None) or []) if n]
    seen = set()
    for u in uses:
        if u["app"] not in CATALOG or (u["device"] is not None and not any(u["device"] in n for n in nets)):
            continue
        seen.add(("" if u["device"] is None else str(u["device"]), u["app"]))
    if not seen:
        await db.commit()
        return
    fresh = {tuple(r) for r in (await db.execute(insert(CloudAppUse).values(
        [{"endpoint_id": ep.id, "tenant_id": ep.tenant_id, "device_ip": d, "app_id": a, "day": today} for d, a in sorted(seen)])
        .on_conflict_do_nothing().returning(CloudAppUse.device_ip, CloudAppUse.app_id))).all()}
    first = (await db.execute(select(func.min(CloudApp.first_seen)).where(CloudApp.tenant_id == ep.tenant_id))).scalar()
    ids = sorted({a for _, a in seen})
    unseen = insert(CloudApp).values([{"tenant_id": ep.tenant_id, "app_id": a, "state": "new", "first_seen": now} for a in ids])
    # An app that was decided about before anybody used it already has a row.
    new = set((await db.execute(unseen.on_conflict_do_update(
        index_elements=["tenant_id", "app_id"], set_={"first_seen": unseen.excluded.first_seen}, where=CloudApp.first_seen.is_(None))
        .returning(CloudApp.app_id))).scalars())
    states = {a: state for a, state in (await db.execute(select(CloudApp.app_id, CloudApp.state).where(
        CloudApp.tenant_id == ep.tenant_id, CloudApp.app_id.in_(ids)))).all()}
    names = await _names(db, ep)
    learning = first is None or first > now - LEARNING
    for a in ids:
        app, where = CATALOG[a], [d for d, x in sorted(fresh) if x == a]
        if states[a] == "blocked" and where:
            for d in where[:20]:
                await _raise(db, ep.tenant_id, f"cloud-app:{a}:{ep.id}:{d}", f"{app['name']} is not allowed, but {names(d)} looked it up",
                             f"{names(d)} looked up an address of {app['name']}. That does not prove somebody used it: a page can load "
                             "something from it.", "medium", [d] if d else [])
        elif a in new and not learning and states[a] == "new" and app["kind"] in SENSITIVE:
            who = ", ".join(names(d) for d in where[:10])
            await _raise(db, ep.tenant_id, f"cloud-app-new:{a}", f"New app: {app['name']}",
                         f"Seen for the first time, from {who}. {SENSITIVE[app['kind']]} Decide in Network, Cloud apps, whether it is allowed.",
                         "low", [d for d in where[:10] if d])
    await db.commit()


async def _names(db: AsyncSession, ep: Endpoint):
    devices = {d.ip_address: label(d) for d in (await db.execute(select(NetworkDevice).where(
        NetworkDevice.endpoint_id == ep.id).order_by(NetworkDevice.last_seen))).scalars()}
    return lambda ip: f"{devices[ip]} ({ip})" if ip in devices else ip or host_name(ep.hostname) or "a computer"


async def _installed(db: AsyncSession, tenant: str) -> dict[str, set[tuple[str, str]]]:
    """app -> the machines it is installed on."""
    words = sorted({s for a in CATALOG.values() for s in a["software"]})
    name = func.lower(AssetSoftware.name)
    q = (select(Endpoint.id, Endpoint.hostname, AssetSoftware.name).join(Asset, Asset.id == AssetSoftware.asset_id)
         .join(Endpoint, (Endpoint.hostname == Asset.hostname) & (Endpoint.tenant_id == Asset.tenant_id))
         .where(Endpoint.revoked.is_(False), Endpoint.tenant_id == tenant, name.op("~")("^(" + "|".join(w.replace(".", r"\.") for w in words) + ")( |-|$)")))
    out: dict[str, set[tuple[str, str]]] = {}
    for ep_id, host, software in (await db.execute(q)).all():
        a = installed(software)
        if a:
            out.setdefault(a, set()).add((ep_id, host_name(host) or ""))
    return out


async def listing(db: AsyncSession) -> dict:
    tenant, U = write_tenant(), CloudAppUse
    rows = {a.app_id: a for a in (await db.execute(select(CloudApp).where(CloudApp.tenant_id == tenant))).scalars()}
    uses = {a: (n, last) for a, n, last in (await db.execute(
        select(U.app_id, func.count(func.distinct(U.endpoint_id + "/" + U.device_ip)), func.max(U.day))
        .join(Endpoint, Endpoint.id == U.endpoint_id).where(U.tenant_id == tenant, Endpoint.revoked.is_(False)).group_by(U.app_id))).all()}
    on = await _installed(db, tenant)
    out = []
    for a in {*uses, *on, *(k for k, r in rows.items() if r.state != "new")}:
        app, r = CATALOG.get(a), rows.get(a)
        if app is None:
            continue  # no longer in the list
        n, last = uses.get(a, (0, None))
        out.append({"id": a, "name": app["name"], "kind": app["kind"], "kind_name": KINDS[app["kind"]], "why": SENSITIVE.get(app["kind"]),
                    "state": r.state if r else "new", "devices": n, "installed": len(on.get(a, ())), "last_day": last.isoformat() if last else None,
                    "first_seen": r.first_seen.isoformat() if r and r.first_seen else None})
    order = {"blocked": 0, "new": 1, "approved": 2}
    used = lambda x: x["devices"] + x["installed"]  # noqa: E731
    out.sort(key=lambda x: (order[x["state"]] if used(x) else 3, 0 if x["why"] else 1, -used(x), x["name"]))
    watching = (await db.execute(select(Endpoint.capabilities).where(Endpoint.revoked.is_(False), Endpoint.tenant_id == tenant))).scalars()
    return {"apps": out, "watching": sum(1 for c in watching if (c or {}).get("apps")), "known": len(CATALOG), "days": KEEP.days}


async def detail(db: AsyncSession, app_id: str) -> Optional[dict]:
    """Which devices. This is about people, so it takes an analyst."""
    app, tenant, U = CATALOG.get(app_id), write_tenant(), CloudAppUse
    if app is None:
        return None
    r = await db.get(CloudApp, (tenant, app_id))
    rows = (await db.execute(select(Endpoint, U.device_ip, func.count(), func.max(U.day)).join(U, U.endpoint_id == Endpoint.id).where(
        U.app_id == app_id, U.tenant_id == tenant, Endpoint.revoked.is_(False)).group_by(Endpoint.id, U.device_ip))).all()
    known: dict[tuple[str, str], NetworkDevice] = {}
    if rows:
        for d in (await db.execute(select(NetworkDevice).where(NetworkDevice.endpoint_id.in_({ep.id for ep, *_ in rows}))
                                   .order_by(NetworkDevice.last_seen))).scalars():
            known[(d.endpoint_id, d.ip_address)] = d
    devices = []
    for ep, ip, days, last in rows:
        d = known.get((ep.id, ip))
        devices.append({"endpoint_id": ep.id, "ip": ip or None, "device_id": d.id if d else None,
                        "label": label(d) if d else ip or host_name(ep.hostname), "days": days, "last_day": last.isoformat()})
    devices.sort(key=lambda x: (-x["days"], x["label"] or ""))
    on = (await _installed(db, tenant)).get(app_id, set())
    return {"id": app_id, "name": app["name"], "kind_name": KINDS[app["kind"]], "why": SENSITIVE.get(app["kind"]), "domains": app["domains"],
            "state": r.state if r else "new", "decided_by": r.decided_by if r else None,
            "decided_at": r.decided_at.isoformat() if r and r.decided_at else None,
            "first_seen": r.first_seen.isoformat() if r and r.first_seen else None, "days": KEEP.days, "devices": devices[:200],
            "installed": [{"endpoint_id": i, "label": h} for i, h in sorted(on, key=lambda x: x[1])][:200]}


async def decide(db: AsyncSession, app_id: str, state: str, by: str) -> bool:
    if app_id not in CATALOG:
        return False
    tenant, now = write_tenant(), now_utc()
    v = {"state": state, "decided_by": by[:255] if state != "new" else None, "decided_at": now if state != "new" else None}
    await db.execute(insert(CloudApp).values(tenant_id=tenant, app_id=app_id, **v)
                     .on_conflict_do_update(index_elements=["tenant_id", "app_id"], set_=v))
    if state == "approved":
        for a in (await db.execute(select(Alert).where(Alert.tenant_id == tenant, Alert.status == "open", (
                Alert.dedup_key == f"cloud-app-new:{app_id}") | Alert.dedup_key.startswith(f"cloud-app:{app_id}:", autoescape=True)))).scalars():
            note = f"{by} allowed {CATALOG[app_id]['name']}."
            a.status, a.resolved_at, a.notes = "resolved", now, f"{a.notes}\n{note}" if a.notes else note
    await db.commit()
    return True


async def clean_up(db: AsyncSession, today: Optional[date] = None) -> None:
    await db.execute(delete(CloudAppUse).where(CloudAppUse.day < (today or now_utc().date()) - KEEP))
