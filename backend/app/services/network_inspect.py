"""
Inspecting a device: the agent asks it everything it tells anybody, and the answer is kept here.

Every word of it is written by the device, which may be hostile, so it is bounded and only ever shown as text.
"""
from __future__ import annotations

import gzip
import uuid
from datetime import timedelta
from functools import lru_cache
from pathlib import Path
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.endpoint import EndpointCommand
from app.models.network import NetworkDevice, NetworkInspection
from app.services import network_probe as probe

MAX_FACTS, MAX_PORTS, MAX_WAITING = 400, 1000, 4
TTL = timedelta(minutes=15)          # an agent gives up after ten
OUI = Path(__file__).resolve().parent.parent / "data" / "oui.gz"


@lru_cache
def _vendors() -> dict[str, str]:
    """The IEEE's public list of who was given which hardware addresses."""
    with gzip.open(OUI, "rt", encoding="utf-8") as f:
        return dict(line.rstrip("\n").split("\t", 1) for line in f)


def vendor(mac: Optional[str]) -> Optional[str]:
    if not mac or probe.private_mac(mac):  # made up by the device, so nobody was given it
        return None
    digits = mac.replace(":", "").lower()
    return next((v for n in (9, 7, 6) if (v := _vendors().get(digits[:n]))), None)


def waiting(i: NetworkInspection) -> bool:
    return i.status == "waiting" and i.asked_at > probe.now_utc() - TTL


def summary(i: Optional[NetworkInspection]) -> Optional[dict]:
    if i is None:
        return None
    status = "failed" if i.status == "waiting" and not waiting(i) else i.status
    return {"status": status, "error": i.error or ("The agent did not finish." if status != i.status else None),
            "asked_at": i.asked_at.isoformat(), "asked_by": i.asked_by, "every": i.every,
            "done_at": i.done_at.isoformat() if i.done_at else None, "ports": i.ports or [], "facts": i.facts or []}


async def start(db: AsyncSession, d: NetworkDevice, every: bool, by: str) -> NetworkInspection:
    ep, _ = await probe.ready(db, d.endpoint_id)  # locks the probe's row, so two requests come one after the other
    if not (ep.capabilities or {}).get("inspect"):
        raise probe.Refused(f"The agent on {probe.host_name(ep.hostname)} is too old for this. It needs version 1.8.0.")
    rows = (await db.execute(select(NetworkInspection).where(
        NetworkInspection.endpoint_id == ep.id, NetworkInspection.status == "waiting"))).scalars().all()
    busy = [r for r in rows if waiting(r)]
    if any(r.device_id == d.id for r in busy):
        raise probe.Refused("This device is being inspected already.")
    if len(busy) >= MAX_WAITING:
        raise probe.Refused("This probe has enough to do. Try again in a moment.")
    c = EndpointCommand(id=str(uuid.uuid4()), tenant_id=ep.tenant_id, endpoint_id=ep.id, kind="net_tool", status="pending",
                        requested_by=by[:255], created_at=probe.now_utc(),
                        params={"tool": "inspect", "target": d.ip_address, "every": every, "ports": []})
    db.add(c)
    i = await db.get(NetworkInspection, d.id)
    if i is None:
        i = NetworkInspection(device_id=d.id, tenant_id=ep.tenant_id, endpoint_id=ep.id, ports=[], facts=[], every=every)
        db.add(i)
    i.command_id, i.asked_at, i.asked_by, i.status, i.error = c.id, probe.now_utc(), by[:255], "waiting", None
    await db.commit()
    return i


async def finished(db: AsyncSession, c: EndpointCommand) -> None:
    """The agent's answer. What was known stays if it failed, or is about another device by now."""
    i = (await db.execute(select(NetworkInspection).where(
        NetworkInspection.command_id == c.id, NetworkInspection.endpoint_id == c.endpoint_id).with_for_update())).scalar_one_or_none()
    if i is None or i.status != "waiting":
        return
    r, d = c.result or {}, await db.get(NetworkDevice, i.device_id)
    x = r.get("details") if isinstance(r.get("details"), dict) else {}
    if not r.get("ok"):
        i.status, i.error = "failed", probe.clean(r.get("output"), 300) or "The agent could not do it."
        return
    mac = x.get("mac")
    if x.get("address") != (c.params or {}).get("target") or (
            d.mac_address and isinstance(mac, str) and mac.lower() != d.mac_address.lower()):
        i.status, i.error = "failed", "Another device has this address now. Scan the network again."
        return
    facts = []
    for f in (x.get("facts") if isinstance(x.get("facts"), list) else [])[:MAX_FACTS]:
        if isinstance(f, dict):
            s, l, v = (probe.clean(f.get(k), n) for k, n in (("section", 60), ("label", 60), ("value", 300)))
            if l and v:
                facts.append({"section": s or "Other", "label": l, "value": v})
    ports = x.get("ports") if isinstance(x.get("ports"), list) else []
    i.ports = sorted({p for p in ports if type(p) is int and 0 < p < 65536})[:MAX_PORTS]
    i.facts, i.every, i.status, i.done_at = facts, x.get("every") is True, "done", probe.now_utc()
