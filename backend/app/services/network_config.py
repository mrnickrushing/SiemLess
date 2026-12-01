"""
Versions of device configurations, and what changed between them.

The agent logs in to the devices in its own config and keeps the complete backups on its own host. It sends a copy whose
passwords and keys it has removed, so that a change can be seen here without anything worth stealing being stored here.
The text is written by whoever configures the device and is never treated as anything but text.
"""
from __future__ import annotations

import asyncio
import hashlib
import uuid
from collections import Counter
from datetime import timedelta
from typing import Optional

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.endpoint import Endpoint, EndpointCommand
from app.models.network import NetworkBackup, NetworkConfig, NetworkDevice
from app.services import network_probe as probes
from app.services.network_health import _device
from app.services.network_probe import clean, label, now_utc

KEEP = 50                    # versions of a device
FAILED_AFTER = 3             # tries in a row, about three hours
MAX_CHANGES = 400            # lines, beyond which two versions are not compared line by line
MAX_LINES = 20_000
CONTEXT = 3
WAITING = timedelta(minutes=3)


def tidy(text: str) -> str:
    """Printable lines, however they were separated."""
    lines = ["".join(c for c in line if c == "\t" or c.isprintable()).rstrip() for line in text.split("\n")]
    return "\n".join(lines).strip("\n") + "\n"


def compare(a: list[str], b: list[str], limit: int = MAX_CHANGES) -> Optional[list[tuple[str, int, int]]]:
    """
    The shortest way from one version to the other (Myers), as ("=", i, j), ("-", i, j) and ("+", i, j), or None if it takes
    more than `limit` changes. Bounded, because the lines come from a device: difflib can take minutes on lines made for it.
    """
    if max(len(a), len(b)) > MAX_LINES:
        return None
    start = 0
    while start < min(len(a), len(b)) and a[start] == b[start]:
        start += 1
    end = 0
    while end < min(len(a), len(b)) - start and a[-1 - end] == b[-1 - end]:
        end += 1
    n, m = len(a) - start - end, len(b) - start - end
    if abs(n - m) > limit:
        return None
    v, trace, found = {1: 0}, [], None
    for d in range(min(n + m, limit) + 1):
        trace.append(dict(v))
        for k in range(-d, d + 1, 2):
            x = v.get(k + 1, -1) if k == -d or (k != d and v.get(k - 1, -1) < v.get(k + 1, -1)) else v.get(k - 1, -1) + 1
            y = x - k
            if x < 0 or x > n or y > m:
                v[k] = -10 ** 9
                continue
            while x < n and y < m and a[start + x] == b[start + y]:
                x, y = x + 1, y + 1
            v[k] = x
            if x == n and y == m:
                found = d
                break
        if found is not None:
            break
    if found is None:
        return None
    steps, x, y = [], n, m
    for d in range(found, 0, -1):
        v, k = trace[d], x - y
        down = k == -d or (k != d and v.get(k - 1, -1) < v.get(k + 1, -1))
        px = v[k + 1] if down else v[k - 1]
        py = px - (k + 1 if down else k - 1)
        while x > (px if down else px + 1) and y > (py + 1 if down else py):
            x, y = x - 1, y - 1
            steps.append(("=", start + x, start + y))
        if down:
            y -= 1
            steps.append(("+", start + x, start + y))
        else:
            x -= 1
            steps.append(("-", start + x, start + y))
    while x > 0:
        x, y = x - 1, y - 1
        steps.append(("=", start + x, start + y))
    return ([("=", i, i) for i in range(start)] + steps[::-1]
            + [("=", len(a) - end + i, len(b) - end + i) for i in range(end)])


def counts(a: str, b: str) -> tuple[int, int]:
    """Lines added and removed."""
    old, new = a.splitlines(), b.splitlines()
    steps = compare(old, new)
    if steps is None:
        x, y = Counter(old), Counter(new)
        return sum((y - x).values()), sum((x - y).values())
    return sum(s[0] == "+" for s in steps), sum(s[0] == "-" for s in steps)


def heading(lines: list[str], i: int) -> Optional[str]:
    """The line a nested line belongs to, so that a change says where it is."""
    depth = len(lines[i]) - len(lines[i].lstrip())
    if not lines[i].strip() or not depth:
        return None
    for j in range(i - 1, max(-1, i - 2000), -1):
        if lines[j].strip() and len(lines[j]) - len(lines[j].lstrip()) == 0:
            return lines[j]
    return None


def hunks(a: str, b: str) -> Optional[list[dict]]:
    old, new = a.splitlines(), b.splitlines()
    steps = compare(old, new)
    if steps is None:
        return None
    changed = [i for i, s in enumerate(steps) if s[0] != "="]
    out: list[dict] = []
    until = -1
    for i in changed:
        if i <= until:
            continue
        last = i
        while True:  # changes that are close together are shown together
            near = [j for j in changed if last < j <= last + 2 * CONTEXT]
            if not near:
                break
            last = near[-1]
        first, until = max(0, i - CONTEXT), last
        part = steps[first:last + CONTEXT + 1]
        op, x, y = steps[i]
        lines, at = (old, x) if op == "-" else (new, y)
        head = heading(lines, at)
        shown = [old[s[1]] if s[0] != "+" else new[s[2]] for s in part]
        out.append({"line": part[0][2] + 1, "under": head if head not in shown else None,
                    "lines": [{"op": s[0], "text": t} for s, t in zip(part, shown)]})
    return out


async def report(db: AsyncSession, ep: Endpoint, ip: str, kind: str, error: Optional[str], text: Optional[str]) -> bool:
    """A device's configuration as it is now, or why it could not be had."""
    await probes._probe(db, ep)  # locked, so other reports of this probe wait
    d = await _device(db, ep, ip)
    if d is None:
        return False
    now = now_utc()
    b = await db.get(NetworkBackup, d.id)
    if b is None:
        b = NetworkBackup(device_id=d.id, endpoint_id=ep.id, tenant_id=ep.tenant_id, type=kind, reported_at=now, failures=0, alerted=False)
        db.add(b)
    if b.type != kind:  # the agent's config names another type, so what there is cannot be compared with
        await db.execute(delete(NetworkConfig).where(NetworkConfig.device_id == d.id))
    b.reported_at, b.type, b.command_id = now, kind, None
    key = f"network-backup:{d.id}"
    if text is None or not text.strip():
        b.error, b.failures = clean(error, 300) or "The device sent nothing.", b.failures + 1
        if b.failures >= FAILED_AFTER and b.ok_at is not None and d.down_since is None and not b.alerted:
            b.alerted = True
            await probes._raise(db, ep.tenant_id, key, f"{label(d)}: its configuration cannot be backed up",
                                f"The last {b.failures} tries to back up {label(d)} ({d.ip_address}) failed: {b.error}. Changes to its "
                                "configuration are not being noticed.", "medium", [d.ip_address])
        await db.commit()
        return True
    if b.alerted:
        await probes.recovered(db, ep.tenant_id, key, "Backing it up works again.")
    b.alerted = False
    was_ok, b.error, b.failures, b.ok_at = b.ok_at, None, 0, now
    text = tidy(text)
    sha = hashlib.sha256(text.encode()).hexdigest()
    last = (await db.execute(select(NetworkConfig).where(NetworkConfig.device_id == d.id)
                             .order_by(NetworkConfig.created_at.desc()).limit(1))).scalars().first()
    if last is None or last.sha256 != sha:
        added, removed = await asyncio.to_thread(counts, last.text, text) if last else (None, None)
        version = NetworkConfig(id=str(uuid.uuid4()), device_id=d.id, tenant_id=ep.tenant_id, sha256=sha, text=text, added=added,
                                removed=removed, created_at=now)
        db.add(version)
        await db.flush()
        if last:
            lines = " and ".join(x for x in (f"{added} added" if added else "", f"{removed} removed" if removed else "") if x)
            await probes._raise(db, ep.tenant_id, f"network-config:{d.id}:{version.id}", f"{label(d)}: configuration changed",
                                f"The configuration of {label(d)} ({d.ip_address}) changed between {was_ok:%Y-%m-%d %H:%M} and "
                                f"{now:%Y-%m-%d %H:%M} UTC. Lines: {lines or 'reordered'}. Open the device to see them.",
                                "medium", [d.ip_address])
        old = (await db.execute(select(NetworkConfig.id).where(NetworkConfig.device_id == d.id)
                                .order_by(NetworkConfig.created_at.desc()).offset(KEEP))).scalars().all()
        if old:
            await db.execute(delete(NetworkConfig).where(NetworkConfig.id.in_(old)))
    await db.commit()
    return True


async def back_up_now(db: AsyncSession, d: NetworkDevice, by: str) -> None:
    ep, _ = await probes.ready(db, d.endpoint_id)
    b = (await db.execute(select(NetworkBackup).where(NetworkBackup.device_id == d.id).with_for_update())).scalar_one_or_none()
    if b is None:
        raise probes.Refused("The agent does not back up this device.")
    if not (await _waiting(db, [b])):
        c = EndpointCommand(id=str(uuid.uuid4()), tenant_id=ep.tenant_id, endpoint_id=ep.id, kind="net_config", status="pending",
                            requested_by=by[:255], created_at=now_utc(), params={"target": d.ip_address})
        db.add(c)
        b.command_id = c.id
    await db.commit()


async def _waiting(db: AsyncSession, backups: list[NetworkBackup]) -> set[str]:
    ids = {b.command_id: b.device_id for b in backups if b.command_id}
    rows = (await db.execute(select(EndpointCommand.id).where(
        EndpointCommand.id.in_(ids), EndpointCommand.status.in_(("pending", "sent")),
        EndpointCommand.created_at > now_utc() - WAITING))).scalars()
    return {ids[i] for i in rows}


def version_dict(c: NetworkConfig) -> dict:
    return {"id": c.id, "at": c.created_at.isoformat(), "added": c.added, "removed": c.removed}


async def detail(db: AsyncSession, d: NetworkDevice) -> Optional[dict]:
    """For a device's page: how it goes and when it changed, without any text."""
    b = await db.get(NetworkBackup, d.id)
    if b is None:
        return None
    C = NetworkConfig
    rows = (await db.execute(select(C.id, C.created_at, C.added, C.removed).where(C.device_id == d.id)
                             .order_by(C.created_at.desc()).limit(KEEP))).all()
    return {"type": b.type, "reported_at": b.reported_at.isoformat(), "ok_at": b.ok_at.isoformat() if b.ok_at else None,
            "error": b.error, "failing": b.failures >= FAILED_AFTER, "waiting": bool(await _waiting(db, [b])),
            "stale": b.ok_at is None or b.ok_at < now_utc() - timedelta(hours=3),
            "versions": [{"id": i, "at": at.isoformat(), "added": x, "removed": y} for i, at, x, y in rows]}


async def version(db: AsyncSession, d: NetworkDevice, version_id: str, against: Optional[str]) -> Optional[dict]:
    """One version, and what it changed against the one before (or against another)."""
    C = NetworkConfig
    c = (await db.execute(select(C).where(C.device_id == d.id, C.id == version_id))).scalar_one_or_none()
    if c is None:
        return None
    if against:
        other = (await db.execute(select(C).where(C.device_id == d.id, C.id == against))).scalar_one_or_none()
        if other is None:
            return None
    else:
        other = (await db.execute(select(C).where(C.device_id == d.id, C.created_at < c.created_at)
                                  .order_by(C.created_at.desc()).limit(1))).scalars().first()
    changes = await asyncio.to_thread(hunks, other.text, c.text) if other else None
    return {**version_dict(c), "text": c.text, "lines": c.text.count("\n"), "against": version_dict(other) if other else None,
            "changes": changes, "too_different": other is not None and changes is None}
