"""Base class for threat feed connectors, and the shared indicator upsert."""
from __future__ import annotations

import uuid
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Iterable, Optional

import httpx
from sqlalchemy import select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

INDICATOR_TYPES = ("ip", "domain", "url", "email", "hash_md5", "hash_sha1", "hash_sha256")
SEVERITIES = ("low", "medium", "high", "critical")
_CHUNK = 500


def normalise_value(indicator_type: str, value: str) -> str:
    value = (value or "").strip()
    if indicator_type in ("domain", "email") or indicator_type.startswith("hash_"):
        value = value.lower().rstrip(".") if indicator_type == "domain" else value.lower()
    return value


async def upsert_indicators(db: AsyncSession, items: Iterable[dict], source: str) -> list[tuple[str, str]]:
    """
    Insert new indicators and refresh known ones (last_seen, confidence, expiry).

    Each item: ``indicator_type``, ``value`` and optionally ``confidence``,
    ``severity``, ``tags``, ``description``, ``expiry``, ``raw_data``. Returns
    the (type, value) pairs that were new, so callers can retro-hunt them.
    Flushes but does not commit.
    """
    from app.models.threat_intel import ThreatIndicator

    merged: dict[tuple[str, str], dict] = {}
    for item in items:
        itype = item.get("indicator_type")
        if itype not in INDICATOR_TYPES:
            continue
        value = normalise_value(itype, str(item.get("value") or ""))
        if not value or len(value) > 2048:
            continue
        key = (itype, value)
        prev = merged.get(key)
        if prev is None or int(item.get("confidence") or 0) > int(prev.get("confidence") or 0):
            merged[key] = {**item, "value": value}

    now = datetime.now(timezone.utc)
    keys = list(merged)
    new: list[tuple[str, str]] = []
    for start in range(0, len(keys), _CHUNK):
        chunk = keys[start:start + _CHUNK]
        rows = (await db.execute(select(ThreatIndicator).where(
            tuple_(ThreatIndicator.indicator_type, ThreatIndicator.value).in_(chunk)))).scalars().all()
        existing = {(r.indicator_type, r.value): r for r in rows}
        for key in chunk:
            item = merged[key]
            confidence = max(0, min(100, int(item.get("confidence") or 50)))
            severity = item.get("severity") if item.get("severity") in SEVERITIES else "medium"
            row = existing.get(key)
            if row is not None:
                row.last_seen = now
                row.confidence = max(row.confidence or 0, confidence)
                if item.get("expiry") is not None:
                    row.expiry = item["expiry"]
                tags = list(row.tags or [])
                for t in item.get("tags") or []:
                    if t and t not in tags:
                        tags.append(t)
                row.tags = tags[:50]
                continue
            db.add(ThreatIndicator(
                id=uuid.uuid4(), indicator_type=key[0], value=key[1], confidence=confidence, severity=severity,
                source=source[:50], tags=[t for t in (item.get("tags") or []) if t][:50], first_seen=now,
                last_seen=now, expiry=item.get("expiry"), description=(item.get("description") or "")[:4000],
                raw_data=item.get("raw_data"),
            ))
            new.append(key)
    await db.flush()
    return new


class BaseFeedConnector(ABC):
    """A feed pulls indicators into the database. ``transport`` lets tests stub HTTP."""

    def __init__(self, url: str, api_key: Optional[str] = None, config: Optional[dict] = None,
                 transport: Optional[httpx.AsyncBaseTransport] = None):
        self.url = url
        self.api_key = api_key
        self.config = config or {}
        self.transport = transport
        self.new_indicators: list[tuple[str, str]] = []

    def http(self, timeout: float = 30.0) -> httpx.AsyncClient:
        return httpx.AsyncClient(timeout=timeout, transport=self.transport, follow_redirects=False)

    @abstractmethod
    async def pull(self, db: AsyncSession, since: Optional[datetime] = None) -> int:
        """Fetch indicators (only those changed after ``since`` when given); return how many were new."""
