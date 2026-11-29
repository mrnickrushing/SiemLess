"""
MISP connector (``/attributes/restSearch``).

Pulls attributes flagged ``to_ids`` (MISP's "use for detection" bit) that
changed since the last pull, page by page. Composite types such as
``domain|ip`` and ``filename|sha256`` contribute each indicator part. MISP
tags (``tlp:amber``, ``misp-galaxy:...``) are kept as indicator tags, and
threat level comes from the attribute's event.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.services.feed_connectors.base import BaseFeedConnector, upsert_indicators

logger = logging.getLogger(__name__)

_SIMPLE = {
    "ip-src": "ip", "ip-dst": "ip", "domain": "domain", "hostname": "domain", "md5": "hash_md5",
    "sha1": "hash_sha1", "sha256": "hash_sha256", "url": "url", "uri": "url", "link": None,
    "email-src": "email", "email-dst": "email", "email": "email",
}
# composite type -> indicator type of each "|"-separated part (None = ignore that part)
_COMPOSITE = {
    "domain|ip": ("domain", "ip"), "hostname|port": ("domain", None), "ip-src|port": ("ip", None),
    "ip-dst|port": ("ip", None), "filename|md5": (None, "hash_md5"), "filename|sha1": (None, "hash_sha1"),
    "filename|sha256": (None, "hash_sha256"),
}
# MISP event threat_level_id: 1 high, 2 medium, 3 low, 4 undefined
_THREAT_LEVEL = {"1": "high", "2": "medium", "3": "low", "4": "medium"}
PAGE_SIZE = 1000
MAX_PAGES = 50


def attribute_indicators(attr: dict) -> list[dict]:
    atype, value = attr.get("type", ""), str(attr.get("value") or "").strip()
    if not value or attr.get("deleted"):
        return []
    pairs: list[tuple[str, str]] = []
    if atype in _COMPOSITE:
        for itype, part in zip(_COMPOSITE[atype], value.split("|")):
            if itype and part.strip():
                pairs.append((itype, part.strip()))
    elif _SIMPLE.get(atype):
        pairs.append((_SIMPLE[atype], value))
    if not pairs:
        return []
    event = attr.get("Event") or {}
    severity = _THREAT_LEVEL.get(str(event.get("threat_level_id") or "4"), "medium")
    tags = ["misp", attr.get("category") or ""] + [t.get("name", "") for t in attr.get("Tag") or []]
    desc = " — ".join(x for x in (event.get("info"), attr.get("comment")) if x)
    confidence = 80 if attr.get("to_ids") else 50
    return [{"indicator_type": t, "value": v, "severity": severity, "confidence": confidence,
             "tags": [x for x in tags if x][:20], "description": desc,
             "raw_data": {"misp_attribute": attr.get("uuid"), "misp_event": event.get("uuid") or attr.get("event_id"),
                          "type": atype}} for t, v in pairs]


class MISPFeedConnector(BaseFeedConnector):

    async def pull(self, db: AsyncSession, since: Optional[datetime] = None) -> int:
        start = since or (datetime.now(timezone.utc) - timedelta(days=30))
        items: list[dict] = []
        headers = {"Authorization": self.api_key or "", "Accept": "application/json",
                   "Content-Type": "application/json"}
        async with self.http() as client:
            for page in range(1, MAX_PAGES + 1):
                resp = await client.post(f"{self.url.rstrip('/')}/attributes/restSearch", headers=headers, json={
                    "returnFormat": "json", "limit": PAGE_SIZE, "page": page, "to_ids": True,
                    "deleted": False, "includeEventTags": True, "timestamp": int(start.timestamp()),
                })
                resp.raise_for_status()
                attrs = (resp.json().get("response") or {}).get("Attribute") or []
                for attr in attrs:
                    items.extend(attribute_indicators(attr))
                if len(attrs) < PAGE_SIZE:
                    break
        self.new_indicators = await upsert_indicators(db, items, "misp")
        return len(self.new_indicators)
