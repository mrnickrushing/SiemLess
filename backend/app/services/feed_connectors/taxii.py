"""
TAXII 2.1 client.

``url`` is either a collection (``https://host/api1/collections/<id>/``) or an
API root (``https://host/api1/``), in which case every collection the
credentials can read is pulled. ``api_key`` is ``user:password`` for HTTP
Basic or a bare token for Bearer auth. Pulls are incremental: ``added_after``
is the last pull time, and pages are followed through ``more``/``next``.
"""
from __future__ import annotations

import base64
import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.services.feed_connectors.base import BaseFeedConnector, upsert_indicators
from app.services.feed_connectors.stix import indicators_from_objects

from app.logsafe import log_safe

logger = logging.getLogger(__name__)

TAXII_MEDIA = "application/taxii+json;version=2.1"
MAX_PAGES = 50
PAGE_SIZE = 1000


class TAXIIFeedConnector(BaseFeedConnector):

    def _headers(self) -> dict:
        h = {"Accept": TAXII_MEDIA}
        key = self.api_key or ""
        if ":" in key:
            h["Authorization"] = "Basic " + base64.b64encode(key.encode()).decode()
        elif key:
            h["Authorization"] = f"Bearer {key}"
        return h

    async def collections(self, client) -> list[str]:
        base = self.url.rstrip("/")
        if "/collections/" in base + "/":
            return [base + "/"]
        resp = await client.get(f"{base}/collections/", headers=self._headers())
        resp.raise_for_status()
        out = []
        for c in resp.json().get("collections") or []:
            if c.get("can_read", True) and c.get("id"):
                out.append(f"{base}/collections/{c['id']}/")
        return out

    async def pull(self, db: AsyncSession, since: Optional[datetime] = None) -> int:
        added_after = (since or datetime.now(timezone.utc) - timedelta(days=30)).astimezone(timezone.utc)
        self.new_indicators = []
        items: list[dict] = []
        skipped = 0
        async with self.http() as client:
            for coll in await self.collections(client):
                params = {"added_after": added_after.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "limit": PAGE_SIZE,
                          "match[type]": "indicator"}
                for _ in range(MAX_PAGES):
                    resp = await client.get(f"{coll}objects/", params=params, headers=self._headers())
                    if resp.status_code == 204:
                        break
                    resp.raise_for_status()
                    env = resp.json()
                    res = indicators_from_objects(env.get("objects") or [], "taxii")
                    items.extend(res.indicators)
                    skipped += res.skipped
                    if not env.get("more") or not env.get("next"):
                        break
                    params = {**params, "next": env["next"]}
        self.new_indicators = await upsert_indicators(db, items, "taxii")
        logger.info("TAXII %s: %d indicators (%d new), %d non-atomic patterns skipped",
                    log_safe(self.url, 300), len(items), len(self.new_indicators), skipped)
        return len(self.new_indicators)
