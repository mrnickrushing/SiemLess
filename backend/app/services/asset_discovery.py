"""Asset discovery service — auto-populates assets from events."""
import logging
import uuid
from datetime import datetime, timezone
from typing import Optional

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asset import Asset, AssetSoftware, AssetVulnerability
from app.models.event import SecurityEvent

from app.models.tenant_mixin import write_tenant  # noqa: E402

logger = logging.getLogger(__name__)


class AssetDiscoveryService:
    # Seconds between last_seen writes for the same asset (see upsert_many)
    LAST_SEEN_RESOLUTION = 60

    async def upsert_from_event(self, db: AsyncSession, event: SecurityEvent) -> None:
        """Auto-populate or update an asset record from an ingested event."""
        await self.upsert_many(db, [event])

    async def upsert_many(self, db: AsyncSession, events: list) -> None:
        """
        Create or refresh the asset rows for every hostname in ``events``.

        Runs inside a SAVEPOINT so a failure here never poisons the caller's
        transaction (previously a duplicate-hostname race between two
        concurrent requests aborted the whole event insert with a 500).
        New hostnames are inserted with ON CONFLICT DO NOTHING on PostgreSQL,
        and existing rows are locked in hostname order so concurrent batches
        merge their IP lists instead of overwriting each other.
        """
        hosts: dict[str, list[str]] = {}
        for event in events:
            if not event.hostname:
                continue
            ips = hosts.setdefault(event.hostname, [])
            if event.source_ip and event.source_ip not in ips:
                ips.append(event.source_ip)
        if not hosts:
            return

        now = datetime.now(timezone.utc)
        is_pg = db.bind is not None and db.bind.dialect.name == "postgresql"
        try:
            async with db.begin_nested():
                current = {
                    a.hostname: a for a in (await db.execute(
                        select(Asset).where(Asset.hostname.in_(sorted(hosts)))
                    )).scalars()
                }
                # Only rows that actually change are written (and therefore
                # row-locked until commit): last_seen at most once per
                # LAST_SEEN_RESOLUTION, or when a new IP shows up. In steady
                # state concurrent batches don't contend on asset rows at all.
                stale = sorted(
                    h for h, a in current.items()
                    if a.last_seen is None
                    or (now - a.last_seen).total_seconds() >= self.LAST_SEEN_RESOLUTION
                    or any(ip not in (a.ip_addresses or []) for ip in hosts[h])
                )
                existing = dict(current)
                if stale:
                    query = select(Asset).where(Asset.hostname.in_(stale)).order_by(Asset.hostname)
                    if is_pg:
                        query = query.with_for_update().execution_options(populate_existing=True)
                    for asset in (await db.execute(query)).scalars():
                        asset.last_seen = now
                        merged = list(asset.ip_addresses or [])
                        added = [ip for ip in hosts[asset.hostname] if ip not in merged]
                        if added:
                            asset.ip_addresses = merged + added

                missing = [h for h in sorted(hosts) if h not in existing]
                if missing:
                    rows = [{
                        "id": str(uuid.uuid4()), "hostname": h, "ip_addresses": hosts[h],
                        "first_seen": now, "last_seen": now, "asset_type": "unknown",
                        "criticality": "medium", "cve_count": 0, "tenant_id": write_tenant(),
                    } for h in missing]
                    if is_pg:
                        from sqlalchemy.dialects.postgresql import insert as pg_insert

                        await db.execute(
                            pg_insert(Asset).values(rows).on_conflict_do_nothing(index_elements=["tenant_id", "hostname"])
                        )
                    else:
                        db.add_all(Asset(**r) for r in rows)
                await db.flush()
        except Exception as exc:
            logger.debug("Asset discovery upsert failed: %s", exc)

    async def enrich_cves(self, db: AsyncSession, asset_id: str) -> int:
        """
        Enrich an asset with CVE records by querying the NVD for each installed software CPE.
        
        For each AssetSoftware associated with the asset, queries the NVD API by CPE, creates new AssetVulnerability records for discovered CVEs (up to 20 per software) while skipping duplicates, and updates the asset's cve_count. Software entries without a CPE are ignored. Per-software errors are logged and processing continues. The session is committed before returning.
        
        Returns:
            int: Number of newly created AssetVulnerability records.
        """
        software_result = await db.execute(
            select(AssetSoftware).where(AssetSoftware.asset_id == asset_id)
        )
        software_list = software_result.scalars().all()

        count = 0
        for sw in software_list:
            if not sw.cpe:
                continue
            try:
                async with httpx.AsyncClient(timeout=30.0) as client:
                    resp = await client.get(
                        "https://services.nvd.nist.gov/rest/json/cves/2.0",
                        params={"cpeName": sw.cpe},
                    )
                    if resp.status_code != 200:
                        continue
                    cves = resp.json().get("vulnerabilities", [])
                    for cve_data in cves[:20]:
                        cve = cve_data.get("cve", {})
                        cve_id = cve.get("id", "")
                        if not cve_id:
                            continue

                        # Check if already exists
                        existing = await db.execute(
                            select(AssetVulnerability).where(
                                AssetVulnerability.asset_id == asset_id,
                                AssetVulnerability.cve_id == cve_id,
                            )
                        )
                        if existing.scalar_one_or_none():
                            continue

                        metrics = cve.get("metrics", {})
                        cvss_data = (
                            metrics.get("cvssMetricV31", [{}])[0]
                            if metrics.get("cvssMetricV31")
                            else metrics.get("cvssMetricV30", [{}])[0]
                            if metrics.get("cvssMetricV30")
                            else {}
                        )
                        cvss_score = cvss_data.get("cvssData", {}).get("baseScore")
                        severity = _cvss_to_severity(cvss_score)

                        descriptions = cve.get("descriptions", [])
                        description = next(
                            (d["value"] for d in descriptions if d.get("lang") == "en"),
                            None,
                        )

                        vuln = AssetVulnerability(
                            id=str(uuid.uuid4()),
                            asset_id=asset_id,
                            cve_id=cve_id,
                            cvss_score=cvss_score,
                            description=description,
                            severity=severity,
                        )
                        db.add(vuln)
                        count += 1
            except Exception as exc:
                logger.warning("CVE enrichment failed for %s: %s", sw.cpe, exc)

        # Update CVE count on asset
        if count > 0:
            asset_result = await db.execute(select(Asset).where(Asset.id == asset_id))
            asset = asset_result.scalar_one_or_none()
            if asset:
                vuln_count_result = await db.execute(
                    select(AssetVulnerability).where(AssetVulnerability.asset_id == asset_id)
                )
                asset.cve_count = len(vuln_count_result.scalars().all())

        await db.commit()
        return count


def _cvss_to_severity(score: Optional[float]) -> str:
    """
    Map a CVSS base score to a severity label.
    
    Parameters:
        score (Optional[float]): CVSS base score (typically 0.0–10.0); may be `None` if unavailable.
    
    Returns:
        str: One of `"unknown"`, `"critical"`, `"high"`, `"medium"`, or `"low"`. `unknown` is returned when `score` is `None`; otherwise the label is determined by the score ranges: >=9.0 → `critical`, >=7.0 → `high`, >=4.0 → `medium`, otherwise `low`.
    """
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


asset_discovery_service = AssetDiscoveryService()
