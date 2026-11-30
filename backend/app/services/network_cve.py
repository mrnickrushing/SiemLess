"""
Known vulnerabilities of network devices, from the NVD (nvd.nist.gov).

Only the product and version leave this server, and only when a person asks or has switched the daily check on. A product
is matched only when its name in the NVD is certain: a wrong name finds nothing, and that would look like good news.
This product uses the NVD API but is not endorsed or certified by the NVD.
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
from datetime import timedelta
from typing import Optional

import httpx
from sqlalchemy import delete, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.endpoint import Endpoint
from app.models.network import NetworkCve, NetworkDevice, NetworkHealth, NetworkProbe
from app.services import network_probe as probes
from app.services.network_probe import clean, label, now_utc

logger = logging.getLogger(__name__)

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE, PAGES = 100, 5            # at most this many answers for one product
PAUSE = 7                       # seconds; without a key the NVD allows five requests in thirty seconds
DAILY = timedelta(hours=24)
STUCK = timedelta(minutes=15)
CACHE_SECONDS = 3600

_PART = r"(?:[A-Za-z0-9._~%-]|\\[!-/:-@\[-`{-~])+"
_CPE = re.compile(rf"^cpe:2\.3:[aoh](?::{_PART}){{3}}(?::(?:\*|{_PART}))*$")

# What vendors call themselves in sysDescr, or their enterprise number, and the name the NVD uses. Every product here
# was looked up in the NVD.
_ENTERPRISE = {"9": "cisco", "2636": "juniper", "12356": "fortinet", "14988": "mikrotik", "25461": "paloalto", "30065": "arista",
               "24681": "qnap", "55062": "qnap"}


def _cpe(vendor: str, product: str, version: str, rest: str = "*") -> str:
    esc = lambda s: re.sub(r"([^A-Za-z0-9._*-])", r"\\\1", s.lower())  # noqa: E731
    return f"cpe:2.3:o:{vendor}:{product}:{esc(version)}:{rest if rest == '*' else esc(rest)}:*:*:*:*:*:*"


def normalize(text: str) -> Optional[str]:
    """A CPE a person typed, with the parts they left off."""
    text = text.strip()
    if len(text) > 180 or not _CPE.match(text):
        return None
    parts = re.split(r"(?<!\\):", text)
    if len(parts) > 13 or parts[5] in ("*", "-"):
        return None
    return ":".join(parts + ["*"] * (13 - len(parts))).lower()


def readable(cpe: Optional[str]) -> Optional[str]:
    if not cpe:
        return None
    p = [re.sub(r"\\(.)", r"\1", x) for x in re.split(r"(?<!\\):", cpe)]
    return " ".join(x for x in (p[3], p[4].replace("_", " "), p[5], p[6] if p[6] not in ("*", "-") else "") if x)


def identify(h: NetworkHealth) -> tuple[Optional[str], Optional[str]]:
    """The device's product in the NVD's words, or why there is none."""
    if h.product:
        return h.product, None
    if h.answered_at is None:
        return None, "The device has not answered SNMP yet."
    oid = (h.object_id or "").split(".")
    vendor = _ENTERPRISE.get(oid[6]) if oid[:6] == ["1", "3", "6", "1", "4", "1"] and len(oid) > 6 else None
    d, fw = h.descr or "", h.firmware or ""
    found = lambda pattern, text: (re.search(pattern, text) or [None, None])[1]  # noqa: E731
    v = None
    if vendor == "cisco":
        if "NX-OS" in d:
            v = found(r"Version (\d+\.\d+\([0-9a-zA-Z.]+\)[A-Za-z0-9()]*)", d)
            return (_cpe("cisco", "nx-os", v), None) if v else (None, "Its NX-OS version could not be read.")
        if "IOS" in d:
            v = found(r"Version (\d+\.\d+[0-9A-Za-z.()]*)", d)
            if v and int(v.split(".")[0]) >= 16 and "(" not in v:
                return _cpe("cisco", "ios_xe", ".".join(re.sub(r"^0+(?=\d)", "", x) for x in v.split("."))), None
            if v and "(" in v:
                return _cpe("cisco", "ios", v), None
    elif vendor == "juniper":
        m = re.search(r"JUNOS (\d+\.\d+)(R\d+)(?:\.\d+)?(?:-(S\d+)(?:\.\d+)?)?", d)
        if m:
            return _cpe("juniper", "junos", m[1], m[2] + (f"-{m[3]}" if m[3] else "")), None
    elif vendor == "fortinet":
        v = found(r"^v?(\d+\.\d+\.\d+)", fw)
        if v and not re.search(r"forti(?!gate|wifi|os)", d, re.I):  # other Fortinet products have versions of their own
            return _cpe("fortinet", "fortios", v), None
    elif vendor == "mikrotik":
        v = found(r"^(\d+\.\d+(?:\.\d+)?)", fw)
        if v and "RouterOS" in d:
            return _cpe("mikrotik", "routeros", v), None
    elif vendor == "paloalto":
        v = re.match(r"^(\d+\.\d+\.\d+)(?:-(h\d+))?$", fw)
        if v:
            return _cpe("paloaltonetworks", "pan-os", v[1], v[2] or "*"), None
    elif vendor == "arista":
        v = found(r"EOS version (\d+\.\d+\.\d+[A-Z]?)", d)
        if v:
            return _cpe("arista", "eos", v), None
    elif vendor == "qnap":
        v = found(r"\bQTS (\d+\.\d+\.\d+)", d) or found(r"^(\d+\.\d+\.\d+)", fw)
        if v:
            return _cpe("qnap", "qts", v), None
    if vendor:
        return None, "Its version could not be read from what it says about itself."
    if d.startswith("Linux "):
        return None, "It runs Linux. Distributions fix flaws without changing the version, so the version says nothing."
    return None, "This product is not one that can be matched reliably."


# ---------------------------------------------------------------------------
# the NVD
# ---------------------------------------------------------------------------

class NvdError(RuntimeError):
    pass


async def _get(client: httpx.AsyncClient, params: dict) -> dict:
    for attempt in range(3):
        try:
            r = await client.get(URL, params=params)
        except httpx.HTTPError as exc:
            raise NvdError(type(exc).__name__) from None
        if r.status_code == 200:
            try:
                data = r.json()
            except ValueError:
                raise NvdError("unreadable answer") from None
            if not isinstance(data, dict) or not isinstance(data.get("totalResults"), int):
                raise NvdError("unexpected answer")
            return data
        if r.status_code not in (403, 429, 503):
            raise NvdError(f"HTTP {r.status_code}")
        await asyncio.sleep(PAUSE * 4)
    raise NvdError("busy")


def _score(metrics: dict) -> Optional[float]:
    for name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        rows = [m for m in metrics.get(name) or [] if isinstance(m, dict)]
        rows.sort(key=lambda m: m.get("type") != "Primary")
        for m in rows:
            score = (m.get("cvssData") or {}).get("baseScore")
            if isinstance(score, (int, float)):
                return float(score)
    return None


def severity(score: Optional[float]) -> str:
    return "unknown" if score is None else "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def _same(criteria: str, cpe: str) -> bool:
    return re.split(r"(?<!\\):", criteria)[2:5] == re.split(r"(?<!\\):", cpe)[2:5]


def parse(cve: dict, cpe: str) -> Optional[dict]:
    if not re.fullmatch(r"CVE-\d{4}-\d{4,12}", str(cve.get("id"))):
        return None
    versioned = conditional = False
    plain = False  # some configuration lists the product without asking for anything else
    for cfg in cve.get("configurations") or []:
        nodes = cfg.get("nodes") or []
        mine = [m for n in nodes for m in n.get("cpeMatch") or [] if m.get("vulnerable") and _same(m.get("criteria", ""), cpe)]
        if not mine:
            continue
        for m in mine:
            v = re.split(r"(?<!\\):", m["criteria"])[5]
            versioned |= v not in ("*", "-") or any(k.startswith("version") for k in m)
        if cfg.get("operator") == "AND" and len(nodes) > 1:
            conditional = True
        else:
            plain = True
    score = _score(cve.get("metrics") or {})
    text = next((x.get("value") for x in cve.get("descriptions") or [] if x.get("lang") == "en"), None)
    return {"cve_id": cve["id"], "score": score, "severity": severity(score), "description": clean(text, 1000),
            "published": str(cve.get("published") or "")[:10] or None, "exploited": bool(cve.get("cisaExploitAdd")),
            "versioned": versioned, "conditional": conditional and not plain}


async def lookup(cpe: str) -> tuple[list[dict], bool, bool]:
    """What the NVD lists for this product and version, whether that is only a part, and whether it knows the product."""
    out: dict[str, dict] = {}
    async with httpx.AsyncClient(timeout=60, headers={"User-Agent": "siemless"}) as client:
        params = {"cpeName": cpe, "isVulnerable": "", "noRejected": "", "resultsPerPage": PAGE}
        data = await _get(client, {**params, "startIndex": 0})
        total = data["totalResults"]
        starts = list(range(PAGE, total, PAGE))
        partial = len(starts) > PAGES - 1
        pages = [data]
        for start in starts[-(PAGES - 1):]:  # the answers are oldest first
            await asyncio.sleep(PAUSE)
            pages.append(await _get(client, {**params, "startIndex": start}))
        for page in pages:
            for v in page.get("vulnerabilities") or []:
                row = parse(v.get("cve") or {}, cpe) if isinstance(v, dict) else None
                if row:
                    out[row["cve_id"]] = row
        known = total > 0
        if not known:  # nothing for this version, or a name the NVD does not have?
            await asyncio.sleep(PAUSE)
            parts = re.split(r"(?<!\\):", cpe)
            data = await _get(client, {"virtualMatchString": ":".join(parts[:5]), "resultsPerPage": 1, "startIndex": 0})
            known = data["totalResults"] > 0
    return list(out.values()), partial, known


# ---------------------------------------------------------------------------
# checking devices
# ---------------------------------------------------------------------------

async def store(db: AsyncSession, device_id: str, cpe: str, rows: list[dict], partial: bool, known: bool) -> None:
    h = (await db.execute(select(NetworkHealth).where(NetworkHealth.device_id == device_id).with_for_update()
                          .execution_options(populate_existing=True))).scalar_one_or_none()
    d = await db.get(NetworkDevice, device_id)
    if h is None or d is None:
        return
    if identify(h)[0] != cpe:  # updated while this was being looked up
        h.cve_state = "queued"
        await db.commit()
        return
    old = {c.cve_id: c for c in (await db.execute(select(NetworkCve).where(NetworkCve.device_id == device_id))).scalars()}
    now = {r["cve_id"]: r for r in rows}
    await db.execute(delete(NetworkCve).where(NetworkCve.device_id == device_id, NetworkCve.cve_id.not_in(list(now) or [""])))
    for i, r in now.items():
        if i in old:
            for k, v in r.items():
                setattr(old[i], k, v)
        else:
            db.add(NetworkCve(device_id=device_id, tenant_id=d.tenant_id, ignored=False, **r))
    fresh = sorted(i for i, r in now.items() if r["exploited"] and r["versioned"] and (i not in old))
    h.cve_state, h.cve_product, h.cve_at, h.cve_partial = "done" if known else "unknown", cpe, now_utc(), partial
    await db.flush()
    if fresh:
        one = len(fresh) == 1
        await probes._raise(db, d.tenant_id, f"network-cve:{d.id}:{fresh[0]}",
                            f"{label(d)} has {'a vulnerability' if one else f'{len(fresh)} vulnerabilities'} that attackers use",
                            f"{label(d)} ({d.ip_address}) reports {readable(cpe)}. CISA lists {', '.join(fresh[:20])} as exploited. "
                            "Update it, or check whether it is affected at all: this is matched by product and version.",
                            "high", [d.ip_address])
    await db.commit()


_cache: dict[str, tuple[float, tuple]] = {}


async def check_next(db: AsyncSession) -> bool:
    """Look one queued device up. Runs on every replica; the claim decides which of them does."""
    H = NetworkHealth
    nxt = (await db.execute(select(H.device_id).where(H.cve_state == "queued").order_by(H.cve_at.nulls_first(), H.device_id)
                            .limit(1))).scalar()
    if nxt is None:
        return False
    claimed = (await db.execute(update(H).where(H.device_id == nxt, H.cve_state == "queued")
                                .values(cve_state="checking", cve_at=now_utc()).returning(H.device_id)
                                .execution_options(synchronize_session=False))).first()
    await db.commit()
    if claimed is None:
        return True
    h = await db.get(H, nxt, populate_existing=True)
    cpe = identify(h)[0] if h else None
    await db.commit()  # the lookup takes a while; hold nothing open
    if cpe is None:
        await _end(db, nxt, None)
        return True
    try:
        hit = _cache.get(cpe)
        if hit is None or hit[0] < time.monotonic() - CACHE_SECONDS:
            _cache.pop(cpe, None)
            if len(_cache) > 50:
                _cache.clear()
            hit = _cache[cpe] = (time.monotonic(), await lookup(cpe))
        await store(db, nxt, cpe, *hit[1])
    except NvdError as exc:
        logger.warning("NVD lookup failed: %s", exc)
        await _end(db, nxt, "failed")
    except BaseException:
        await db.rollback()
        await _end(db, nxt, "failed")
        raise
    return True


async def _end(db: AsyncSession, device_id: str, state: Optional[str]) -> None:
    await db.execute(update(NetworkHealth).where(NetworkHealth.device_id == device_id, NetworkHealth.cve_state == "checking")
                     .values(cve_state=state, cve_at=now_utc()).execution_options(synchronize_session=False))
    await db.commit()


async def schedule(db: AsyncSession) -> int:
    """Queue what the daily check is due for, and what a replica took along when it stopped."""
    H, n, now = NetworkHealth, 0, now_utc()
    await db.execute(update(H).where(H.cve_state == "checking", H.cve_at < now - STUCK).values(cve_state="queued")
                     .execution_options(synchronize_session=False))
    rows = (await db.execute(select(H).join(NetworkProbe, NetworkProbe.endpoint_id == H.endpoint_id)
                             .join(Endpoint, Endpoint.id == H.endpoint_id).where(
        NetworkProbe.cve_daily.is_(True), Endpoint.revoked.is_(False),
        or_(H.cve_state.is_(None), H.cve_state.not_in(("queued", "checking")))))).scalars().all()
    for h in rows:
        cpe = identify(h)[0]
        if cpe and (h.cve_at is None or h.cve_at < now - DAILY or (h.cve_product != cpe and h.cve_state != "failed")):
            h.cve_state, n = "queued", n + 1
    await db.commit()
    return n


async def loop() -> None:
    from app.database import AsyncSessionLocal

    await asyncio.sleep(60)
    rounds = 0
    while True:
        try:
            async with AsyncSessionLocal() as db:
                if rounds % 20 == 0:
                    await schedule(db)
                worked = await check_next(db)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            worked = False
            logger.warning("Vulnerability check failed: %s", exc)
        rounds += 1
        await asyncio.sleep(PAUSE if worked else 15)
