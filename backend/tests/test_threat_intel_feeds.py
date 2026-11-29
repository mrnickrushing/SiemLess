"""STIX 2.1 parsing, TAXII 2.1 and MISP connectors, and retro-hunt."""
import json
import os
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.services.feed_connectors.misp import attribute_indicators
from app.services.feed_connectors.stix import indicators_from_bundle, parse_pattern

DB_URL = os.environ.get("SIEMLESS_TEST_DATABASE_URL")
db_only = pytest.mark.skipif(not DB_URL, reason="SIEMLESS_TEST_DATABASE_URL not set")


@pytest.mark.parametrize("pattern,expected", [
    ("[ipv4-addr:value = '203.0.113.9']", [("ip", "203.0.113.9")]),
    ("[ipv4-addr:value = '203.0.113.9/32']", [("ip", "203.0.113.9")]),
    ("[domain-name:value = 'evil.example' OR url:value = 'http://evil.example/a']",
     [("domain", "evil.example"), ("url", "http://evil.example/a")]),
    ("[file:hashes.'SHA-256' = 'AB" + "c" * 62 + "']", [("hash_sha256", "AB" + "c" * 62)]),
    ("[file:hashes.MD5 = '" + "a" * 32 + "']", [("hash_md5", "a" * 32)]),
    ("[email-addr:value = 'o\\'brien@evil.example']", [("email", "o'brien@evil.example")]),
])
def test_atomic_patterns_become_indicators(pattern, expected):
    assert parse_pattern(pattern) == expected


@pytest.mark.parametrize("pattern", [
    "[ipv4-addr:value = '10.0.0.0/8']",                                         # a range, not an IoC
    "[ipv4-addr:value = '1.2.3.4' AND network-traffic:dst_port = 443]",          # behaviour
    "[domain-name:value = 'a.example'] FOLLOWEDBY [url:value = 'http://b.example']",
    "[process:name = 'evil.exe']",                                               # unmapped object
    "[ipv4-addr:value != '1.2.3.4']",
    "ipv4-addr:value = '1.2.3.4'",
])
def test_non_atomic_patterns_are_skipped(pattern):
    assert parse_pattern(pattern) is None


def test_bundle_maps_confidence_expiry_and_skips_revoked():
    bundle = {"type": "bundle", "id": "bundle--1", "objects": [
        {"type": "indicator", "id": "indicator--1", "pattern_type": "stix", "confidence": 90,
         "indicator_types": ["malicious-activity"], "name": "C2", "valid_until": "2030-01-01T00:00:00Z",
         "pattern": "[ipv4-addr:value = '203.0.113.9']"},
        {"type": "indicator", "id": "indicator--2", "pattern_type": "stix", "revoked": True,
         "pattern": "[ipv4-addr:value = '203.0.113.10']"},
        {"type": "indicator", "id": "indicator--3", "pattern_type": "sigma", "pattern": "title: x"},
        {"type": "malware", "id": "malware--1", "name": "x"},
    ]}
    res = indicators_from_bundle(bundle)
    assert [(i["indicator_type"], i["value"]) for i in res.indicators] == [("ip", "203.0.113.9")]
    ind = res.indicators[0]
    assert ind["severity"] == "high" and ind["confidence"] == 90 and ind["expiry"].year == 2030
    assert res.revoked == 1 and res.skipped == 1
    with pytest.raises(ValueError):
        indicators_from_bundle({"type": "indicator"})


def test_misp_attributes_split_composites_and_keep_tags():
    attr = {"type": "domain|ip", "value": "evil.example|203.0.113.9", "to_ids": True, "category": "Network activity",
            "Tag": [{"name": "tlp:amber"}], "Event": {"threat_level_id": "1", "info": "Campaign X"}}
    out = attribute_indicators(attr)
    assert [(i["indicator_type"], i["value"]) for i in out] == [("domain", "evil.example"), ("ip", "203.0.113.9")]
    assert out[0]["severity"] == "high" and "tlp:amber" in out[0]["tags"]
    assert attribute_indicators({"type": "filename|sha256", "value": "a.exe|" + "b" * 64})[0]["indicator_type"] == "hash_sha256"
    assert attribute_indicators({"type": "text", "value": "hello"}) == []
    assert attribute_indicators({"type": "ip-dst", "value": "1.2.3.4", "deleted": True}) == []


# --------------------------------------------------------------------------- DB


@pytest.fixture
async def env(monkeypatch):
    from sqlalchemy import delete
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    import app.database as database
    from app.models.alert import Alert
    from app.models.event import SecurityEvent
    from app.models.threat_intel import ThreatIndicator

    engine = create_async_engine(DB_URL)
    Session = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(database, "AsyncSessionLocal", Session)
    tag = uuid.uuid4().hex[:8]
    ip, domain = f"198.18.{int(tag[:2], 16)}.{int(tag[2:4], 16)}", f"c2-{tag}.example"
    now = datetime.now(timezone.utc)
    async with Session() as db:
        db.add(SecurityEvent(id=uuid.uuid4(), timestamp=now - timedelta(days=3), log_source=f"pytest-{tag}",
                             log_type="zeek", severity="low", category="network", action="query",
                             source_ip="10.0.0.5", hostname=f"ws-{tag}", message="dns",
                             parsed_fields={"query": domain.upper(), "_path": "dns"}))
        db.add(SecurityEvent(id=uuid.uuid4(), timestamp=now - timedelta(days=5), log_source=f"pytest-{tag}",
                             log_type="zeek", severity="low", category="network", action="allowed",
                             source_ip="10.0.0.5", destination_ip=ip, hostname=f"ws-{tag}", message="conn"))
        db.add(SecurityEvent(id=uuid.uuid4(), timestamp=now - timedelta(days=3), log_source=f"pytest-{tag}",
                             log_type="zeek", severity="low", category="network", action="query",
                             source_ip="10.0.0.6", hostname=f"ws2-{tag}", message="dns",
                             parsed_fields={"query": f"not{domain}"}))
        db.add(SecurityEvent(id=uuid.uuid4(), timestamp=now - timedelta(days=60), log_source=f"pytest-{tag}",
                             log_type="zeek", severity="low", category="network", action="allowed",
                             source_ip=ip, hostname=f"old-{tag}", message="too old"))
        await db.commit()
    yield {"tag": tag, "ip": ip, "domain": domain, "Session": Session}
    async with Session() as db:
        await db.execute(delete(SecurityEvent).where(SecurityEvent.log_source == f"pytest-{tag}"))
        await db.execute(delete(Alert).where(Alert.title.like(f"%{tag}%")))
        await db.execute(delete(ThreatIndicator).where(ThreatIndicator.value.in_([ip, domain, f"x-{tag}.example"])))
        await db.commit()
    await engine.dispose()


def taxii_server(ip, domain, tag, calls):
    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        assert request.headers["accept"] == "application/taxii+json;version=2.1"
        path = request.url.path
        if path == "/api1/collections/":
            return httpx.Response(200, json={"collections": [{"id": "c1", "can_read": True},
                                                             {"id": "c2", "can_read": False}]})
        assert path == "/api1/collections/c1/objects/"
        assert "added_after" in request.url.params
        if "next" not in request.url.params:
            return httpx.Response(200, json={"more": True, "next": "p2", "objects": [
                {"type": "indicator", "id": "indicator--a", "pattern_type": "stix", "confidence": 85,
                 "indicator_types": ["malicious-activity"], "pattern": f"[ipv4-addr:value = '{ip}']"}]})
        return httpx.Response(200, json={"more": False, "objects": [
            {"type": "indicator", "id": "indicator--b", "pattern_type": "stix",
             "pattern": f"[domain-name:value = '{domain}' OR domain-name:value = 'x-{tag}.example']"},
            {"type": "indicator", "id": "indicator--c", "pattern_type": "stix",
             "pattern": f"[ipv4-addr:value = '{ip}' AND network-traffic:dst_port = 4444]"}]})
    return httpx.MockTransport(handler)


@db_only
async def test_taxii_pull_then_retro_hunt_raises_one_alert_per_indicator(env):
    from sqlalchemy import select

    from app.models.alert import Alert
    from app.models.threat_intel import ThreatIndicator
    from app.services.feed_connectors.taxii import TAXIIFeedConnector
    from app.services.retrohunt import dedup_key, retro_hunt

    ip, domain, tag, Session = env["ip"], env["domain"], env["tag"], env["Session"]
    calls: list = []
    conn = TAXIIFeedConnector("https://taxii.example/api1/", "user:pw", transport=taxii_server(ip, domain, tag, calls))
    async with Session() as db:
        added = await conn.pull(db)
        await db.commit()
        assert added == 3 and set(conn.new_indicators) == {("ip", ip), ("domain", domain), ("domain", f"x-{tag}.example")}
        assert calls[1].headers["authorization"].startswith("Basic ")
        # A second pull refreshes rather than duplicates.
        again = TAXIIFeedConnector("https://taxii.example/api1/collections/c1/", "tok",
                                   transport=taxii_server(ip, domain, tag, []))
        assert await again.pull(db) == 0
        ind = (await db.execute(select(ThreatIndicator).where(ThreatIndicator.value == ip))).scalar_one()
        assert ind.source == "taxii" and ind.confidence == 85 and ind.severity == "high"

        hunt = await retro_hunt(db, conn.new_indicators, days=30)
        by_value = {m["value"]: m for m in hunt["matches"]}
        assert set(by_value) == {ip, domain}          # x-<tag> never seen; "not<domain>" is not a match
        assert by_value[domain]["events"] == 1 and by_value[ip]["events"] == 1   # the 60-day-old hit is outside
        assert by_value[domain]["hosts"] == [f"ws-{tag}"]
        alerts = (await db.execute(select(Alert).where(Alert.dedup_key == dedup_key("ip", ip)))).scalars().all()
        assert len(alerts) == 1 and alerts[0].severity == "high" and alerts[0].status == "open"

        # Running it again updates the same alert; a wider window finds the old hit too.
        hunt2 = await retro_hunt(db, [("ip", ip)], days=90)
        assert hunt2["matches"][0]["events"] == 2 and hunt2["alert_ids"] == [str(alerts[0].id)]


@db_only
async def test_pull_now_records_outcome_and_retro_hunts(env, monkeypatch):
    from sqlalchemy import delete, select

    from app.models.alert import Alert
    from app.models.threat_feed import ThreatFeedConnector
    from app.services.feed_connectors import taxii
    from app.services.feed_connectors import manager
    from app.services.feed_connectors.manager import feed_manager
    from app.services.retrohunt import dedup_key

    ip, domain, tag, Session = env["ip"], env["domain"], env["tag"], env["Session"]
    monkeypatch.setattr(manager, "AsyncSessionLocal", Session)
    transport = taxii_server(ip, domain, tag, [])
    orig = taxii.TAXIIFeedConnector.__init__
    monkeypatch.setattr(taxii.TAXIIFeedConnector, "__init__",
                        lambda self, url, key=None, config=None: orig(self, url, key, config, transport=transport))
    async with Session() as db:
        row = ThreatFeedConnector(name=f"taxii-{tag}", feed_type="taxii", url="https://taxii.example/api1/")
        bad = ThreatFeedConnector(name=f"bad-{tag}", feed_type="nope", url="https://x.example/")
        db.add_all([row, bad])
        await db.commit()
    try:
        out = await feed_manager.pull_now(row.id)
        assert out["indicators_added"] == 3 and out["retro_hunt"]["indicators_matched"] == 2
        failed = await feed_manager.pull_now(bad.id)
        assert "Unknown feed type" in failed["error"]
        async with Session() as db:
            row2 = await db.get(ThreatFeedConnector, row.id)
            assert row2.indicator_count == 3 and row2.last_pulled_at is not None and row2.last_error is None
            assert (await db.get(ThreatFeedConnector, bad.id)).last_error
            assert (await db.execute(select(Alert).where(Alert.dedup_key == dedup_key("domain", domain)))).scalars().first()
    finally:
        async with Session() as db:
            await db.execute(delete(ThreatFeedConnector).where(ThreatFeedConnector.name.like(f"%{tag}")))
            await db.commit()


@db_only
async def test_stix_import_and_retro_hunt_api(env):
    from app.config import settings
    from app.deps import create_access_token
    from app.main import app

    ip, domain, tag = env["ip"], env["domain"], env["tag"]
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1",
                                 headers={"Authorization": f"Bearer {create_access_token(settings.ADMIN_USERNAME)}"}) as c:
        bundle = {"type": "bundle", "id": "bundle--x", "objects": [
            {"type": "indicator", "id": "indicator--d", "pattern_type": "stix",
             "pattern": f"[domain-name:value = '{domain}']"},
            {"type": "indicator", "id": "indicator--e", "pattern_type": "stix",
             "pattern": "[process:name = 'x.exe']"}]}
        r = await c.post("/threat-intel/import/stix", json=bundle)
        assert r.status_code == 200, r.text
        assert r.json()["imported"] == 1 and r.json()["non_atomic_patterns"] == 1
        files = {"file": ("b.json", json.dumps(bundle), "application/json")}
        assert (await c.post("/threat-intel/import", files=files)).json()["imported"] == 0  # already known

        r = await c.post("/threat-intel/retro-hunt", json={"values": [domain, ip], "days": 30, "raise_alerts": False})
        assert r.status_code == 200, r.text
        assert r.json()["indicators_matched"] == 2 and r.json()["alert_ids"] == []
        assert (await c.post("/threat-intel/retro-hunt", json={"days": 30})).status_code == 422
        assert (await c.post("/threat-intel/retro-hunt", json={"values": [ip], "days": 999})).status_code == 422


def test_indicator_type_detection_is_linear_on_hostile_input():
    import time

    from app.services.threat_intel import _detect_indicator_type

    assert _detect_indicator_type("alice@evil.example") == "email"
    assert _detect_indicator_type("o.brien@mail.co.uk") == "email"
    assert _detect_indicator_type("a@b") == "unknown"
    start = time.perf_counter()
    for hostile in ["a@" + "." * 2000 + "@", "a@" + "b." * 1000, "x" * 100_000]:
        assert _detect_indicator_type(hostile) == "unknown"
    assert time.perf_counter() - start < 0.5
