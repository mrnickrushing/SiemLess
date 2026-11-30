"""
Batched ingest (store_events) against a real PostgreSQL.

Runs in a throwaway PostgreSQL schema (created and dropped per test) inside
the SIEMLESS_TEST_DATABASE_URL database, so the migrated public schema other
tests rely on is never touched. Skipped when the variable is not set.
"""
import asyncio
import importlib
import os
import pkgutil
import uuid
from datetime import datetime, timedelta, timezone

import pytest

DB_URL = os.environ.get("SIEMLESS_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL, reason="set SIEMLESS_TEST_DATABASE_URL to run DB tests")


def _import_all_models():
    import app.models as models_pkg

    for mod in pkgutil.iter_modules(models_pkg.__path__):
        importlib.import_module(f"app.models.{mod.name}")


@pytest.fixture
async def env(monkeypatch):
    """Fresh schema, an isolated correlation engine and captured notifications."""
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    from app.database import Base
    from app.models.rule import CorrelationRule
    from app.models.threat_intel import ThreatIndicator
    from app.models.watchlist import WatchlistEntry
    from app.services import event_store
    from app.services import outbox as outbox_service
    from app.services.correlation import CorrelationEngine
    from app.services.outbox import outbox_worker
    from app.services.detection.library import load_library

    _import_all_models()
    schema = f"pytest_batching_{uuid.uuid4().hex[:10]}"
    admin = create_async_engine(DB_URL)
    async with admin.begin() as conn:
        await conn.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_async_engine(DB_URL, connect_args={"server_settings": {"search_path": schema}})
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    sessions = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    corr = CorrelationEngine()
    sent: list = []

    async def fake_send(alert, rule):
        sent.append((alert.title, rule.name if rule else None))

    monkeypatch.setattr(event_store, "correlation_engine", corr)
    monkeypatch.setattr(event_store, "AsyncSessionLocal", sessions)
    monkeypatch.setattr(outbox_service, "AsyncSessionLocal", sessions)
    monkeypatch.setattr(event_store.alert_service, "send_alert", fake_send)

    async with sessions() as db:
        for spec in load_library():
            if spec.id in ("siemless-ssh-brute-force", "siemless-failed-logins-same-user",
                           "siemless-threat-intel-ip-match"):
                db.add(CorrelationRule(id=uuid.uuid4(), **spec.to_rule_kwargs()))
        db.add(WatchlistEntry(id=uuid.uuid4(), entry_type="user", value="alice", label="vip",
                              tags=["vip-user"]))
        now = datetime.now(timezone.utc)
        db.add(ThreatIndicator(id=uuid.uuid4(), indicator_type="ip", value="198.51.100.66",
                               confidence=90, severity="high", source="test", first_seen=now,
                               last_seen=now, expiry=now + timedelta(days=1)))
        await db.commit()

    async def reset_events():
        async with engine.begin() as conn:
            await conn.execute(text("TRUNCATE security_events, alerts, assets CASCADE"))
        corr.use_backend(type(corr.backend)())  # fresh windows
        sent.clear()

    async def drain_outbox():
        while await outbox_worker.process_one():
            pass

    yield {"sessions": sessions, "engine": engine, "corr": corr, "sent": sent,
           "reset": reset_events, "drain_outbox": drain_outbox}
    # Let post-commit background work (notifications, playbooks) finish before the schema goes.
    await outbox_worker.stop()
    if event_store._background:
        await asyncio.wait(list(event_store._background), timeout=10)
    await engine.dispose()
    async with admin.begin() as conn:
        await conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
    await admin.dispose()


def _events():
    base = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
    evs = []
    for i in range(7):  # SSH brute force: threshold 5 -> one alert
        evs.append({"timestamp": base + timedelta(seconds=i * 10), "source_ip": "203.0.113.9",
                    "hostname": "bastion", "log_type": "ssh", "category": "authentication",
                    "action": "failed", "user": "root", "message": "Failed password"})
    evs.append({"timestamp": base, "source_ip": "198.51.100.66", "destination_ip": "10.0.0.5",
                "hostname": "fw1", "log_type": "firewall", "category": "network", "action": "deny"})
    evs.append({"timestamp": base, "source_ip": "10.0.0.7", "hostname": "web01", "log_type": "apache",
                "category": "application", "user": "alice", "action": "success"})
    return evs


async def _snapshot(env):
    from sqlalchemy import select

    from app.models.alert import Alert
    from app.models.asset import Asset
    from app.models.event import SecurityEvent

    async with env["sessions"]() as db:
        events = (await db.execute(select(SecurityEvent).order_by(SecurityEvent.timestamp,
                                                                   SecurityEvent.source_ip))).scalars().all()
        alerts = (await db.execute(select(Alert))).scalars().all()
        assets = (await db.execute(select(Asset))).scalars().all()
    return {
        "events": sorted((e.log_type, e.source_ip, tuple(sorted(e.tags or []))) for e in events),
        "alerts": sorted((a.title, a.hit_count, len(a.event_ids or [])) for a in alerts),
        "assets": sorted((a.hostname, tuple(a.ip_addresses or [])) for a in assets),
    }


async def test_batch_matches_per_event_path(env):
    from app.services.event_store import store_event, store_events

    async with env["sessions"]() as db:
        for ev in _events():
            await store_event(db, dict(ev))
    await env["drain_outbox"]()
    per_event, sent_per_event = await _snapshot(env), sorted(env["sent"])

    await env["reset"]()
    async with env["sessions"]() as db:
        await store_events(db, [dict(ev) for ev in _events()])
    await env["drain_outbox"]()
    batched, sent_batched = await _snapshot(env), sorted(env["sent"])

    assert batched == per_event
    titles = [a[0] for a in batched["alerts"]]
    assert "SSH Brute Force from 203.0.113.9" in titles
    assert any("Malware C2" in t for t in titles)          # threat-intel enrichment fed correlation
    assert any("watchlist-match" in tags and "vip-user" in tags for _, _, tags in batched["events"])
    assert sent_batched == sent_per_event and sent_batched  # notifications dispatched post-commit


async def test_batch_commits_once(env, monkeypatch):
    from sqlalchemy.ext.asyncio import AsyncSession

    from app.services.event_store import store_events

    commits = 0
    original = AsyncSession.commit

    async def counting(self):
        nonlocal commits
        commits += 1
        return await original(self)

    monkeypatch.setattr(AsyncSession, "commit", counting)
    async with env["sessions"]() as db:
        stored = await store_events(db, [dict(ev) for ev in _events()] * 20)
    assert len(stored) == 180
    assert commits == 1


async def test_resilient_batch_isolates_a_bad_event(env):
    from app.services.event_store import store_events_resilient

    evs = [dict(ev) for ev in _events()]
    evs.insert(3, {**evs[0], "source_ip": "x" * 100})  # too long for the column -> DB error
    async with env["sessions"]() as db:
        stored, errors = await store_events_resilient(db, evs)
    assert (len(stored), errors) == (len(evs) - 1, 1)
    snap = await _snapshot(env)
    assert len(snap["events"]) == len(evs) - 1


async def test_concurrent_batches_with_same_new_hostname(env):
    """Previously a unique-violation on assets.hostname aborted the whole insert."""
    from app.services.event_store import store_events

    async def one(ip):
        async with env["sessions"]() as db:
            return await store_events(db, [{"hostname": "brand-new-host", "source_ip": ip, "log_type": "generic"}])

    results = await asyncio.gather(*(one(f"10.9.0.{i}") for i in range(8)))
    assert all(len(r) == 1 for r in results)
    snap = await _snapshot(env)
    assert [h for h, _ in snap["assets"]] == ["brand-new-host"]


async def test_playbooks_run_for_new_alerts(env, monkeypatch):
    """Regression: playbook evaluation used to die with NameError on every alert."""
    from app.services.event_store import store_events
    from app.services.playbook_engine import playbook_engine

    evaluated = []

    async def record(db, alert):
        evaluated.append(alert.title)

    monkeypatch.setattr(playbook_engine, "evaluate_alert", record)
    async with env["sessions"]() as db:
        await store_events(db, [dict(ev) for ev in _events()])
    await env["drain_outbox"]()
    assert "SSH Brute Force from 203.0.113.9" in evaluated


async def test_concurrent_batches_firing_the_same_rules_count_every_trigger(env):
    """Rule counters are applied after commit, in id order: no lock held across the batch,
    no deadlock between batches, and no lost increments."""
    from sqlalchemy import func, select

    from app.models.alert import Alert
    from app.models.rule import CorrelationRule
    from app.services import event_store
    from app.services.event_store import store_events

    async def one_batch():
        async with env["sessions"]() as db:
            return await store_events(db, [dict(ev) for ev in _events()] * 5)

    results = await asyncio.gather(*(one_batch() for _ in range(4)))
    assert all(len(r) == len(_events()) * 5 for r in results)
    await env["drain_outbox"]()
    if event_store._background:
        await asyncio.wait(list(event_store._background), timeout=10)
    async with env["sessions"]() as db:
        total = (await db.execute(select(func.coalesce(func.sum(CorrelationRule.trigger_count), 0)))).scalar()
        hits = (await db.execute(select(func.coalesce(func.sum(Alert.hit_count), 0)))).scalar()
    assert env["sent"], "the sample events should fire at least one rule"
    assert total == len(env["sent"])
    # every trigger either created an alert (hit 1) or deduplicated into one (+1)
    assert hits == len(env["sent"])


async def test_shipper_lines_are_unwrapped_parsed_and_stored(env):
    """/ingest/lines core: Vector/Fluent Bit envelopes, bare syslog and NDJSON records in one body."""
    import json as _json

    from sqlalchemy import select

    from app.models.event import SecurityEvent
    from app.routers.ingest import _ingest_text

    ssh = "Jan 15 10:00:00 web01 sshd[123]: Failed password for root from 203.0.113.9 port 22 ssh2"
    body = "\n".join([
        _json.dumps({"message": ssh, "host": "web01", "source_type": "file"}),        # Vector
        _json.dumps({"log": ssh.replace("web01", "web02"), "date": 1.7e9}),          # Fluent Bit
        ssh.replace("web01", "web03"),                                              # bare line
        "",
    ])
    async with env["sessions"]() as db:
        result = await _ingest_text(db, body, "vector", None)
    assert result["stored"] == 3 and result["errors"] == 0
    async with env["sessions"]() as db:
        rows = (await db.execute(select(SecurityEvent.hostname, SecurityEvent.log_type, SecurityEvent.source_ip)
                                 .where(SecurityEvent.log_source == "vector"))).all()
    assert sorted(r.hostname for r in rows) == ["web01", "web02", "web03"]
    assert {r.source_ip for r in rows} == {"203.0.113.9"}
    assert all(r.log_type != "generic" for r in rows)
