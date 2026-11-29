"""
Purple-team validation: run a real atomic test on an opted-in lab endpoint,
then check whether the detection that should catch it actually raised an
alert for that host. Turns "this rule maps to T1053.003" into "T1053.003 was
executed on web01 at 10:02 and caught 14 s later".

The test code lives in the agent binary (agent/internal/atomic); the server
sends only a test id from this catalog, and the agent refuses atomic commands
unless it was started with --allow-atomic.
"""
from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.endpoint import Endpoint, EndpointCommand
from app.models.purple import PurpleRun

logger = logging.getLogger(__name__)

# Mirrors agent/internal/atomic/catalog.go (a test asserts the two stay in step).
CATALOG: dict[str, dict] = {
    "T1018-arp-cache": {
        "technique": "T1018", "name": "Remote System Discovery: read the ARP cache (ip neigh show)",
        "os": "linux", "expected_rules": ["lnx-arp-cache-discovery"], "window_minutes": 5,
        "needs": "auditd exec logging (agent docs)",
    },
    "T1053.003-crontab": {
        "technique": "T1053.003", "name": "Scheduled Task/Job: install a user crontab (restored afterwards)",
        "os": "linux", "expected_rules": ["lnx-crontab-installed"], "window_minutes": 5,
        "needs": "auditd exec logging (agent docs)",
    },
    "T1003.008-shadow-read": {
        "technique": "T1003.008", "name": "OS Credential Dumping: read /etc/shadow (agent runs as root)",
        "os": "linux", "expected_rules": ["lnx-shadow-file-read"], "window_minutes": 5,
        "needs": "auditd watch on /etc/shadow (agent docs)",
    },
}


async def start_run(db: AsyncSession, ep: Endpoint, test_id: str, requested_by: str) -> PurpleRun:
    from app.routers.endpoints import queue_command

    test = CATALOG.get(test_id)
    if test is None:
        raise ValueError(f"unknown atomic test {test_id!r}")
    if not ep.atomic_enabled:
        raise ValueError("this endpoint was not started with --allow-atomic (lab hosts only)")
    if test["os"] != ep.os:
        raise ValueError(f"{test_id} runs on {test['os']}, this endpoint is {ep.os}")
    cmd = await queue_command(db, ep, "atomic", requested_by=requested_by, params={"test_id": test_id},
                              reason=f"purple-team validation of {test['technique']}")
    run = PurpleRun(id=str(uuid.uuid4()), endpoint_id=ep.id, hostname=ep.hostname, test_id=test_id,
                    technique=test["technique"], expected_rules=test["expected_rules"], command_id=cmd.id,
                    status="queued", requested_by=requested_by)
    db.add(run)
    await db.commit()
    return run


async def record_atomic_result(db: AsyncSession, cmd: EndpointCommand) -> None:
    run = (await db.execute(select(PurpleRun).where(PurpleRun.command_id == cmd.id))).scalars().first()
    if run is None:
        return
    ok = bool((cmd.result or {}).get("ok"))
    run.status = "executed" if ok else "failed"
    run.executed_at = cmd.finished_at or datetime.now(timezone.utc)
    started = cmd.sent_at or run.executed_at
    run.details = {"agent_output": ((cmd.result or {}).get("output") or "")[-4000:],
                   "started_at": started.isoformat()}
    if not ok:
        run.resolved_at = run.executed_at
    await db.commit()


async def evaluate(db: AsyncSession, now: datetime | None = None) -> int:
    """Resolve executed runs: detected if an expected rule's alert cites an event from this host after
    the test ran; missed once the window passes. Alerts are matched by their event ids, so a test that
    re-fires a deduplicated alert still counts."""
    from app.models.alert import Alert
    from app.models.event import SecurityEvent
    from app.models.rule import CorrelationRule

    now = now or datetime.now(timezone.utc)
    runs = (await db.execute(select(PurpleRun).where(PurpleRun.status == "executed"))).scalars().all()
    changed = 0
    for run in runs:
        window = timedelta(minutes=CATALOG.get(run.test_id, {}).get("window_minutes", 5))
        # Evidence is this execution only: from when the agent picked the test up (less a little
        # clock skew) to the end of the window, and never earlier than the previous run of the
        # same test on the same host, so an old run's alert cannot count for a new one.
        try:
            started = datetime.fromisoformat((run.details or {})["started_at"])
        except (KeyError, TypeError, ValueError):
            started = run.executed_at
        since = started - timedelta(seconds=30)
        earlier = (await db.execute(select(PurpleRun.executed_at, PurpleRun.details).where(
            PurpleRun.hostname == run.hostname, PurpleRun.test_id == run.test_id,
            PurpleRun.tenant_id == run.tenant_id, PurpleRun.id != run.id,
            PurpleRun.executed_at < run.executed_at).order_by(PurpleRun.executed_at.desc()).limit(20))).all()
        if earlier and earlier[0].executed_at >= since:
            since = earlier[0].executed_at + timedelta(microseconds=1)
        # Events an earlier run of this test was already credited with never count again.
        credited = {e for r in earlier for e in ((r.details or {}).get("evidence_event_ids") or [])}
        # Runs are evaluated by a background job that sees every tenant, so both evidence
        # queries are pinned to the run's tenant: another customer's "dc01" never counts.
        events = (await db.execute(select(SecurityEvent.id).where(
            SecurityEvent.tenant_id == run.tenant_id, SecurityEvent.hostname == run.hostname,
            SecurityEvent.timestamp >= since, SecurityEvent.timestamp <= run.executed_at + window)
            .limit(5000))).scalars().all()
        event_ids = {str(e) for e in events} - credited
        hit: list[str] = []
        evidence: set[str] = set()
        if event_ids:
            alerts = (await db.execute(select(Alert.id, Alert.event_ids).join(
                CorrelationRule, CorrelationRule.id == Alert.rule_id).where(
                Alert.tenant_id == run.tenant_id,
                CorrelationRule.rule_uid.in_(run.expected_rules)).order_by(Alert.created_at.desc()).limit(200))).all()
            for a in alerts:
                cited = event_ids & {str(x) for x in (a.event_ids or [])}
                if cited:
                    hit.append(str(a.id))
                    evidence |= cited
        if hit:
            run.status, run.resolved_at, run.alert_ids = "detected", now, hit[:20]
            run.details = {**(run.details or {}), "evidence_event_ids": sorted(evidence)[:50],
                           "time_to_detect_seconds": round((now - run.executed_at).total_seconds(), 1)}
            changed += 1
        elif now - run.executed_at > window:
            run.status, run.resolved_at = "missed", now
            changed += 1
    if changed:
        await db.commit()
    return changed


def coverage(runs: list[PurpleRun]) -> dict[str, dict]:
    """Latest result per technique: what live testing has proven, not just what rules claim."""
    out: dict[str, dict] = {}
    for r in sorted(runs, key=lambda r: r.created_at):
        if r.status in ("detected", "missed", "failed"):
            out[r.technique] = {"status": r.status, "test_id": r.test_id, "hostname": r.hostname,
                                "at": (r.resolved_at or r.created_at).isoformat()}
    return out


async def evaluation_loop(interval_seconds: int = 20) -> None:
    from app.database import AsyncSessionLocal

    while True:
        await asyncio.sleep(interval_seconds)
        try:
            async with AsyncSessionLocal() as db:
                await evaluate(db)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Purple-team evaluation failed: %s", exc)
