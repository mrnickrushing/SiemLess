"""
Database-backed playbook engine: matches alerts to playbooks, persists each
run's executor state so runs survive restarts and pause for approvals, and
resumes them when a human decides.
"""
from __future__ import annotations

import asyncio
import logging
import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alert import Alert
from app.models.soar import Playbook, PlaybookApproval, PlaybookRun
from app.services.soar.actions import ActionContext
from app.services.soar.executor import ApprovalRequest, Executor, RunState, normalise_steps
from app.services.soar.expressions import ExpressionError, truthy

logger = logging.getLogger(__name__)


def _log_safe(value: Any, limit: int = 200) -> str:
    """Neutralise CR/LF and control characters so alert/user data can't forge log lines."""
    text = str(value)[:limit].replace("\r", "\\r").replace("\n", "\\n")
    return "".join(ch if ch.isprintable() else f"\\x{ord(ch):02x}" for ch in text)

SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
MAX_CONTEXT_EVENTS = 10


async def alert_context(db: AsyncSession, alert: Optional[Alert]) -> tuple[dict, dict]:
    """Plain-data view of an alert (+ its rule and first events) for expressions and templates."""
    if alert is None:
        return {}, {}
    from app.models.event import SecurityEvent
    from app.models.rule import CorrelationRule

    rule: dict = {}
    if alert.rule_id:
        r = await db.get(CorrelationRule, alert.rule_id)
        if r is not None:
            rule = {"id": str(r.id), "uid": r.rule_uid, "name": r.name, "severity": r.severity,
                    "category": r.category, "mitre_techniques": r.techniques, "source": r.source}
    events: list[dict] = []
    ids = list(alert.event_ids or [])[:MAX_CONTEXT_EVENTS]
    if ids:
        try:
            rows = (await db.execute(select(SecurityEvent).where(SecurityEvent.id.in_(ids)))).scalars()
            for e in sorted(rows, key=lambda x: x.timestamp):
                events.append({
                    "id": str(e.id), "timestamp": e.timestamp.isoformat(), "log_type": e.log_type,
                    "action": e.action, "user": e.user, "source_ip": e.source_ip, "hostname": e.hostname,
                    "destination_ip": e.destination_ip, "destination_port": e.destination_port,
                    "country": e.country, "category": e.category, "message": e.message,
                    "parsed_fields": e.parsed_fields or {},
                })
        except Exception as exc:  # malformed ids should not break playbooks
            logger.debug("alert_context events: %s", _log_safe(exc))
    a = {
        "id": str(alert.id), "title": alert.title, "description": alert.description, "severity": alert.severity,
        "status": alert.status, "rule_id": str(alert.rule_id) if alert.rule_id else None,
        "rule_uid": rule.get("uid"), "mitre_technique": alert.mitre_technique, "mitre_tactic": alert.mitre_tactic,
        "source_ips": list(alert.source_ips or []), "affected_users": list(alert.affected_users or []),
        "event_ids": list(alert.event_ids or []), "hit_count": alert.hit_count, "risk_score": alert.risk_score,
        "created_at": alert.created_at.isoformat() if alert.created_at else None,
        "events": events, "event": events[0] if events else {},
        "user": (alert.affected_users or [None])[0], "source_ip": (alert.source_ips or [None])[0],
    }
    return a, rule


class PlaybookEngine:
    """Facade used by event ingestion, the API and the demo."""

    def __init__(self) -> None:
        self._worker_id = f"{os.getpid()}-{uuid.uuid4().hex[:16]}"
        self._queued_tasks: set[asyncio.Task] = set()

    # ------------------------------------------------------------------
    # Matching
    # ------------------------------------------------------------------
    async def evaluate_alert(self, db: AsyncSession, alert: Alert) -> list[str]:
        """Durably enqueue every matching playbook run before acknowledging its outbox row."""
        started: list[str] = []
        alert_dict, rule = await alert_context(db, alert)
        playbooks = (await db.execute(select(Playbook).where(Playbook.enabled == True))).scalars().all()  # noqa: E712
        queued: list[PlaybookRun] = []
        now = datetime.now(timezone.utc)
        for pb in playbooks:
            if not self.matches(pb, alert_dict, rule):
                continue
            if await self._in_cooldown(db, pb, str(alert.id)):
                continue
            run = PlaybookRun(
                id=str(uuid.uuid4()), playbook_id=pb.id, alert_id=str(alert.id), triggered_by="system",
                started_at=now, updated_at=now, status="queued", mode=pb.mode or "dry_run",
                playbook_name=pb.name, playbook_snapshot=normalise_steps(pb.steps or []),
                state=RunState().to_dict(), tenant_id=alert.tenant_id,
            )
            db.add(run)
            pb.run_count = (pb.run_count or 0) + 1
            pb.last_triggered_at = now
            queued.append(run)
            started.append(run.id)
        if queued:
            # Persist before acknowledging the outbox row. A restart can recover queued runs.
            await db.commit()
            for run in queued:
                self._schedule_queued(run.id)
        return started

    def _schedule_queued(self, run_id: str) -> None:
        task = asyncio.create_task(self._run_queued(run_id), name=f"siemless-playbook-{run_id}")
        self._queued_tasks.add(task)
        task.add_done_callback(self._queued_tasks.discard)

    async def recover_queued_runs(self) -> int:
        """Schedule durable queued runs and runs whose worker lease expired."""
        from app.database import AsyncSessionLocal

        now = datetime.now(timezone.utc)
        async with AsyncSessionLocal() as db:
            ids = (await db.execute(select(PlaybookRun.id).where(
                or_(PlaybookRun.status == "queued",
                    (PlaybookRun.status == "running") & PlaybookRun.lease_owner.is_not(None)
                    & (PlaybookRun.lease_until < now))
            ).limit(500))).scalars().all()
        for run_id in ids:
            self._schedule_queued(run_id)
        return len(ids)

    async def _heartbeat_queued_run(self, run_id: str) -> None:
        from app.database import AsyncSessionLocal

        while True:
            await asyncio.sleep(20)
            now = datetime.now(timezone.utc)
            try:
                async with AsyncSessionLocal() as db:
                    await db.execute(update(PlaybookRun).where(
                        PlaybookRun.id == run_id, PlaybookRun.lease_owner == self._worker_id,
                        PlaybookRun.status == "running",
                    ).values(lease_until=now + timedelta(seconds=90), updated_at=now))
                    await db.commit()
            except Exception as exc:  # a database blip must not stop the heartbeat for good
                logger.warning("Playbook run %s heartbeat failed: %s", _log_safe(run_id), _log_safe(exc))

    async def _run_queued(self, run_id: str) -> None:
        from app.database import AsyncSessionLocal

        now = datetime.now(timezone.utc)
        stalled = ((PlaybookRun.status == "running") & PlaybookRun.lease_owner.is_not(None)
                   & (PlaybookRun.lease_until < now))
        async with AsyncSessionLocal() as db:
            # Executor state is only saved when a run pauses or ends, so replaying a live run whose
            # worker died could repeat containment actions. Fail it and leave the decision to a human.
            lost = (await db.execute(
                update(PlaybookRun).where(PlaybookRun.id == run_id, PlaybookRun.mode == "live", stalled)
                .values(status="failed", lease_owner=None, lease_until=None, updated_at=now, finished_at=now,
                        error_message="The worker stopped during this live run. Some actions may already have run; "
                                      "check before starting it again.")
                .returning(PlaybookRun.id)
            )).first()
            if lost is not None:
                await db.commit()
                logger.error("Live playbook run %s lost its worker and was not replayed", _log_safe(run_id))
                return
            claimed = (await db.execute(
                update(PlaybookRun)
                .where(PlaybookRun.id == run_id, or_(PlaybookRun.status == "queued", stalled))
                .values(status="running", lease_owner=self._worker_id,
                        lease_until=now + timedelta(seconds=90), updated_at=now)
                .returning(PlaybookRun.id)
            )).first()
            await db.commit()
            if claimed is None:
                return
            run = await db.get(PlaybookRun, run_id)
            pb = await db.get(Playbook, run.playbook_id) if run else None
            if run is None:
                return
            heartbeat = asyncio.create_task(self._heartbeat_queued_run(run_id))
            from app.config import settings
            from app.services import tenancy
            try:
                # The outbox worker has no tenant, so act as the run's own: anything the playbook
                # creates belongs to that tenant. The tenant applies from the next transaction.
                await db.commit()
                with tenancy.scope(run.tenant_id if settings.MULTI_TENANT else tenancy.current()):
                    await self._drive(db, run, pb)
            except Exception as exc:
                logger.exception("Queued playbook run %s failed", _log_safe(run_id))
                run.status = "failed"
                run.error_message = f"engine error: {_log_safe(exc, 2000)}"
                run.finished_at = datetime.now(timezone.utc)
                run.lease_owner = None
                run.lease_until = None
                await db.commit()
            finally:
                heartbeat.cancel()
                try:
                    await heartbeat
                except asyncio.CancelledError:
                    pass

    async def _safe_recover_queued_runs(self) -> None:
        try:
            await self.recover_queued_runs()
        except Exception:
            logger.exception("Could not recover queued playbook runs")

    def matches(self, pb: Playbook, alert: dict, rule: dict) -> bool:
        cfg = pb.trigger_config or {}
        t = pb.trigger_type
        if t == "manual":
            return False
        if t == "alert_severity":
            return alert.get("severity") == cfg.get("severity")
        if t == "alert_rule":
            return str(alert.get("rule_id")) == str(cfg.get("rule_id", ""))
        if t != "detection":
            return False
        rules = cfg.get("rules") or []
        if rules and rule.get("uid") not in rules and str(alert.get("rule_id")) not in rules:
            return False
        if cfg.get("severity") and alert.get("severity") != cfg["severity"]:
            return False
        if cfg.get("min_severity") and SEV_RANK.get(alert.get("severity"), 0) < SEV_RANK[cfg["min_severity"]]:
            return False
        if cfg.get("if"):
            try:
                return truthy(cfg["if"], {"alert": alert, "rule": rule, "events": alert.get("events") or []})
            except ExpressionError as exc:
                logger.warning("Playbook %s trigger condition error: %s", _log_safe(pb.name), _log_safe(exc))
                return False
        return True

    async def _in_cooldown(self, db: AsyncSession, pb: Playbook, alert_id: str) -> bool:
        minutes = int((pb.trigger_config or {}).get("cooldown_minutes", 60))
        if minutes <= 0:
            return False
        since = datetime.now(timezone.utc) - timedelta(minutes=minutes)
        hit = (await db.execute(select(PlaybookRun.id).where(
            PlaybookRun.playbook_id == pb.id, PlaybookRun.alert_id == alert_id,
            PlaybookRun.started_at >= since).limit(1))).first()
        return hit is not None

    # ------------------------------------------------------------------
    # Running
    # ------------------------------------------------------------------
    async def _safe_start(self, playbook_id: str, alert_id: Optional[str], triggered_by: str, run_id: str,
                          mode: Optional[str] = None) -> None:
        try:
            await self.start_run(playbook_id, alert_id, triggered_by, run_id=run_id, mode=mode)
        except Exception as exc:
            logger.error("Playbook run %s crashed: %s", _log_safe(run_id), _log_safe(exc))

    async def start_run(self, playbook_id: str, alert_id: Optional[str], triggered_by: str,
                        run_id: Optional[str] = None, mode: Optional[str] = None,
                        test_hooks: Optional[dict] = None) -> Optional[str]:
        from app.database import AsyncSessionLocal

        async with AsyncSessionLocal() as db:
            pb = await db.get(Playbook, playbook_id)
            if pb is None:
                return None
            run_mode = mode or pb.mode or "dry_run"
            if run_mode == "live" and pb.mode != "live":
                run_mode = "dry_run"  # only an admin switching the playbook to live enables live runs
            run = PlaybookRun(
                id=run_id or str(uuid.uuid4()), playbook_id=pb.id, alert_id=alert_id, triggered_by=triggered_by,
                started_at=datetime.now(timezone.utc), status="running", mode=run_mode, playbook_name=pb.name,
                playbook_snapshot=normalise_steps(pb.steps or []), state=RunState().to_dict(),
            )
            db.add(run)
            pb.run_count = (pb.run_count or 0) + 1
            pb.last_triggered_at = datetime.now(timezone.utc)
            await db.commit()
            await self._drive(db, run, pb, test_hooks=test_hooks)
            return run.id

    async def _drive(self, db: AsyncSession, run: PlaybookRun, pb: Optional[Playbook],
                     resume: Optional[tuple[str, dict]] = None, test_hooks: Optional[dict] = None) -> None:
        alert_obj = await db.get(Alert, run.alert_id) if run.alert_id else None
        alert, rule = await alert_context(db, alert_obj)
        meta = (pb.meta if pb else None) or {}
        state = RunState.from_dict(run.state)
        if meta.get("vars") and not state.vars:
            state.vars = dict(meta["vars"])

        async def approval_handler(req: ApprovalRequest, st: RunState) -> tuple[str, dict]:
            appr = PlaybookApproval(
                id=str(uuid.uuid4()), run_id=run.id, playbook_id=run.playbook_id, playbook_name=run.playbook_name,
                step_id=req.step_id, alert_id=run.alert_id, mode=run.mode, title=req.title, summary=req.summary,
                plan=req.plan, status="pending",
                expires_at=datetime.now(timezone.utc) + timedelta(minutes=req.timeout_minutes),
            )
            db.add(appr)
            await db.flush()
            logger.warning("Playbook %s run %s waiting for approval %s: %s",
                           _log_safe(run.playbook_name), run.id, appr.id, _log_safe(req.title))
            return "pending", {"approval_id": appr.id, "title": req.title, "expires_at": appr.expires_at.isoformat()}

        ctx = ActionContext(alert=alert, run_id=run.id, playbook_name=run.playbook_name or "", db=db,
                            alert_obj=alert_obj, username=f"playbook:{run.playbook_name}")
        if test_hooks:
            for k, v in test_hooks.items():
                setattr(ctx, k, v)
        ex = Executor(run.playbook_snapshot or [], mode=run.mode, action_ctx=ctx, alert=alert, rule=rule,
                      playbook={"id": run.playbook_id, "name": run.playbook_name, **meta},
                      approval_handler=approval_handler)
        if resume is not None:
            decision, info = resume
            step = ex.steps[state.pc]
            if ex.apply_approval(step, state, decision, info):
                await self._persist(db, run, state)
                return
        try:
            state = await ex.run(state)
        except Exception as exc:  # never leave a run stuck in "running"
            logger.exception("Playbook run %s failed unexpectedly", run.id)
            state.status, state.error = "failed", f"engine error: {exc}"
        await self._persist(db, run, state)

    async def _persist(self, db: AsyncSession, run: PlaybookRun, state: RunState) -> None:
        run.state = state.to_dict()
        run.step_results = state.records
        run.status = state.status
        run.error_message = (state.error or "")[:2000] or None
        run.updated_at = datetime.now(timezone.utc)
        run.lease_owner = None
        run.lease_until = None
        if state.status in ("completed", "failed", "aborted"):
            run.finished_at = datetime.now(timezone.utc)
            from app.services import metrics
            metrics.PLAYBOOK_RUNS.labels(status=state.status, mode=run.mode or "unknown").inc()
        db.add(run)
        await db.commit()
        logger.info("Playbook '%s' run %s (%s): %s", _log_safe(run.playbook_name), run.id, run.mode, run.status)

    # ------------------------------------------------------------------
    # Approvals
    # ------------------------------------------------------------------
    async def decide(self, db: AsyncSession, approval_id: str, decision: str, username: str,
                     note: Optional[str] = None) -> Optional[PlaybookApproval]:
        """Compare-and-set the approval, then resume its run in the background."""
        if decision not in ("approve", "reject"):
            raise ValueError("decision must be approve or reject")
        now = datetime.now(timezone.utc)
        claimed = (await db.execute(
            update(PlaybookApproval)
            .where(PlaybookApproval.id == approval_id, PlaybookApproval.status == "pending",
                   or_(PlaybookApproval.expires_at.is_(None), PlaybookApproval.expires_at > now))
            .values(status="approved" if decision == "approve" else "rejected", decided_by=username,
                    decided_at=now, decision_note=note)
            .returning(PlaybookApproval.id)
        )).first()
        await db.commit()
        appr = await db.get(PlaybookApproval, approval_id)
        if claimed is None:
            return appr
        info = {"approval_id": approval_id, "decided_by": username, "decided_at": now.isoformat(), "note": note}
        await self.resume(appr.run_id, "approved" if decision == "approve" else "rejected", info)
        return appr

    async def resume(self, run_id: str, decision: str, info: dict) -> None:
        from app.database import AsyncSessionLocal

        async with AsyncSessionLocal() as db:
            claimed = (await db.execute(
                update(PlaybookRun).where(PlaybookRun.id == run_id, PlaybookRun.status == "waiting_approval")
                .values(status="running", updated_at=datetime.now(timezone.utc)).returning(PlaybookRun.id)
            )).first()
            await db.commit()
            if claimed is None:
                return
            run = await db.get(PlaybookRun, run_id)
            await db.refresh(run)
            pb = await db.get(Playbook, run.playbook_id)
            await self._drive(db, run, pb, resume=(decision, info))

    async def expire_approvals(self) -> int:
        """Time out pending approvals and resume their runs with the step's on_timeout policy."""
        from app.database import AsyncSessionLocal

        now = datetime.now(timezone.utc)
        async with AsyncSessionLocal() as db:
            rows = (await db.execute(
                update(PlaybookApproval)
                .where(PlaybookApproval.status == "pending", PlaybookApproval.expires_at <= now)
                .values(status="expired", decided_at=now, decided_by="system:timeout")
                .returning(PlaybookApproval.id, PlaybookApproval.run_id)
            )).all()
            await db.commit()
        for appr_id, run_id in rows:
            await self.resume(run_id, "timeout", {"approval_id": appr_id, "decided_by": "system:timeout"})
        return len(rows)

    async def approval_loop(self, interval: int = 60) -> None:
        while True:
            await asyncio.sleep(interval)
            try:
                await self.expire_approvals()
            except Exception as exc:
                logger.debug("approval expiry sweep failed: %s", _log_safe(exc))
            await self._safe_recover_queued_runs()

    # ------------------------------------------------------------------
    # Manual trigger + simulation
    # ------------------------------------------------------------------
    async def trigger_manual(self, db: AsyncSession, playbook_id: str, alert_id: Optional[str],
                             triggered_by: str) -> str:
        if await db.get(Playbook, playbook_id) is None:
            raise ValueError(f"Playbook {playbook_id} not found")
        run_id = str(uuid.uuid4())
        asyncio.create_task(self._safe_start(playbook_id, alert_id, triggered_by, run_id))
        return run_id

    async def simulate(self, db: AsyncSession, steps: list, alert: Optional[Alert],
                       playbook: Optional[dict] = None, vars_: Optional[dict] = None) -> dict:
        """Dry-run every step against an alert without persisting anything. Approvals are shown as gates and
        assumed approved so the whole plan renders. Enrichment reads run for real."""
        alert_dict, rule = await alert_context(db, alert)
        ctx = ActionContext(alert=alert_dict, run_id="simulation", playbook_name=(playbook or {}).get("name", ""),
                            db=db, alert_obj=alert)
        gates: list[dict] = []

        async def approve_all(req: ApprovalRequest, st: RunState) -> tuple[str, dict]:
            gates.append({"step_id": req.step_id, "title": req.title, "summary": req.summary,
                          "timeout_minutes": req.timeout_minutes, "plan": req.plan})
            return "approved", {"simulated": True, "title": req.title}

        ex = Executor(steps, mode="dry_run", action_ctx=ctx, alert=alert_dict, rule=rule, playbook=playbook or {},
                      approval_handler=approve_all)
        state = RunState(vars=dict(vars_ or {}))
        state = await ex.run(state)
        await db.rollback()  # enrichment must not leave writes behind (e.g. TI last_seen)
        return {"status": state.status, "error": state.error, "steps": state.records, "approvals": gates,
                "calls": state.calls, "alert": {k: alert_dict.get(k) for k in ("id", "title", "severity")}}


engine = PlaybookEngine()
