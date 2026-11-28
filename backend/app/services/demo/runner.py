"""
Demo-mode runner: replays scenarios through the real ingestion path.

Every planned record is parsed by LogParser and stored with ``store_event``,
so alerts come from the live correlation engine exactly as they would for
real logs. Only the follow-ups a human or an LLM would normally produce (the
case, the AI triage draft, the containment proposal, closing benign alerts
for the metrics page) are scripted, and those are clearly labelled.
"""
from __future__ import annotations

import asyncio
import logging
import random
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import delete, func, select

from app.config import settings
from app.services.demo.scenarios import PlannedEvent, Scenario, load_scenarios, plan, render, resolve_vars

logger = logging.getLogger(__name__)

DEMO_AGENT = "agent:demo-triage"
SCRIPTED_PREFIX = "[Scripted demo agent — canned text, not an LLM] "


@dataclass
class RunResult:
    scenario: str
    started_at: datetime
    finished_at: Optional[datetime] = None
    events: int = 0
    event_ids: list[str] = field(default_factory=list)
    alerts: dict[str, str] = field(default_factory=dict)     # rule_uid -> alert id
    expected: list[str] = field(default_factory=list)
    case_id: Optional[str] = None
    triage_ids: list[str] = field(default_factory=list)
    proposal_ids: list[str] = field(default_factory=list)
    error: Optional[str] = None

    @property
    def missing(self) -> list[str]:
        return [r for r in self.expected if r not in self.alerts]

    def as_dict(self) -> dict:
        return {
            "scenario": self.scenario,
            "started_at": self.started_at.isoformat(),
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "events": self.events, "alerts_fired": sorted(self.alerts), "expected": self.expected,
            "missing": self.missing, "case_id": self.case_id, "triage_ids": self.triage_ids,
            "proposal_ids": self.proposal_ids, "error": self.error,
        }


class DemoState:
    """What the demo is doing right now (served by GET /demo/status)."""

    def __init__(self) -> None:
        self.lock = asyncio.Lock()
        self.running: Optional[str] = None
        self.current_step: Optional[str] = None
        self.step_index = 0
        self.step_total = 0
        self.last_started_at: Optional[datetime] = None
        self.last_result: Optional[RunResult] = None
        self.next_replay_at: Optional[datetime] = None
        self.rotation = 0
        self.task: Optional[asyncio.Task] = None


state = DemoState()


# ---------------------------------------------------------------------------
# Storing events
# ---------------------------------------------------------------------------

async def _store(ev: PlannedEvent, scenario_id: str) -> str:
    from app.database import AsyncSessionLocal
    from app.services.event_store import store_event
    from app.services.parsers import LogParser

    parser = LogParser()
    if isinstance(ev.record, dict):
        parsed = parser.parse_structured(ev.record, log_source=ev.log_source)
    else:
        parsed = parser.parse(ev.record, log_source=ev.log_source)
    schema = parser.normalize(parsed)
    tags = sorted({*(schema.tags or []), "demo", f"scenario:{scenario_id}"})
    schema = schema.model_copy(update={"timestamp": ev.timestamp, "tags": tags})
    async with AsyncSessionLocal() as db:
        event = await store_event(db, schema, log_source=ev.log_source)
        return str(event.id)


async def _alerts_for_run(db, event_ids: set[str], rule_uids: Optional[list[str]] = None) -> dict[str, Any]:
    """Map rule_uid -> the Alert that includes events from this run."""
    from app.models.alert import Alert
    from app.models.rule import CorrelationRule

    q = (select(Alert, CorrelationRule.rule_uid)
         .join(CorrelationRule, Alert.rule_id == CorrelationRule.id)
         .order_by(Alert.created_at.desc()).limit(500))
    if rule_uids:
        q = q.where(CorrelationRule.rule_uid.in_(rule_uids))
    found: dict[str, Any] = {}
    for alert, uid in (await db.execute(q)).all():
        if uid in found:
            continue
        if event_ids & set(alert.event_ids or []):
            found[uid] = alert
    return found


async def _resolve_previous(scenario: Scenario) -> None:
    """
    Close alerts left open by earlier replays of this scenario, so a replay
    raises fresh alerts instead of bumping the hit count of old ones.
    """
    from app.database import AsyncSessionLocal
    from app.models.alert import Alert
    from app.models.rule import CorrelationRule

    if not scenario.expects:
        return
    now = datetime.now(timezone.utc)
    async with AsyncSessionLocal() as db:
        rows = (await db.execute(
            select(Alert).join(CorrelationRule, Alert.rule_id == CorrelationRule.id).where(
                CorrelationRule.rule_uid.in_(scenario.expects),
                Alert.status.in_(["open", "investigating"]),
            )
        )).scalars()
        for a in rows:
            a.status = "resolved"
            a.triaged_at = a.triaged_at or now
            a.resolved_at = now
            a.notes = ((a.notes + "\n") if a.notes else "") + "Demo reset: closed before the scenario replayed."
            db.add(a)
        await db.commit()


# ---------------------------------------------------------------------------
# Scripted follow-ups
# ---------------------------------------------------------------------------

async def _after(scenario: Scenario, variables: dict, result: RunResult) -> None:
    from app.database import AsyncSessionLocal
    from app.models.agent import AgentAction, AgentTriageReport
    from app.services.alert_grouping import create_case_from_alert

    now = datetime.now(timezone.utc)
    async with AsyncSessionLocal() as db:
        alerts = await _alerts_for_run(db, set(result.event_ids))
        result.alerts = {uid: str(a.id) for uid, a in alerts.items()}
        for hook in scenario.after:
            action = hook.get("action")
            alert = alerts.get(hook.get("rule", ""))
            if alert is None and action != "propose":
                logger.warning("Demo %s: hook %s skipped, rule %s did not fire",
                               scenario.id, action, hook.get("rule"))
                continue
            ctx = {**variables, "alert_title": alert.title if alert else ""}
            if action == "open_case":
                case = await create_case_from_alert(
                    db, alert, username="demo-scenario",
                    title=render(hook.get("title"), ctx, now) if hook.get("title") else None)
                result.case_id = case["case_id"]
            elif action == "triage_draft":
                evidence = [{"type": "alert", "ref": str(alert.id), "note": alert.title}]
                evidence += [{"type": "event", "ref": eid, "note": "contributing event"}
                             for eid in (alert.event_ids or [])[:4]]
                for other_uid in hook.get("cite_rules") or []:
                    other = alerts.get(other_uid)
                    if other is not None:
                        evidence.append({"type": "alert", "ref": str(other.id), "note": other.title})
                report = AgentTriageReport(
                    id=uuid.uuid4(), alert_id=str(alert.id), agent=DEMO_AGENT,
                    summary=SCRIPTED_PREFIX + render(hook["summary"], ctx, now).strip(),
                    verdict=hook.get("verdict", "needs_review"),
                    confidence=float(hook.get("confidence", 0.5)),
                    evidence=evidence,
                    recommended_actions=render(hook.get("recommended_actions"), ctx, now),
                    status="draft",
                )
                db.add(report)
                result.triage_ids.append(str(report.id))
            elif action == "propose":
                target_alert = alerts.get(hook.get("rule", ""))
                proposal = AgentAction(
                    id=uuid.uuid4(), action=hook["containment"], target=render(hook["target"], ctx, now),
                    alert_id=str(target_alert.id) if target_alert else None,
                    justification=SCRIPTED_PREFIX + render(hook["justification"], ctx, now).strip(),
                    evidence=[{"type": "alert", "ref": str(a.id), "note": a.title}
                              for uid, a in alerts.items() if uid in (hook.get("cite_rules") or [hook.get("rule")])],
                    requested_by=DEMO_AGENT, status="pending_approval",
                    expires_at=now + timedelta(minutes=settings.AGENT_ACTION_TTL_MINUTES),
                )
                db.add(proposal)
                result.proposal_ids.append(str(proposal.id))
            elif action == "close_alert":
                # Analyst outcome for benign activity, so FP rate and time to
                # triage on the metrics page have real numbers behind them.
                triage_min = float(hook.get("triage_minutes", 5))
                resolve_min = float(hook.get("resolve_minutes", triage_min + 5))
                alert.created_at = now - timedelta(minutes=resolve_min + 1)
                alert.triaged_at = alert.created_at + timedelta(minutes=triage_min)
                alert.resolved_at = alert.created_at + timedelta(minutes=resolve_min)
                alert.status = hook.get("status", "false_positive")
                alert.notes = render(hook.get("note", "Closed by the demo analyst."), ctx, now)
                db.add(alert)
        await db.commit()


# ---------------------------------------------------------------------------
# Running
# ---------------------------------------------------------------------------

async def run_scenario(
    scenario_id: str,
    live: bool = False,
    variables: Optional[dict] = None,
    seed: Optional[int] = None,
) -> RunResult:
    """
    Replay one scenario in-process. ``live`` waits between steps
    (DEMO_STEP_PAUSE_SECONDS) so a viewer watches alerts arrive one by one.
    """
    scenarios = load_scenarios()
    if scenario_id not in scenarios:
        raise KeyError(f"unknown scenario {scenario_id!r}; have {sorted(scenarios)}")
    scenario = scenarios[scenario_id]
    variables = variables if variables is not None else resolve_vars(scenario.vars, random.Random(seed))
    result = RunResult(scenario=scenario.id, started_at=datetime.now(timezone.utc),
                       expected=list(scenario.expects))
    async with state.lock:
        state.running = scenario.id
        state.last_started_at = result.started_at
        state.step_total = len(scenario.steps)
        try:
            await _resolve_previous(scenario)
            from app.services.correlation import correlation_engine
            from app.database import AsyncSessionLocal
            async with AsyncSessionLocal() as db:
                await correlation_engine.load_rules(db)  # make sure freshly seeded rules are live
            events = plan(scenario, variables=variables,
                          pause=settings.DEMO_STEP_PAUSE_SECONDS if live else 0.0)
            for ev in events:
                if live and ev.pause:
                    await asyncio.sleep(ev.pause)
                state.current_step = ev.title
                state.step_index = ev.step + 1
                result.event_ids.append(await _store(ev, scenario.id))
                result.events += 1
            await _after(scenario, variables, result)
        except Exception as exc:  # keep the demo loop alive
            logger.exception("Demo scenario %s failed", scenario.id)
            result.error = str(exc)
        finally:
            result.finished_at = datetime.now(timezone.utc)
            state.last_result = result
            state.running = None
            state.current_step = None
    logger.info("Demo scenario %s: %d events, alerts=%s, missing=%s",
                scenario.id, result.events, sorted(result.alerts), result.missing)
    return result


async def prune(hours: Optional[int] = None) -> dict:
    """Delete demo-mode data older than DEMO_RETENTION_HOURS (demo mode only)."""
    from app.database import AsyncSessionLocal
    from app.models.agent import AgentAction, AgentAuditLog, AgentTriageReport
    from app.models.alert import Alert
    from app.models.case import Case
    from app.models.event import SecurityEvent

    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours or settings.DEMO_RETENTION_HOURS)
    counts = {}
    async with AsyncSessionLocal() as db:
        for name, model, col in (
            ("events", SecurityEvent, SecurityEvent.received_at),
            ("alerts", Alert, Alert.created_at),
            ("cases", Case, Case.created_at),
            ("triage", AgentTriageReport, AgentTriageReport.created_at),
            ("proposals", AgentAction, AgentAction.created_at),
            ("audit", AgentAuditLog, AgentAuditLog.created_at),
        ):
            res = await db.execute(delete(model).where(col < cutoff))
            counts[name] = res.rowcount or 0
        await db.commit()
    return counts


def attack_rotation() -> list[str]:
    available = load_scenarios()
    return [s.strip() for s in settings.DEMO_SCENARIOS.split(",") if s.strip() in available]


async def seed_if_empty() -> list[RunResult]:
    """First start (or after a long idle): fill the dashboards at once."""
    from app.database import AsyncSessionLocal
    from app.models.event import SecurityEvent

    since = datetime.now(timezone.utc) - timedelta(hours=settings.DEMO_RETENTION_HOURS)
    async with AsyncSessionLocal() as db:
        recent = (await db.execute(
            select(func.count()).select_from(SecurityEvent).where(SecurityEvent.received_at >= since)
        )).scalar() or 0
    if recent:
        return []
    results = []
    for sid in ["noisy-monday", *attack_rotation()]:
        if sid in load_scenarios():
            results.append(await run_scenario(sid, live=False))
    return results


def next_attack() -> Optional[str]:
    rotation = attack_rotation()
    if not rotation:
        return None
    sid = rotation[state.rotation % len(rotation)]
    state.rotation += 1
    return sid


async def replay_now(scenario_id: Optional[str] = None, background: bool = False) -> str:
    """
    Start a live replay of an attack scenario in the background and return its
    id. ``background`` also replays the benign "noisy-monday" traffic first;
    the scheduled loop does that, visitor-triggered replays do not (repeating
    it every couple of minutes would itself look like a brute force).
    """
    sid = scenario_id or next_attack()
    if sid is None:
        raise KeyError("no attack scenarios configured")

    async def _go() -> None:
        if background and "noisy-monday" in load_scenarios():
            await run_scenario("noisy-monday", live=False)
        await run_scenario(sid, live=True)

    state.task = asyncio.create_task(_go())
    return sid


async def demo_loop() -> None:
    interval = max(1, settings.DEMO_REPLAY_INTERVAL_MINUTES) * 60
    try:
        await seed_if_empty()
    except Exception:
        logger.exception("Demo seeding failed")
    while True:
        state.next_replay_at = datetime.now(timezone.utc) + timedelta(seconds=interval)
        await asyncio.sleep(interval)
        try:
            removed = await prune()
            logger.info("Demo prune: %s", removed)
            if state.running is None:
                await replay_now(background=True)
        except Exception:
            logger.exception("Demo replay failed")


def start_demo_loop() -> asyncio.Task:
    return asyncio.create_task(demo_loop())
