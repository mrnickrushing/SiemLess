"""
Playbook executor: a pure, resumable interpreter for playbook steps.

It knows nothing about the database. The DB-backed engine
(:mod:`app.services.soar.engine`), the offline test harness and the "simulate
on alert" API all drive the same executor, so what a test or a dry run shows
is exactly what a live run does.

Step schema (YAML)::

    - id: block                      # unique, [a-z0-9_-]
      name: Block the source IP      # optional label
      phase: containment             # NIST SP 800-61 phase (see PHASES)
      action: cloudflare.block_ip    # registry name, or approval | set | stop | fail
      if: "steps.safety.safe_to_block and alert.severity in ['high', 'critical']"
      foreach: "public_ips(alert.source_ips)"   # run once per item; {{ item }} in params
      params: {ip: "{{ item }}", note: "SSH brute force {{ alert.id }}"}
      retries: 2                     # extra attempts on failure (max 5)
      backoff_seconds: 2             # doubles each retry (max 60)
      timeout_seconds: 30            # per attempt (max 300)
      on_failure: stop | continue | "goto:<step id>"
      auto_approved_reason: "..."    # required for high-risk external actions with no approval step before them

Approval step::

    - id: approve-suspend
      action: approval
      params: {title: "Suspend {{ alert.user }} in Okta?", summary: "...", timeout_minutes: 60}
      on_reject: abort | continue | "goto:<step id>"   # default abort
      on_timeout: abort | continue | "goto:<step id>"  # default abort
"""
from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Optional

from app.services.soar.actions import ActionContext, ActionError, get_action, redact, validate_params
from app.services.soar.expressions import ExpressionError, evaluate, render, truthy

PHASES = ("preparation", "detection_analysis", "containment", "eradication", "recovery", "post_incident")
PHASE_LABELS = {
    "preparation": "Preparation", "detection_analysis": "Detection & Analysis", "containment": "Containment",
    "eradication": "Eradication", "recovery": "Recovery", "post_incident": "Post-incident",
}
FLOW_ACTIONS = ("approval", "set", "stop", "fail")
STEP_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")

MAX_EXECUTIONS = 200       # total step executions per run (guards goto loops)
MAX_FOREACH = 50
OK_STATUSES = ("ok", "planned", "approved", "skipped_by_condition")


class PlaybookDefinitionError(ValueError):
    pass


def normalise_steps(steps: list) -> list[dict]:
    """Accept the original engine's step format (no ids, ``stop_on_failure``)."""
    out = []
    for i, raw in enumerate(steps or []):
        if not isinstance(raw, dict):
            raise PlaybookDefinitionError(f"step {i + 1} must be a mapping")
        s = dict(raw)
        s.setdefault("id", f"step{i + 1}")
        if "on_failure" not in s and "stop_on_failure" in s:
            s["on_failure"] = "stop" if s.pop("stop_on_failure") else "continue"
        s.setdefault("params", {})
        out.append(s)
    return out


@dataclass
class ApprovalRequest:
    step_id: str
    title: str
    summary: str
    timeout_minutes: int
    on_reject: str
    on_timeout: str
    plan: list[dict]          # what the next steps will do if approved


# An approval handler returns ("approved"|"rejected"|"pending"|"timeout", info dict)
ApprovalHandler = Callable[[ApprovalRequest, "RunState"], Awaitable[tuple[str, dict]]]
# Optional hook that can replace an action call (tests): return an output dict to short-circuit
ActionOverride = Callable[[Any, Any, dict], Awaitable[Optional[dict]]]


@dataclass
class RunState:
    status: str = "running"            # running|waiting_approval|completed|failed|aborted
    pc: int = 0
    records: list[dict] = field(default_factory=list)
    outputs: dict[str, dict] = field(default_factory=dict)
    vars: dict = field(default_factory=dict)
    executions: int = 0
    waiting: Optional[dict] = None     # {"step_id", "approval_id"}
    error: Optional[str] = None
    calls: list[dict] = field(default_factory=list)   # external/internal calls made (or planned)

    def to_dict(self) -> dict:
        return {"status": self.status, "pc": self.pc, "records": self.records, "outputs": self.outputs,
                "vars": self.vars, "executions": self.executions, "waiting": self.waiting,
                "error": self.error, "calls": self.calls}

    @classmethod
    def from_dict(cls, d: Optional[dict]) -> "RunState":
        d = d or {}
        return cls(status=d.get("status", "running"), pc=d.get("pc", 0), records=list(d.get("records") or []),
                   outputs=dict(d.get("outputs") or {}), vars=dict(d.get("vars") or {}),
                   executions=d.get("executions", 0), waiting=d.get("waiting"), error=d.get("error"),
                   calls=list(d.get("calls") or []))


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _step_view(rec_output: Any, status: str, error: Optional[str]) -> dict:
    view: dict = dict(rec_output) if isinstance(rec_output, dict) else {}
    view["output"] = rec_output
    view["ok"] = status in OK_STATUSES
    view["step_status"] = status
    view["error"] = error
    return view


class Executor:
    def __init__(
        self,
        steps: list,
        *,
        mode: str,
        action_ctx: ActionContext,
        alert: dict,
        rule: Optional[dict] = None,
        playbook: Optional[dict] = None,
        approval_handler: Optional[ApprovalHandler] = None,
        action_override: Optional[ActionOverride] = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ):
        if mode not in ("live", "dry_run"):
            raise PlaybookDefinitionError(f"mode must be live or dry_run, not {mode!r}")
        self.steps = normalise_steps(steps)
        self.index = {s["id"]: i for i, s in enumerate(self.steps)}
        self.mode = mode
        self.ctx = action_ctx
        self.ctx.dry_run = mode == "dry_run"
        self.alert = alert
        self.rule = rule or {}
        self.playbook = playbook or {}
        self.approval_handler = approval_handler
        self.action_override = action_override
        self.sleep = sleep

    # ------------------------------------------------------------------
    def context(self, state: RunState, item: Any = None) -> dict:
        ctx = {
            "alert": self.alert, "rule": self.rule, "playbook": self.playbook,
            "steps": state.outputs, "vars": state.vars,
            "run": {"mode": self.mode, "id": self.ctx.run_id},
            "events": self.alert.get("events") or [],
        }
        if item is not None:
            ctx["item"] = item
        return ctx

    def _jump(self, target: str, state: RunState, where: str) -> bool:
        if not target.startswith("goto:"):
            return False
        sid = target[5:].strip()
        if sid not in self.index:
            raise PlaybookDefinitionError(f"{where}: unknown goto target {sid!r}")
        state.pc = self.index[sid]
        return True

    def _record(self, state: RunState, step: dict, status: str, **extra) -> dict:
        rec = {"id": step["id"], "name": step.get("name") or step["id"], "action": step.get("action"),
               "phase": step.get("phase"), "status": status, "mode": self.mode, **extra}
        state.records.append(rec)
        state.outputs[step["id"]] = _step_view(extra.get("output"), status, extra.get("error"))
        return rec

    # ------------------------------------------------------------------
    async def run(self, state: Optional[RunState] = None) -> RunState:
        state = state or RunState()
        state.status = "running"
        while state.pc < len(self.steps):
            state.executions += 1
            if state.executions > MAX_EXECUTIONS:
                state.status, state.error = "failed", f"more than {MAX_EXECUTIONS} step executions (goto loop?)"
                return state
            step = self.steps[state.pc]
            started = time.perf_counter()
            started_at = _now()
            cond_expr = step.get("if")
            condition = None
            try:
                if cond_expr is not None:
                    result = truthy(cond_expr, self.context(state))
                    condition = {"expr": str(cond_expr), "result": bool(result)}
                    if not result:
                        self._record(state, step, "skipped_by_condition", condition=condition,
                                     started_at=started_at, duration_ms=0)
                        state.pc += 1
                        continue
                action = step.get("action", "")
                if action in FLOW_ACTIONS:
                    stop = await self._flow(step, state, condition, started_at)
                    if stop:
                        return state
                    continue
                await self._action_step(step, state, condition, started_at, started)
            except PlaybookDefinitionError as exc:
                state.status, state.error = "failed", str(exc)
                self._record(state, step, "failed", error=str(exc), condition=condition, started_at=started_at)
                return state
            except (ActionError, ExpressionError) as exc:
                self._record(state, step, "failed", error=str(exc), condition=condition, started_at=started_at,
                             duration_ms=round((time.perf_counter() - started) * 1000, 1))
                policy = str(step.get("on_failure", "stop"))
                if policy == "continue":
                    state.pc += 1
                    continue
                if self._jump(policy, state, f"step {step['id']} on_failure"):
                    continue
                state.status, state.error = "failed", f"step {step['id']}: {exc}"
                return state
            state.pc += 1
        state.status = "completed"
        return state

    # ------------------------------------------------------------------
    async def _flow(self, step: dict, state: RunState, condition: Optional[dict], started_at: str) -> bool:
        action = step["action"]
        ctx = self.context(state)
        if action == "set":
            values = render(step.get("params") or {}, ctx)
            if not isinstance(values, dict):
                raise ActionError("set: params must be a mapping")
            state.vars.update(values)
            self._record(state, step, "ok", output=values, condition=condition, started_at=started_at, duration_ms=0)
            state.pc += 1
            return False
        if action in ("stop", "fail"):
            reason = render((step.get("params") or {}).get("reason", ""), ctx)
            status = "ok" if action == "stop" else "failed"
            self._record(state, step, status, output={"reason": reason}, condition=condition,
                         started_at=started_at, duration_ms=0)
            state.status = "completed" if action == "stop" else "failed"
            state.error = reason if action == "fail" else None
            state.pc = len(self.steps)
            return True
        # approval
        params = step.get("params") or {}
        req = ApprovalRequest(
            step_id=step["id"],
            title=str(render(params.get("title", f"Approve playbook step {step['id']}"), ctx))[:500],
            summary=str(render(params.get("summary", ""), ctx))[:5000],
            timeout_minutes=max(1, min(int(params.get("timeout_minutes", 60)), 7 * 24 * 60)),
            on_reject=str(step.get("on_reject", "abort")),
            on_timeout=str(step.get("on_timeout", "abort")),
            plan=self.preview_after(state.pc, ctx),
        )
        if self.approval_handler is None:
            raise PlaybookDefinitionError("this run cannot request approvals")
        decision, info = await self.approval_handler(req, state)
        return self.apply_approval(step, state, decision, info, condition, started_at)

    def apply_approval(self, step: dict, state: RunState, decision: str, info: dict,
                       condition: Optional[dict] = None, started_at: Optional[str] = None) -> bool:
        """Record an approval decision. Returns True when the run must stop here."""
        started_at = started_at or _now()
        if decision == "pending":
            self._record(state, step, "waiting_approval", output=info, condition=condition, started_at=started_at)
            state.status = "waiting_approval"
            state.waiting = {"step_id": step["id"], "approval_id": info.get("approval_id")}
            return True
        state.waiting = None
        if decision == "approved":
            self._replace_or_record(state, step, "approved", info, condition, started_at)
            state.pc += 1
            return False
        policy = str(step.get("on_reject" if decision == "rejected" else "on_timeout", "abort"))
        self._replace_or_record(state, step, "rejected" if decision == "rejected" else "timed_out", info,
                                condition, started_at)
        if policy == "continue":
            state.pc += 1
            return False
        if self._jump(policy, state, f"step {step['id']} on_{'reject' if decision == 'rejected' else 'timeout'}"):
            return False
        state.status = "aborted"
        state.error = f"approval '{step['id']}' {decision}"
        return True

    def _replace_or_record(self, state, step, status, info, condition, started_at):
        # A resumed run already has a waiting_approval record for this step: update it in place.
        for rec in reversed(state.records):
            if rec["id"] == step["id"] and rec["status"] == "waiting_approval":
                rec["status"] = status
                rec["output"] = {**(rec.get("output") or {}), **info}
                rec["finished_at"] = _now()
                state.outputs[step["id"]] = _step_view(rec["output"], status, None)
                return
        self._record(state, step, status, output=info, condition=condition, started_at=started_at)

    def preview_after(self, pc: int, ctx: dict, limit: int = 8) -> list[dict]:
        """Rendered description of the steps an approval would unlock (best effort)."""
        out = []
        for s in self.steps[pc + 1: pc + 1 + limit]:
            if s.get("action") == "approval":
                break
            entry: dict = {"id": s["id"], "action": s.get("action"), "name": s.get("name") or s["id"]}
            if s.get("if"):
                entry["if"] = s["if"]
            try:
                if not s.get("foreach") and s.get("action") not in FLOW_ACTIONS:
                    spec = get_action(s["action"])
                    p = validate_params(spec, render(s.get("params") or {}, ctx))
                    entry["plan"] = redact(spec.plan(p))
                    entry["risk"] = spec.risk
            except Exception as exc:  # preview must never break the run
                entry["plan_unavailable"] = str(exc)[:200]
            out.append(entry)
        return out

    # ------------------------------------------------------------------
    async def _action_step(self, step: dict, state: RunState, condition, started_at, started) -> None:
        spec = get_action(step.get("action", ""))
        ctx = self.context(state)
        items: Optional[list] = None
        if step.get("foreach") is not None:
            raw = evaluate(str(step["foreach"]), ctx)
            if raw is None:
                raw = []
            if not isinstance(raw, list):
                raise ActionError(f"foreach must produce a list, got {type(raw).__name__}")
            items = raw[:MAX_FOREACH]
        runs = items if items is not None else [None]
        outputs, inputs, statuses = [], [], []
        attempts_total = 0
        for item in runs:
            params_raw = render(step.get("params") or {}, self.context(state, item) if items is not None else ctx)
            params = validate_params(spec, params_raw)
            inputs.append(redact(params.model_dump(exclude_none=True)))
            out, status, attempts = await self._invoke(spec, params, step, state)
            attempts_total += attempts
            outputs.append(out)
            statuses.append(status)
        status = "planned" if all(s == "planned" for s in statuses) else "ok"
        self._record(
            state, step, status,
            output=outputs if items is not None else outputs[0],
            inputs=inputs if items is not None else inputs[0],
            items=items, condition=condition, attempts=attempts_total,
            side_effects=spec.side_effects, risk=spec.risk, provider=spec.provider, template=spec.template,
            started_at=started_at, finished_at=_now(),
            duration_ms=round((time.perf_counter() - started) * 1000, 1),
        )

    async def _invoke(self, spec, params, step: dict, state: RunState) -> tuple[Any, str, int]:
        call = {"step": step["id"], "action": spec.name, "params": redact(params.model_dump(exclude_none=True)),
                "side_effects": spec.side_effects}
        if self.mode == "dry_run" and spec.side_effects != "none":
            plan = redact(spec.plan(params))
            state.calls.append({**call, "mode": "dry_run", "plan": plan})
            placeholder = spec.dry_run_output(params) if spec.dry_run_output else {}
            return {**placeholder, "dry_run": True, "would": plan}, "planned", 0
        retries = max(0, min(int(step.get("retries", 0)), 5))
        backoff = max(0.0, min(float(step.get("backoff_seconds", 1)), 60.0))
        timeout = max(1.0, min(float(step.get("timeout_seconds", 30)), 300.0))
        last_exc: Optional[Exception] = None
        for attempt in range(retries + 1):
            try:
                out = None
                if self.action_override is not None:
                    out = await self.action_override(spec, params, step)
                if out is None:
                    out = await asyncio.wait_for(spec.run(self.ctx, params), timeout=timeout)
                if spec.side_effects != "none":
                    state.calls.append({**call, "mode": self.mode})
                return redact(out), "ok", attempt + 1
            except asyncio.TimeoutError:
                last_exc = ActionError(f"{spec.name} timed out after {timeout:g}s")
            except ActionError as exc:
                last_exc = exc
            except Exception as exc:  # unexpected library errors become step failures, not crashes
                last_exc = ActionError(f"{spec.name}: {type(exc).__name__}: {exc}")
            if attempt < retries:
                await self.sleep(backoff * (2 ** attempt))
        raise last_exc  # type: ignore[misc]
