"""
Offline playbook test harness (``backend/playbooks/tests/*.yml``).

Each case builds an alert from real sample logs (the same files the
detection tests use), optionally proves the triggering detection fires on
them, then runs the playbook through the real executor with every action
mocked and recorded. Expectations assert the path taken: which steps ran or
were skipped, which approvals were requested, the final status and the exact
calls made to external systems.

Case format::

    playbook: aws-console-login-without-mfa-response
    cases:
      - name: unexpected country → approval → console login disabled
        alert: {rule_uid: aws-console-login-without-mfa, severity: high}
        events:
          - sample: aws/console_login.json
            patch: {additionalEventData.MFAUsed: "No"}
        mode: live                       # live (default) | dry_run
        mocks:                           # by step id or action name
          history: {countries: [Germany]}
        approvals: {approve-disable: approve}   # approve (default) | reject | timeout
        expect:
          status: completed
          ran: [history, approve-disable, disable-login]
          skipped: [close-benign]
          approvals: [approve-disable]
          calls:
            - {action: aws.disable_console_login, params: {user_name: mary.major}}
          no_calls: [aws.quarantine_principal]
"""
from __future__ import annotations

import copy
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, Optional

from app.services.soar.actions import ActionContext, load_all
from app.services.soar.executor import ApprovalRequest, Executor, RunState

RAN = ("ok", "planned", "approved")
# Content packs test their playbooks against their own detection rules too.
EXTRA_RULES: ContextVar[Optional[dict]] = ContextVar("siemless_extra_rules", default=None)
# Pure actions that are safe and meaningful to run for real in tests.
REAL_IN_TESTS = {"network.check_block_safety", "aws.exposed_admin_ingress"}
DEFAULT_MOCKS: dict[str, dict] = {
    "ti.lookup": {"found": False, "verdict": "unknown"},
    "asset.lookup": {"found": False, "criticality": "unknown", "owner": None},
    "user.signin_history": {"events": 0, "successes": 0, "failures": 0, "countries": [], "known_ips": []},
    "alert.related": {"count": 0, "alerts": []},
    "geoip.lookup": {"country": None, "asn": None},
    "case.create": {"case_id": "00000000-case-test", "tasks": 0},
    "okta.user_factors": {"factors": []},
    "events.query": {"count": 0, "users": [], "hosts": [], "event_ids": []},
    "k8s.capture_pod_evidence": {"node": "kind-worker", "images": [], "manifest": {}, "logs": ""},
}


@dataclass
class PlaybookCaseResult:
    playbook: str
    name: str
    passed: bool
    status: str
    problems: list[str] = field(default_factory=list)
    records: list[dict] = field(default_factory=list)
    calls: list[dict] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"playbook": self.playbook, "case": self.name, "passed": self.passed, "status": self.status,
                "problems": self.problems,
                "steps": [{"id": r["id"], "status": r["status"]} for r in self.records],
                "calls": [{"action": c["action"], "params": c["params"]} for c in self.calls]}


def build_alert(case: dict) -> tuple[dict, dict, list]:
    """Alert dict (+ rule dict, raw DetectionEvents) from a case's alert fields and sample events."""
    from app.services.detection.harness import expand_events

    raw_events = expand_events(case.get("events") or [])
    events = [{
        "id": e.id, "timestamp": e.timestamp.isoformat(), "log_type": e.log_type, "action": e.action,
        "user": e.user, "source_ip": e.source_ip, "hostname": e.hostname, "country": e.country,
        "destination_ip": e.destination_ip, "destination_port": e.destination_port,
        "category": e.category, "message": e.message, "parsed_fields": e.parsed_fields or {},
    } for e in raw_events]
    a = dict(case.get("alert") or {})
    ips = a.get("source_ips") or list(dict.fromkeys(e["source_ip"] for e in events if e["source_ip"]))
    users = a.get("affected_users") or list(dict.fromkeys(e["user"] for e in events if e["user"]))
    alert = {
        "id": a.get("id", "11111111-2222-3333-4444-555555555555"), "title": a.get("title", "Test alert"),
        "severity": a.get("severity", "high"), "status": a.get("status", "open"),
        "rule_uid": a.get("rule_uid"), "rule_id": a.get("rule_id"),
        "mitre_technique": a.get("mitre_technique"), "hit_count": a.get("hit_count", 1),
        "source_ips": ips, "affected_users": users, "event_ids": [e["id"] for e in events],
        "events": events, "event": events[0] if events else {},
        "user": users[0] if users else None, "source_ip": ips[0] if ips else None,
        "risk_score": a.get("risk_score"),
    }
    rule = {"uid": a.get("rule_uid"), "name": a.get("rule_uid"), "severity": alert["severity"]}
    return alert, rule, raw_events


def _subset(expected: Any, actual: Any) -> bool:
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(k in actual and _subset(v, actual[k]) for k, v in expected.items())
    if isinstance(expected, list):
        return isinstance(actual, list) and len(expected) == len(actual) and all(
            _subset(e, a) for e, a in zip(expected, actual))
    return expected == actual


async def run_case(spec: Any, case: dict) -> PlaybookCaseResult:
    """Run one test case for a PlaybookSpec (or anything with ``id`` / ``steps`` / ``vars``)."""
    load_all()
    uid = getattr(spec, "id", "playbook")
    name = case.get("name", "unnamed case")
    problems: list[str] = []
    try:
        alert, rule, raw_events = build_alert(case)
    except Exception as exc:
        return PlaybookCaseResult(uid, name, False, "error", [f"fixture error: {exc}"])

    if alert.get("rule_uid") and raw_events and not case.get("skip_rule_check"):
        from app.services.detection.harness import run_case as run_detection_case
        from app.services.detection.library import load_library

        rules = {s.id: s for s in load_library()}
        rules.update(EXTRA_RULES.get() or {})
        det = rules.get(alert["rule_uid"])
        if det is None:
            problems.append(f"unknown detection rule {alert['rule_uid']!r}")
        else:
            res = run_detection_case(det, {"name": "trigger", "expect": "alert", "events": case["events"]})
            if not res.passed:
                problems.append(f"detection {alert['rule_uid']} did not fire on the case's events "
                                "(the playbook would never be triggered)")

    mocks = case.get("mocks") or {}
    decisions = case.get("approvals") or {}
    requested: list[str] = []

    mock_log: list[str] = []

    async def override(spec_, params, step) -> Optional[dict]:
        if spec_.name in REAL_IN_TESTS and step["id"] not in mocks and spec_.name not in mocks:
            return None
        mock_log.append(step["id"])
        out = mocks.get(step["id"], mocks.get(spec_.name, DEFAULT_MOCKS.get(spec_.name, {"mocked": True})))
        if isinstance(out, dict) and out.get("raise"):
            from app.services.soar.actions import ActionError
            raise ActionError(str(out["raise"]))
        return copy.deepcopy(out)

    async def approvals(req: ApprovalRequest, st: RunState) -> tuple[str, dict]:
        requested.append(req.step_id)
        d = decisions.get(req.step_id, "approve")
        mapping = {"approve": "approved", "reject": "rejected", "timeout": "timeout", "pending": "pending"}
        return mapping.get(d, "approved"), {"decided_by": "test-analyst", "title": req.title,
                                            "approval_id": f"test-{req.step_id}"}

    mode = case.get("mode", "live")
    ctx = ActionContext(alert=alert, run_id="test-run", playbook_name=uid, integrations={})
    meta_vars = {**(getattr(spec, "vars", {}) or {}), **(case.get("vars") or {})}
    ex = Executor(spec.steps, mode=mode, action_ctx=ctx, alert=alert, rule=rule,
                  playbook={"id": uid, "name": getattr(spec, "name", uid)},
                  approval_handler=approvals, action_override=override)

    async def no_sleep(_s):
        return None
    ex.sleep = no_sleep
    state = await ex.run(RunState(vars=meta_vars))

    exp = case.get("expect") or {}
    by_id: dict[str, list[str]] = {}
    for r in state.records:
        by_id.setdefault(r["id"], []).append(r["status"])
    if "status" in exp and state.status != exp["status"]:
        problems.append(f"status {state.status!r} != expected {exp['status']!r}"
                        + (f" (error: {state.error})" if state.error else ""))
    errors = {r["id"]: r.get("error") for r in state.records if r.get("error")}
    for sid in exp.get("ran", []):
        if not any(s in RAN for s in by_id.get(sid, [])):
            detail = f" ({errors[sid]})" if sid in errors else ""
            problems.append(f"step {sid!r} expected to run, got {by_id.get(sid) or 'never reached'}{detail}")
    for sid in exp.get("skipped", []):
        if "skipped_by_condition" not in by_id.get(sid, []):
            problems.append(f"step {sid!r} expected to be skipped by its condition, got {by_id.get(sid) or 'never reached'}")
    for sid in exp.get("not_ran", []):
        if any(s in RAN for s in by_id.get(sid, [])):
            problems.append(f"step {sid!r} must not run")
    for sid in exp.get("failed", []):
        if "failed" not in by_id.get(sid, []):
            problems.append(f"step {sid!r} expected to fail, got {by_id.get(sid)}")
    for sid, n in (exp.get("attempts") or {}).items():
        got = [r.get("attempts") for r in state.records if r["id"] == sid]
        if not got or got[-1] != n:
            # failed steps record attempts on the error path; fall back to counting calls
            tried = sum(1 for c in mock_log if c == sid)
            if tried != n:
                problems.append(f"step {sid!r} attempted {tried} time(s), expected {n}")
    if "approvals" in exp and requested != list(exp["approvals"]):
        problems.append(f"approvals requested {requested} != expected {exp['approvals']}")
    actual_calls = [c for c in state.calls]
    if "calls" in exp:
        expected_calls = exp["calls"]
        cursor = 0
        for want in expected_calls:
            found = False
            while cursor < len(actual_calls):
                c = actual_calls[cursor]
                cursor += 1
                if c["action"] == want["action"] and _subset(want.get("params", {}), c["params"]):
                    found = True
                    break
            if not found:
                problems.append(f"expected call {want} not made (in order); calls were "
                                f"{[(c['action'], c['params']) for c in actual_calls]}")
                break
    for forbidden in exp.get("no_calls", []):
        if any(c["action"] == forbidden for c in actual_calls):
            problems.append(f"{forbidden} must not be called")
    if exp.get("only_calls") is not None:
        names = [c["action"] for c in actual_calls]
        if names != exp["only_calls"]:
            problems.append(f"calls {names} != expected exactly {exp['only_calls']}")
    return PlaybookCaseResult(uid, name, not problems, state.status, problems, state.records, actual_calls)


@dataclass
class PlaybookLibraryReport:
    results: list[PlaybookCaseResult]
    problems: list[str]

    @property
    def ok(self) -> bool:
        return not self.problems and all(r.passed for r in self.results)


async def run_library(base=None) -> PlaybookLibraryReport:
    from app.services.soar.library import lint_library, load_library, load_test_suites

    problems = lint_library(base)
    specs = load_library(base)
    suites = load_test_suites(base)
    results: list[PlaybookCaseResult] = []
    known = {s.id for s in specs}
    for uid in sorted(set(suites) - known):
        problems.append(f"test suite {suites[uid]['_file']} references unknown playbook {uid!r}")
    for spec in specs:
        suite = suites.get(spec.id)
        if suite is None:
            problems.append(f"playbook {spec.id!r} has no test suite")
            continue
        cases = suite.get("cases") or []
        if len(cases) < 2:
            problems.append(f"playbook {spec.id!r} needs at least two test cases (a response path and a "
                            "rejected/benign path)")
        for case in cases:
            results.append(await run_case(spec, case))
    return PlaybookLibraryReport(results, problems)
