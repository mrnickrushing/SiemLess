"""Executor semantics: conditions, failure policies, retries, approvals, resume, dry-run, redaction."""
import pytest

from app.services.soar.actions import ActionContext, ActionError
from app.services.soar.executor import Executor, RunState, normalise_steps

ALERT = {"id": "a1", "severity": "high", "source_ips": ["203.0.113.9", "10.0.0.1"], "user": "mary"}


class Recorder:
    """action_override that records calls and can fail N times per step."""

    def __init__(self, outputs=None, fail=None):
        self.outputs = outputs or {}
        self.fail = dict(fail or {})
        self.calls = []

    async def __call__(self, spec, params, step):
        self.calls.append((step["id"], spec.name, params.model_dump(exclude_none=True)))
        if self.fail.get(step["id"], 0) > 0:
            self.fail[step["id"]] -= 1
            raise ActionError(f"{step['id']} boom")
        return self.outputs.get(step["id"], {"ok": True})


def ex(steps, mode="live", override=None, approvals=None):
    async def approve(req, st):
        return (approvals or {}).get(req.step_id, ("approved", {"approval_id": f"ap-{req.step_id}"}))

    async def no_sleep(_):
        return None

    e = Executor(steps, mode=mode, action_ctx=ActionContext(alert=ALERT, run_id="r"), alert=ALERT,
                 approval_handler=approve, action_override=override or Recorder())
    e.sleep = no_sleep
    return e


def statuses(state):
    return {r["id"]: r["status"] for r in state.records}


async def test_condition_skips_and_outputs_feed_later_steps():
    rec = Recorder(outputs={"ti": {"verdict": "malicious"}})
    steps = [
        {"id": "ti", "action": "ti.lookup", "params": {"value": "{{ alert.source_ips[0] }}"}},
        {"id": "block", "action": "watchlist.add", "if": "steps.ti.verdict == 'malicious'",
         "params": {"value": "{{ alert.source_ips[0] }}"}},
        {"id": "never", "action": "watchlist.add", "if": "steps.ti.verdict == 'benign'", "params": {}},
    ]
    st = await ex(steps, override=rec).run()
    assert st.status == "completed"
    assert statuses(st) == {"ti": "ok", "block": "ok", "never": "skipped_by_condition"}
    assert rec.calls[1][2]["value"] == "203.0.113.9"


async def test_retries_then_success_and_attempt_count():
    rec = Recorder(fail={"w": 2})
    st = await ex([{"id": "w", "action": "watchlist.add", "params": {"value": "x"}, "retries": 2}], override=rec).run()
    assert st.status == "completed" and st.records[0]["attempts"] == 3


async def test_failure_policies_stop_continue_goto():
    steps = [
        {"id": "a", "action": "watchlist.add", "params": {"value": "x"}, "on_failure": "goto:c"},
        {"id": "b", "action": "watchlist.add", "params": {"value": "x"}},
        {"id": "c", "action": "watchlist.add", "params": {"value": "x"}, "on_failure": "continue"},
        {"id": "d", "action": "watchlist.add", "params": {"value": "x"}},
    ]
    st = await ex(steps, override=Recorder(fail={"a": 1, "c": 1})).run()
    assert st.status == "completed"
    assert [r["id"] for r in st.records] == ["a", "c", "d"]
    st = await ex(steps[:2], override=Recorder(fail={"b": 1})).run(RunState(pc=1))
    assert st.status == "failed" and "b boom" in st.error


async def test_goto_loop_is_bounded():
    steps = [{"id": "x", "action": "watchlist.add", "params": {"value": "v"}, "on_failure": "goto:x"}]
    st = await ex(steps, override=Recorder(fail={"x": 10_000})).run()
    assert st.status == "failed" and "goto loop" in st.error


async def test_foreach_runs_per_item_and_caps():
    rec = Recorder()
    steps = [{"id": "f", "action": "watchlist.add", "foreach": "public_ips(alert.source_ips)",
              "params": {"value": "{{ item }}"}}]
    st = await ex(steps, override=rec).run()
    assert [c[2]["value"] for c in rec.calls] == ["203.0.113.9"]
    assert st.records[0]["items"] == ["203.0.113.9"]


async def test_foreach_must_be_a_list():
    st = await ex([{"id": "f", "action": "watchlist.add", "foreach": "alert.severity", "params": {}}]).run()
    assert st.status == "failed" and "foreach must produce a list" in st.error


async def test_bad_expression_follows_on_failure():
    steps = [{"id": "a", "action": "watchlist.add", "if": "__import__('os')", "params": {"value": "x"},
              "on_failure": "continue"},
             {"id": "b", "action": "watchlist.add", "params": {"value": "x"}}]
    st = await ex(steps).run()
    assert statuses(st) == {"a": "failed", "b": "ok"}


async def test_invalid_params_fail_the_step():
    st = await ex([{"id": "a", "action": "aws.deactivate_access_key",
                    "params": {"user_name": "u", "access_key_id": "not-a-key"}}]).run()
    assert st.status == "failed" and "invalid parameters" in st.error


async def test_dry_run_plans_external_actions_without_running_them():
    called = []

    async def boom(spec, params, step):
        if spec.side_effects != "none":
            called.append(spec.name)
        return None  # fall through to the real path

    steps = [{"id": "k", "action": "aws.deactivate_access_key",
              "params": {"user_name": "u", "access_key_id": "AKIAIOSFODNN7EXAMPLE"}}]
    st = await ex(steps, mode="dry_run", override=boom).run()
    assert st.status == "completed" and called == []
    rec = st.records[0]
    assert rec["status"] == "planned"
    assert rec["output"]["would"]["sdk_call"] == "iam.update_access_key"
    assert st.calls[0]["mode"] == "dry_run"


async def test_pending_approval_pauses_and_resume_continues():
    steps = [
        {"id": "gate", "action": "approval", "params": {"title": "ok?"}, "on_reject": "abort"},
        {"id": "act", "action": "watchlist.add", "params": {"value": "x"}},
    ]
    e = ex(steps, approvals={"gate": ("pending", {"approval_id": "ap1"})})
    st = await e.run()
    assert st.status == "waiting_approval" and st.waiting == {"step_id": "gate", "approval_id": "ap1"}
    assert statuses(st) == {"gate": "waiting_approval"}
    # resume (as the engine does after a human decision)
    st2 = RunState.from_dict(st.to_dict())
    e2 = ex(steps)
    assert e2.apply_approval(e2.steps[st2.pc], st2, "approved", {"decided_by": "alice"}) is False
    st2 = await e2.run(st2)
    assert st2.status == "completed"
    assert statuses(st2) == {"gate": "approved", "act": "ok"}
    assert st2.records[0]["output"]["decided_by"] == "alice"


@pytest.mark.parametrize("decision,policy,expected_status,ran_act", [
    ("rejected", "abort", "aborted", False),
    ("rejected", "continue", "completed", True),
    ("timeout", "goto:act", "completed", True),
])
async def test_reject_and_timeout_policies(decision, policy, expected_status, ran_act):
    key = "on_reject" if decision == "rejected" else "on_timeout"
    steps = [{"id": "gate", "action": "approval", "params": {"title": "ok?"}, key: policy},
             {"id": "act", "action": "watchlist.add", "params": {"value": "x"}}]
    st = await ex(steps, approvals={"gate": (decision, {})}).run()
    assert st.status == expected_status
    assert ("act" in statuses(st)) is ran_act


async def test_approval_request_previews_the_gated_steps():
    seen = {}

    async def capture(req, st):
        seen["plan"] = req.plan
        return "approved", {}

    steps = [{"id": "gate", "action": "approval", "params": {"title": "Disable {{ alert.user }}?"}},
             {"id": "kill", "action": "aws.disable_console_login", "params": {"user_name": "{{ alert.user }}"}}]
    e = Executor(steps, mode="live", action_ctx=ActionContext(alert=ALERT), alert=ALERT,
                 approval_handler=capture, action_override=Recorder())
    await e.run()
    assert seen["plan"][0]["plan"] == {"sdk_call": "iam.delete_login_profile", "args": {"UserName": "mary"}}
    assert seen["plan"][0]["risk"] == "high"


async def test_set_stop_and_fail_flow_steps():
    st = await ex([{"id": "s", "action": "set", "params": {"x": "{{ alert.severity }}"}},
                   {"id": "end", "action": "stop", "if": "vars.x == 'high'", "params": {"reason": "done {{ vars.x }}"}},
                   {"id": "unreached", "action": "watchlist.add", "params": {"value": "x"}}]).run()
    assert st.status == "completed" and st.vars == {"x": "high"} and "unreached" not in statuses(st)
    st = await ex([{"id": "f", "action": "fail", "params": {"reason": "nope"}}]).run()
    assert st.status == "failed" and st.error == "nope"


async def test_secrets_are_redacted_in_records():
    rec = Recorder(outputs={"w": {"api_token": "s3cr3t", "value": "ok"}})
    st = await ex([{"id": "w", "action": "notify.webhook",
                    "params": {"url": "https://h.example/x", "payload": {"password": "p", "keep": "v"}}}],
                  override=rec).run()
    r = st.records[0]
    assert r["inputs"]["payload"] == {"password": "****", "keep": "v"}
    assert r["output"]["api_token"] == "****"


def test_legacy_steps_are_normalised():
    s = normalise_steps([{"action": "send_webhook", "params": {"url": "https://x"}, "stop_on_failure": False}])
    assert s[0]["id"] == "step1" and s[0]["on_failure"] == "continue"


async def test_legacy_action_names_still_work():
    rec = Recorder()
    st = await ex([{"action": "add_to_watchlist", "params": {"value": "1.2.3.4"}}], override=rec).run()
    assert st.status == "completed" and rec.calls[0][1] == "watchlist.add"
