"""
Playbook-as-code contract: every library playbook lints clean, maps to current
ATT&CK techniques and detection rules, and every test case passes. Each case
is its own pytest test so CI names the failing playbook path.
"""
import pytest

from app.services.soar.harness import run_case, run_library
from app.services.soar.library import lint_library, load_library, load_test_suites

SPECS = {s.id: s for s in load_library()}
SUITES = load_test_suites()
CASES = [
    pytest.param(uid, case, id=f"{uid}::{case.get('name')}")
    for uid, suite in sorted(SUITES.items())
    for case in suite.get("cases") or []
]


def test_library_lints_clean():
    assert lint_library() == []


async def test_library_contract():
    report = await run_library()
    assert report.problems == []
    assert len(SPECS) >= 12


@pytest.mark.parametrize("uid,case", CASES)
async def test_playbook_case(uid, case):
    result = await run_case(SPECS[uid], case)
    assert result.passed, "\n".join(result.problems)


def test_every_high_risk_action_is_gated():
    """No library playbook performs a high-risk external action without an approval before it."""
    from app.services.soar.actions import get_action

    for spec in SPECS.values():
        approval_seen = False
        for step in spec.steps:
            if step.get("action") == "approval":
                approval_seen = True
                continue
            if step.get("action") in ("set", "stop", "fail"):
                continue
            a = get_action(step["action"])
            if a.side_effects == "external" and a.risk == "high":
                assert approval_seen or step.get("auto_approved_reason"), f"{spec.id}:{step['id']}"


def test_dry_run_never_calls_external_systems():
    """Run every case in dry_run: no recorded call may be live."""
    import asyncio

    async def go():
        for uid, suite in SUITES.items():
            for case in suite.get("cases") or []:
                res = await run_case(SPECS[uid], {**case, "mode": "dry_run", "expect": {}})
                assert all(c["mode"] == "dry_run" for c in res.calls), (uid, case.get("name"))
    asyncio.run(go())
