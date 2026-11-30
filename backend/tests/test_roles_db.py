"""Read-only accounts can look at everything and change nothing, against a real PostgreSQL database."""
import os
import uuid

import pytest

from tests.test_accounts_db import api  # noqa: F401  (fixture)

DB_URL = os.environ.get("SIEMLESS_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL, reason="SIEMLESS_TEST_DATABASE_URL not set")
PW = "correct horse battery staple"


async def sign_in(api, role, name=None):  # noqa: F811
    user = f"{name or role}-{api['tag']}"
    r = await api["admin"].post("/api/v1/admin/users", json={"username": user, "password": PW, "role": role})
    assert r.status_code == 201
    r = await api["anon"].post("/api/v1/auth/mobile/login", json={"username": user, "password": PW})
    assert r.status_code == 200
    return user, {"Authorization": "Bearer " + r.json()["access_token"]}


async def _alert(api):
    r = await api["admin"].post("/api/v1/alerts", json={"title": f"t {api['tag']}", "severity": "critical"})
    assert r.status_code == 201
    return r.json()["id"]


async def _proposal(api, alert_id):
    from app.deps import create_access_token
    h = {"Authorization": "Bearer " + create_access_token("agent:ai-triage", scope="agent")}
    r = await api["anon"].post("/api/v1/agent/actions", headers=h, json={
        "action": "block_ip", "target": f"203.0.113.9#{uuid.uuid4().hex[:6]}", "alert_id": alert_id,
        "justification": "Repeated failed sign-ins from here", "evidence": [{"type": "alert", "ref": alert_id}]})
    assert r.status_code == 201, r.text
    return r.json()["id"]


async def test_readonly_accounts_cannot_change_alerts_cases_or_decide_proposals(api):  # noqa: F811
    _, ro = await sign_in(api, "readonly")
    c, alert_id = api["anon"], await _alert(api)
    case = (await api["admin"].post("/api/v1/cases", json={"title": f"c {api['tag']}"})).json()
    task = (await api["admin"].post(f"/api/v1/cases/{case['id']}/tasks", json={"title": "x"})).json()
    action_id, base = await _proposal(api, alert_id), f"/api/v1/cases/{case['id']}"
    for method, path, body in [
        ("POST", "/api/v1/alerts", {"title": "no"}),
        ("PATCH", f"/api/v1/alerts/{alert_id}", {"status": "resolved"}),
        ("DELETE", f"/api/v1/alerts/{alert_id}", None),
        ("POST", "/api/v1/cases", {"title": "no"}),
        ("POST", f"/api/v1/cases/from-alert/{alert_id}", {}),
        ("PATCH", base, {"title": "no"}),
        ("DELETE", base, None),
        ("POST", base + "/tasks", {"title": "no"}),
        ("PATCH", f"{base}/tasks/{task['id']}", {"completed": True}),
        ("POST", base + "/comments", {"body": "no", "author": "x"}),
        ("POST", base + "/artifacts", {"artifact_type": "ip", "value": "192.0.2.1"}),
        ("POST", base + "/events", {"event_ids": ["x"]}),
        ("POST", base + "/alerts", {"alert_ids": ["x"]}),
        ("DELETE", base + "/comments/x", None),
        ("DELETE", base + "/artifacts/x", None),
        ("POST", base + "/create-ticket", {"integration_id": "x"}),
        ("POST", f"/api/v1/agent/actions/{action_id}/approve", {}),
        ("POST", f"/api/v1/agent/actions/{action_id}/reject", {}),
        ("POST", f"/api/v1/agent/triage/{uuid.uuid4()}/accept", {}),
    ]:
        r = await c.request(method, path, headers=ro, json=body)
        assert r.status_code == 403, f"{method} {path}: {r.status_code}"
    for path in (f"/api/v1/alerts/{alert_id}", base, base + "/tasks", f"/api/v1/agent/actions/{action_id}"):
        assert (await c.get(path, headers=ro)).status_code == 200
    me = (await c.get("/api/v1/auth/me", headers=ro)).json()
    assert me["role"] == "readonly"


async def test_analysts_can_respond(api):  # noqa: F811
    user, an = await sign_in(api, "analyst")
    c, alert_id = api["anon"], await _alert(api)
    assert (await c.get("/api/v1/auth/me", headers=an)).json()["role"] == "analyst"
    r = await c.patch(f"/api/v1/alerts/{alert_id}", headers=an, json={"status": "resolved"})
    assert r.status_code == 200 and r.json()["resolved_at"]
    r = await c.patch(f"/api/v1/alerts/{alert_id}", headers=an, json={"status": "open"})
    assert r.status_code == 200 and r.json()["resolved_at"] is None  # reopened
    case = (await c.post(f"/api/v1/cases/from-alert/{alert_id}", headers=an, json={})).json()["case_id"]
    # The author is whoever is signed in, whatever the request claims.
    r = await c.post(f"/api/v1/cases/{case}/comments", headers=an, json={"body": "hi", "author": "someone-else"})
    assert r.status_code == 201 and r.json()["author"] == user
    r = await c.post(f"/api/v1/cases/{case}/comments", headers=an, json={"body": "no author needed"})
    assert r.status_code == 201 and r.json()["author"] == user
    action_id = await _proposal(api, alert_id)
    r = await c.post(f"/api/v1/agent/actions/{action_id}/reject", headers=an, json={})
    assert r.status_code == 200 and r.json()["decided_by"] == user


async def test_bootstrap_admin_has_a_role(api):  # noqa: F811
    assert (await api["admin"].get("/api/v1/auth/me")).json()["role"] == "admin"
