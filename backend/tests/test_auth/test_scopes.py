import pytest

from app.services.scopes import Principal, scope_allows

UUID = "0b4c6a8e-1d2f-4a5b-8c9d-0e1f2a3b4c5d"


@pytest.mark.parametrize("method,path,allowed", [
    ("GET", "/api/v1/alerts", True),
    ("GET", f"/api/v1/alerts/{UUID}", True),
    ("GET", f"/api/v1/agent/alerts/{UUID}/context", True),
    ("GET", "/api/v1/search", True),
    ("GET", "/api/v1/search/query", True),
    ("POST", "/api/v1/search/query", False),
    ("POST", "/api/v1/threat-intel/check", True),
    ("POST", "/api/v1/agent/triage", True),
    ("POST", "/api/v1/agent/actions", True),
    ("PATCH", f"/api/v1/alerts/{UUID}", False),
    ("DELETE", f"/api/v1/rules/{UUID}", False),
    ("POST", f"/api/v1/agent/actions/{UUID}/approve", False),
    ("POST", f"/api/v1/agent/triage/{UUID}/accept", False),
    ("GET", "/api/v1/agent/audit", False),
    ("POST", "/api/v1/admin/tokens", False),
    ("POST", "/api/v1/watchlist", False),
    ("POST", "/api/v1/playbooks/run", False),
    ("POST", "/api/v1/ingest/event", False),
    ("GET", "/api/v1/alerts/../admin/tokens", False),
])
def test_agent_scope(method, path, allowed):
    assert scope_allows("agent", method, path) is allowed


def test_ingest_scope_only_ingests():
    assert scope_allows("ingest", "POST", "/api/v1/ingest/k8s-audit")
    assert scope_allows("ingest", "POST", "/api/v1/ingest/raw")
    assert not scope_allows("ingest", "GET", "/api/v1/alerts")
    assert not scope_allows("ingest", "GET", "/api/v1/ingest/raw")


def test_full_scope_and_unknown_scope():
    assert scope_allows("full", "DELETE", "/api/v1/rules/x")
    assert not scope_allows("bogus", "GET", "/api/v1/alerts")


def test_agent_identities_are_never_human():
    assert Principal("admin").is_human
    assert not Principal("agent:triage", scope="full").is_human
    assert not Principal("bot", scope="agent").is_human
