"""The read-only demo session cannot change anything, however it is presented."""
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from jose import jwt

from app.config import settings
from app.deps import create_access_token, get_current_user, require_human, require_human_viewer
from app.services.scopes import Principal, scope_allows

UUID = "0b4c6a8e-1d2f-4a5b-8c9d-0e1f2a3b4c5d"


@pytest.mark.parametrize("method,path,allowed", [
    ("GET", "/api/v1/alerts", True),
    ("GET", f"/api/v1/alerts/{UUID}", True),
    ("GET", "/api/v1/attack/coverage", True),
    ("GET", "/api/v1/agent/actions", True),
    ("GET", "/api/v1/detections/metrics", True),
    ("POST", "/api/v1/auth/logout", True),
    ("POST", "/api/v1/demo/replay", True),
    ("POST", f"/api/v1/rules/{UUID}/run-tests", True),
    # configuration that can hold credentials stays hidden
    ("GET", "/api/v1/admin/tokens", False),
    ("GET", "/api/v1/admin/users", False),
    ("GET", "/api/v1/auth/oidc/configs", False),
    ("GET", "/api/v1/connectors", False),
    ("GET", "/api/v1/integrations/1", False),
    ("GET", "/api/v1/threat-feeds", False),
    # nothing that writes
    ("PATCH", f"/api/v1/alerts/{UUID}", False),
    ("PUT", f"/api/v1/rules/{UUID}", False),
    ("DELETE", f"/api/v1/rules/{UUID}", False),
    ("POST", "/api/v1/rules", False),
    ("POST", "/api/v1/ingest/raw", False),
    ("POST", "/api/v1/detections/sigma/import", False),
    ("POST", f"/api/v1/agent/actions/{UUID}/approve", False),
    ("POST", f"/api/v1/agent/triage/{UUID}/accept", False),
    ("POST", "/api/v1/threat-intel/check", False),
    ("POST", "/api/v1/admin/tokens", False),
    ("POST", f"/api/v1/cases/from-alert/{UUID}", False),
])
def test_readonly_scope_matrix(method, path, allowed):
    assert scope_allows("readonly", method, path) is allowed


def test_readonly_is_not_human():
    assert not Principal("demo", scope="readonly").is_human


app = FastAPI()


@app.get("/api/v1/alerts")
async def read(user: str = Depends(get_current_user)):
    return {"user": user}


@app.patch("/api/v1/alerts/x")
async def write(user: str = Depends(get_current_user)):
    return {"user": user}


@app.post("/api/v1/agent/actions/x/approve")
async def approve(user: str = Depends(require_human)):
    return {"user": user}


@app.get("/api/v1/agent/audit")
async def audit(user: str = Depends(require_human_viewer)):
    return {"user": user}


client = TestClient(app)
DEMO = create_access_token("demo", scope="readonly")
FULL = create_access_token("admin")


@pytest.mark.parametrize("how", ["cookie", "bearer"])
def test_readonly_token_reads_but_cannot_write(how):
    kw = {"cookies": {"access_token": DEMO}} if how == "cookie" else {"headers": {"Authorization": f"Bearer {DEMO}"}}
    c = TestClient(app, **kw)
    assert c.get("/api/v1/alerts").status_code == 200
    assert c.patch("/api/v1/alerts/x").status_code == 403
    assert c.get("/api/v1/agent/audit").status_code == 200
    # approve is a POST outside the readonly allowlist, and require_human refuses readonly too
    assert c.post("/api/v1/agent/actions/x/approve").status_code == 403


def test_full_session_unchanged():
    h = {"Authorization": f"Bearer {FULL}"}
    assert client.patch("/api/v1/alerts/x", headers=h).status_code == 200
    assert client.post("/api/v1/agent/actions/x/approve", headers=h).status_code == 200


def test_unknown_scope_claim_is_rejected():
    forged = jwt.encode({"sub": "demo", "scope": "superuser", "exp": 4102444800},
                        settings.SECRET_KEY, algorithm=settings.ALGORITHM)
    assert client.get("/api/v1/alerts", headers={"Authorization": f"Bearer {forged}"}).status_code == 401


def test_scope_claim_cannot_be_dropped_without_the_key():
    # Stripping the scope claim means re-signing, which needs SECRET_KEY.
    tampered = jwt.encode({"sub": "demo", "exp": 4102444800}, "not-the-key", algorithm=settings.ALGORITHM)
    assert client.patch("/api/v1/alerts/x", headers={"Authorization": f"Bearer {tampered}"}).status_code == 401


def test_demo_login_disabled_unless_demo_mode(monkeypatch):
    from app.routers import auth

    monkeypatch.setattr(settings, "DEMO_MODE", False)
    a = FastAPI()
    a.include_router(auth.router, prefix="/api/v1")
    assert TestClient(a).post("/api/v1/auth/demo-login").status_code == 404
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    r = TestClient(a).post("/api/v1/auth/demo-login")
    assert r.status_code == 200
    claims = jwt.decode(r.cookies["access_token"], settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
    assert claims["scope"] == "readonly" and claims["sub"] == settings.DEMO_USERNAME
