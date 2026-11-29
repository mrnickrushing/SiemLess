"""Local accounts, TOTP MFA, deactivation, SCIM, audit log, secrets at rest, /metrics, readiness.

Unit tests run everywhere; the API tests need SIEMLESS_TEST_DATABASE_URL (a migrated DB).
"""
import base64
import os
import uuid

import pytest

from app.services import secrets_box, totp

DB_URL = os.environ.get("SIEMLESS_TEST_DATABASE_URL")
db_only = pytest.mark.skipif(not DB_URL, reason="SIEMLESS_TEST_DATABASE_URL not set")

# RFC 6238 appendix B: the published SHA-1 test seed is the ASCII string "12345678901234567890".
RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()


def test_totp_matches_rfc6238_vectors_and_refuses_replay():
    assert totp.code_at(RFC_SECRET, 59) == "287082"
    assert totp.code_at(RFC_SECRET, 1111111109) == "081804"
    assert totp.code_at(RFC_SECRET, 2000000000) == "279037"
    step = totp.verify(RFC_SECRET, "287082", at=59)
    assert step == 1
    assert totp.verify(RFC_SECRET, "287082", last_step=step, at=59) is None    # replay refused
    assert totp.verify(RFC_SECRET, "000000", at=59) is None
    assert totp.verify(RFC_SECRET, "28708", at=59) is None
    assert totp.provisioning_uri(RFC_SECRET, "alice").startswith("otpauth://totp/SiemLess%3Aalice?secret=")


def test_secrets_box_encrypts_only_credentials_and_round_trips():
    cfg = {"domain": "acme.okta.com", "api_token": "00abc", "nested": {"client_secret": "s3"}, "port": 443}
    enc = secrets_box.encrypt_config(cfg)
    assert enc["domain"] == "acme.okta.com" and enc["port"] == 443
    assert secrets_box.is_encrypted(enc["api_token"]) and "00abc" not in str(enc)
    assert secrets_box.encrypt_config(enc) == enc                                # idempotent
    assert secrets_box.decrypt_config(enc) == cfg
    assert secrets_box.decrypt_str(secrets_box.encrypt_str("x")) == "x"
    assert secrets_box.decrypt_config({"api_token": "legacy-plaintext"}) == {"api_token": "legacy-plaintext"}


@pytest.fixture
async def api(monkeypatch):
    import httpx
    from sqlalchemy import delete, text
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    import app.database as database
    from app.config import settings
    from app.deps import create_access_token
    from app.main import app
    from app.models.rbac import APIToken, OrgUser
    from app.routers import auth as auth_router
    from app.services import accounts

    engine = create_async_engine(DB_URL)
    Session = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(database, "AsyncSessionLocal", Session)
    monkeypatch.setattr(settings, "METRICS_TOKEN", None)
    auth_router._failed_attempts.clear()
    auth_router._lockout_until.clear()
    accounts.invalidate_deactivated_cache()
    tag = uuid.uuid4().hex[:8]
    admin = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t",
                              headers={"Authorization": f"Bearer {create_access_token(settings.ADMIN_USERNAME)}"})
    anon = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t")
    yield {"admin": admin, "anon": anon, "tag": tag, "Session": Session, "settings": settings, "text": text}
    await admin.aclose()
    await anon.aclose()
    async with Session() as db:
        await db.execute(delete(OrgUser).where(OrgUser.username.like(f"%{tag}%")))
        await db.execute(delete(APIToken).where(APIToken.description.like(f"%{tag}%")))
        await db.commit()
    accounts.invalidate_deactivated_cache()
    await engine.dispose()


async def _login(api, username, password, otp=None):
    body = {"username": username, "password": password}
    if otp:
        body["otp"] = otp
    return await api["anon"].post("/api/v1/auth/login", json=body)


@db_only
async def test_local_account_password_mfa_and_recovery_codes(api):
    user, pw = f"alice-{api['tag']}", "correct horse battery staple"
    r = await api["admin"].post("/api/v1/admin/users", json={"username": user, "password": "short"})
    assert r.status_code == 422
    r = await api["admin"].post("/api/v1/admin/users", json={"username": user, "password": pw, "role": "analyst"})
    assert r.status_code == 201 and r.json()["local_login"] is True and "password_hash" not in r.json()

    assert (await _login(api, user, "wrong password!!")).status_code == 401
    ok = await _login(api, user, pw)
    assert ok.status_code == 200
    session = {"Authorization": f"Bearer {ok.cookies.get('access_token')}"}

    setup = (await api["anon"].post("/api/v1/auth/mfa/setup", headers=session)).json()
    secret = setup["secret"]
    assert setup["otpauth_uri"].startswith("otpauth://totp/")
    bad = await api["anon"].post("/api/v1/auth/mfa/enable", json={"code": "000000"}, headers=session)
    assert bad.status_code == 400
    import time
    now = time.time()
    enabled = await api["anon"].post("/api/v1/auth/mfa/enable", json={"code": totp.code_at(secret, now)},
                                     headers=session)
    assert enabled.status_code == 200
    recovery = enabled.json()["recovery_codes"]
    assert len(recovery) == 10

    # The MFA secret is ciphertext in the database.
    async with api["Session"]() as db:
        raw = (await db.execute(api["text"]("SELECT mfa_secret FROM org_users WHERE username = :u"),
                                {"u": user})).scalar()
    assert raw.startswith("enc:v1:") and secret not in raw

    need = await _login(api, user, pw)
    assert need.status_code == 401 and need.headers.get("x-mfa-required") == "1"
    # The code used for enrolment cannot be replayed; the next step's code works.
    assert (await _login(api, user, pw, totp.code_at(secret, now))).status_code == 401
    assert (await _login(api, user, pw, totp.code_at(secret, now + 30))).status_code == 200
    # A recovery code works exactly once.
    assert (await _login(api, user, pw, recovery[0])).status_code == 200
    assert (await _login(api, user, pw, recovery[0])).status_code == 401

    # Admin reset for a lost device.
    assert (await api["admin"].post(f"/api/v1/admin/users/{user}/mfa/reset")).status_code == 200
    assert (await _login(api, user, pw)).status_code == 200


@db_only
async def test_deactivation_revokes_existing_sessions(api):
    user, pw = f"bob-{api['tag']}", "another long passphrase"
    await api["admin"].post("/api/v1/admin/users", json={"username": user, "password": pw, "role": "analyst"})
    token = (await _login(api, user, pw)).cookies.get("access_token")
    hdr = {"Authorization": f"Bearer {token}"}
    assert (await api["anon"].get("/api/v1/auth/me", headers=hdr)).status_code == 200
    r = await api["admin"].patch(f"/api/v1/admin/users/{user}", json={"active": False})
    assert r.status_code == 200 and r.json()["active"] is False
    assert (await api["anon"].get("/api/v1/auth/me", headers=hdr)).status_code == 401
    assert (await _login(api, user, pw)).status_code == 401


@db_only
async def test_scim_provisioning_lifecycle_and_scope(api):
    tag = api["tag"]
    tok = (await api["admin"].post("/api/v1/admin/tokens", json={"scope": "scim", "description": f"okta {tag}"})).json()
    scim = {"Authorization": f"Bearer {tok['raw_token']}"}
    c = api["anon"]
    base = "/api/v1/scim/v2"

    assert (await c.get(f"{base}/ServiceProviderConfig", headers=scim)).json()["patch"]["supported"] is True
    body = {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": f"carol-{tag}@acme.test",
            "name": {"givenName": "Carol", "familyName": "Ng"}, "emails": [{"value": f"carol-{tag}@acme.test",
            "primary": True}], "externalId": f"00u{tag}", "active": True, "roles": [{"value": "analyst"}]}
    created = await c.post(f"{base}/Users", json=body, headers=scim)
    assert created.status_code == 201, created.text
    assert created.headers["content-type"].startswith("application/scim+json")
    u = created.json()
    assert (u["displayName"], u["roles"][0]["value"], u["active"]) == ("Carol Ng", "analyst", True)
    assert (await c.post(f"{base}/Users", json=body, headers=scim)).status_code == 409

    found = (await c.get(f"{base}/Users", params={"filter": f'userName eq "carol-{tag}@ACME.test"'},
                         headers=scim)).json()
    assert found["totalResults"] == 1 and found["Resources"][0]["id"] == u["id"]
    assert (await c.get(f"{base}/Users", params={"filter": "name co x"}, headers=scim)).status_code == 400

    # Entra ID style deactivation
    patch = {"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
             "Operations": [{"op": "Replace", "path": "active", "value": "False"}]}
    assert (await c.patch(f"{base}/Users/{u['id']}", json=patch, headers=scim)).json()["active"] is False
    # Okta style (value object)
    patch2 = {"Operations": [{"op": "replace", "value": {"active": True, "displayName": "Carol N."}}]}
    assert (await c.patch(f"{base}/Users/{u['id']}", json=patch2, headers=scim)).json()["displayName"] == "Carol N."

    assert (await c.delete(f"{base}/Users/{u['id']}", headers=scim)).status_code == 204
    gone = await c.get(f"{base}/Users/{u['id']}", headers=scim)
    assert gone.status_code == 404 and gone.json()["schemas"] == ["urn:ietf:params:scim:api:messages:2.0:Error"]
    # Re-provisioning revives the account.
    assert (await c.post(f"{base}/Users", json=body, headers=scim)).status_code == 201

    # The SCIM token reaches nothing else.
    assert (await c.get("/api/v1/events", headers=scim)).status_code == 403
    assert (await c.post("/api/v1/admin/tokens", json={"scope": "full"}, headers=scim)).status_code == 403


@db_only
async def test_audit_log_records_changes_and_exports_ndjson(api):
    import json

    user = f"dave-{api['tag']}"
    await api["admin"].post("/api/v1/admin/users", json={"username": user, "role": "readonly"})
    await _login(api, user, "not a real password")          # failed login is audited too
    rows = (await api["admin"].get("/api/v1/admin/audit", params={"limit": 50})).json()
    assert any(r["path"] == "/api/v1/admin/users" and r["method"] == "POST" and r["status"] == 201 for r in rows)
    assert any(r["path"] == "/api/v1/auth/login" and r["actor"] == user and r["status"] == 401 for r in rows)
    export = await api["admin"].get("/api/v1/admin/audit/export")
    assert export.headers["content-type"].startswith("application/x-ndjson")
    ids = [json.loads(line)["id"] for line in export.text.splitlines()]
    assert ids == sorted(ids) and len(ids) >= 2


@db_only
async def test_integration_credentials_are_encrypted_at_rest(api):
    import json

    from sqlalchemy import select

    from app.models.integration import IntegrationConfig

    name = f"okta-{api['tag']}"
    async with api["Session"]() as db:
        db.add(IntegrationConfig(name=name, integration_type="okta", enabled=True,
                                 config={"domain": "acme.okta.com", "api_token": "00SECRET-TOKEN"}))
        await db.commit()
    async with api["Session"]() as db:
        raw = (await db.execute(api["text"]("SELECT config::text FROM integration_configs WHERE name = :n"),
                                {"n": name})).scalar()
        row = (await db.execute(select(IntegrationConfig).where(IntegrationConfig.name == name))).scalar_one()
        stored = json.loads(raw)
        assert "00SECRET-TOKEN" not in raw and stored["domain"] == "acme.okta.com"
        assert secrets_box.is_encrypted(stored["api_token"])
        assert row.config["api_token"] == "00SECRET-TOKEN"
        await db.delete(row)
        await db.commit()


@db_only
async def test_metrics_and_readiness(api, monkeypatch):
    m = await api["anon"].get("/metrics")
    assert m.status_code == 200 and "siemless_http_request_duration_seconds" in m.text
    monkeypatch.setattr(api["settings"], "METRICS_TOKEN", "scrape-secret")
    assert (await api["anon"].get("/metrics")).status_code == 401
    ok = await api["anon"].get("/metrics", headers={"Authorization": "Bearer scrape-secret"})
    assert ok.status_code == 200
    ready = await api["anon"].get("/health/ready")
    assert ready.json()["checks"]["database"] == "ok"


@db_only
async def test_one_totp_code_cannot_sign_in_twice_concurrently(api):
    import asyncio
    import time

    user, pw = f"erin-{api['tag']}", "concurrency is hard to get right"
    await api["admin"].post("/api/v1/admin/users", json={"username": user, "password": pw, "role": "analyst"})
    session = {"Authorization": f"Bearer {(await _login(api, user, pw)).cookies.get('access_token')}"}
    secret = (await api["anon"].post("/api/v1/auth/mfa/setup", headers=session)).json()["secret"]
    now = time.time()
    await api["anon"].post("/api/v1/auth/mfa/enable", json={"code": totp.code_at(secret, now - 30)}, headers=session)
    code = totp.code_at(secret, now)
    results = await asyncio.gather(*(_login(api, user, pw, code) for _ in range(4)))
    assert sorted(r.status_code for r in results) == [200, 401, 401, 401]


@db_only
async def test_scim_rename_keeps_old_credentials_revocable(api):
    from app.deps import create_access_token

    tag = api["tag"]
    tok = (await api["admin"].post("/api/v1/admin/tokens", json={"scope": "scim", "description": f"idp {tag}"})).json()
    scim = {"Authorization": f"Bearer {tok['raw_token']}"}
    c, base = api["anon"], "/api/v1/scim/v2/Users"
    old, new = f"frank-{tag}@acme.test", f"frank.renamed-{tag}@acme.test"
    u = (await c.post(base, json={"userName": old, "roles": [{"value": "analyst"}]}, headers=scim)).json()
    api_token = (await api["admin"].post("/api/v1/admin/tokens", json={
        "username": old, "description": f"frank cli {tag}"})).json()["raw_token"]
    old_jwt = {"Authorization": f"Bearer {create_access_token(old)}"}
    by_token = {"Authorization": f"Bearer {api_token}"}
    assert (await c.get("/api/v1/auth/me", headers=old_jwt)).status_code == 200

    renamed = await c.patch(f"{base}/{u['id']}", json={"Operations": [
        {"op": "replace", "path": "userName", "value": new}]}, headers=scim)
    assert renamed.status_code == 200 and renamed.json()["userName"] == new
    # The old name is now revoked; the API token followed the account to its new name.
    assert (await c.get("/api/v1/auth/me", headers=old_jwt)).status_code == 401
    assert (await c.get("/api/v1/auth/me", headers=by_token)).json()["username"] == new
    # ...and is cut off when the renamed account is deactivated.
    await c.patch(f"{base}/{u['id']}", json={"Operations": [{"op": "replace", "path": "active", "value": False}]},
                  headers=scim)
    assert (await c.get("/api/v1/auth/me", headers=by_token)).status_code == 401
    # The placeholder for the old name is not a SCIM user.
    found = (await c.get(base, params={"filter": f'userName eq "{old}"'}, headers=scim)).json()
    assert found["totalResults"] == 0
