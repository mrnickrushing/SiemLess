"""Native app sessions and the bootstrap admin's second factor, against a real PostgreSQL database."""
import os
import time
import uuid

import pytest

from app.services import totp
from tests.test_accounts_db import api  # noqa: F401  (fixture)

DB_URL = os.environ.get("SIEMLESS_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL, reason="SIEMLESS_TEST_DATABASE_URL not set")
PW = "correct horse battery staple"


async def _mk(api, name="mob", pw=PW):
    user = f"{name}-{api['tag']}"
    r = await api["admin"].post("/api/v1/admin/users", json={"username": user, "password": pw, "role": "analyst"})
    assert r.status_code == 201
    return user


async def _mobile(api, user, pw=PW, **extra):
    return await api["anon"].post("/api/v1/auth/mobile/login", json={"username": user, "password": pw, **extra})


async def _refresh(api, token):
    return await api["anon"].post("/api/v1/auth/mobile/refresh", json={"refresh_token": token})


async def test_login_rotate_and_logout(api):  # noqa: F811
    user = await _mk(api)
    first = (await _mobile(api, user)).json()
    me = await api["anon"].get("/api/v1/auth/me", headers={"Authorization": "Bearer " + first["access_token"]})
    assert me.status_code == 200 and me.json()["username"] == user
    second = await _refresh(api, first["refresh_token"])
    assert second.status_code == 200
    assert (await _refresh(api, first["refresh_token"])).status_code == 401
    token = second.json()["refresh_token"]
    await api["anon"].post("/api/v1/auth/mobile/logout", json={"refresh_token": token})
    assert (await _refresh(api, token)).status_code == 401


async def test_deleted_user_cannot_refresh(api):  # noqa: F811
    user = await _mk(api)
    token = (await _mobile(api, user)).json()["refresh_token"]
    assert (await api["admin"].delete(f"/api/v1/admin/users/{user}")).status_code == 204
    assert (await _refresh(api, token)).status_code == 401


async def test_password_change_revokes_sessions(api):  # noqa: F811
    user = await _mk(api)
    token = (await _mobile(api, user)).json()["refresh_token"]
    r = await api["admin"].patch(f"/api/v1/admin/users/{user}", json={"password": "a brand new long password"})
    assert r.status_code == 200
    assert (await _refresh(api, token)).status_code == 401


async def test_mfa_reset_revokes_sessions(api):  # noqa: F811
    user = await _mk(api)
    token = (await _mobile(api, user)).json()["refresh_token"]
    assert (await api["admin"].post(f"/api/v1/admin/users/{user}/mfa/reset")).status_code == 200
    assert (await _refresh(api, token)).status_code == 401


async def test_ambiguous_organization_is_explained(api):  # noqa: F811
    from app.models.rbac import Organization, OrgUser
    from app.services.accounts import hash_password
    user, org = f"dup-{api['tag']}", f"org{api['tag']}"
    async with api["Session"]() as db:
        db.add(Organization(id=org, name=org, slug=org))
        await db.flush()
        db.add_all([OrgUser(org_id=o, username=user, role="analyst", active=True, password_hash=hash_password(PW))
                    for o in ("default", org)])
        await db.commit()
    try:
        r = await _mobile(api, user)
        assert r.status_code == 401 and "organization" in r.json()["detail"].lower()
        assert (await _mobile(api, user, organization=org)).status_code == 200
    finally:
        async with api["Session"]() as db:
            await db.execute(api["text"]("DELETE FROM org_users WHERE username = :u"), {"u": user})
            await db.execute(api["text"]("DELETE FROM mobile_sessions WHERE username = :u"), {"u": user})
            await db.execute(api["text"]("DELETE FROM organizations WHERE id = :o"), {"o": org})
            await db.commit()


@pytest.mark.parametrize("path", ["/api/v1/auth/login", "/api/v1/auth/mobile/login"])
async def test_bootstrap_admin_second_factor_is_enforced(api, monkeypatch, path):  # noqa: F811
    from app.models.rbac import OrgUser
    monkeypatch.setattr(api["settings"], "ADMIN_USERNAME", f"root-{api['tag']}")
    monkeypatch.setattr(api["settings"], "ADMIN_PASSWORD", PW)
    secret = totp.new_secret()
    async with api["Session"]() as db:
        db.add(OrgUser(org_id="default", username=api["settings"].ADMIN_USERNAME, role="admin", active=True,
                       mfa_enabled=True, mfa_secret=secret))
        await db.commit()
    body = {"username": api["settings"].ADMIN_USERNAME, "password": PW}
    r = await api["anon"].post(path, json=body)
    assert r.status_code == 401 and r.headers.get("x-mfa-required") == "1"
    r = await api["anon"].post(path, json={**body, "otp": totp.code_at(secret, time.time())})
    assert r.status_code == 200


async def test_bootstrap_admin_without_a_row_can_sign_in(api, monkeypatch):  # noqa: F811
    monkeypatch.setattr(api["settings"], "ADMIN_USERNAME", f"bare-{api['tag']}")
    monkeypatch.setattr(api["settings"], "ADMIN_PASSWORD", PW)
    r = await _mobile(api, api["settings"].ADMIN_USERNAME)
    assert r.status_code == 200
    assert (await _refresh(api, r.json()["refresh_token"])).status_code == 200
