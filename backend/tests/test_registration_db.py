"""Invite-only registration and self-service account deletion, against a real PostgreSQL database."""
import asyncio
import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from tests.test_accounts_db import api  # noqa: F401  (fixture)
from tests.test_mobile_auth_db import PW, _mk, _mobile, _refresh

DB_URL = os.environ.get("SIEMLESS_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL, reason="SIEMLESS_TEST_DATABASE_URL not set")


@pytest.fixture(autouse=True)
async def _clean(api):  # noqa: F811
    yield
    async with api["Session"]() as db:
        await db.execute(api["text"]("DELETE FROM registration_invites"))
        await db.execute(api["text"]("DELETE FROM mobile_sessions WHERE username LIKE :t"), {"t": f"%{api['tag']}%"})
        await db.commit()


async def _invite(api, **kw):  # noqa: F811
    r = await api["admin"].post("/api/v1/admin/invites", json=kw)
    assert r.status_code == 201, r.text
    return r.json()


async def _register(api, code, user, pw=PW):  # noqa: F811
    return await api["anon"].post("/api/v1/auth/register", json={"code": code, "username": user, "password": pw})


def _auth(r):
    return {"Authorization": "Bearer " + r.json()["access_token"]}


async def test_register_signs_in_with_the_invited_role(api):  # noqa: F811
    inv, user = await _invite(api, role="readonly"), f"new-{api['tag']}"
    r = await _register(api, inv["code"].lower().replace("-", " "), user)
    assert r.status_code == 201 and r.json()["username"] == user
    assert (await api["anon"].get("/api/v1/auth/me", headers=_auth(r))).json()["username"] == user
    assert (await api["anon"].get("/api/v1/admin/users", headers=_auth(r))).status_code == 403
    assert (await _refresh(api, r.json()["refresh_token"])).status_code == 200
    assert (await _mobile(api, user)).status_code == 200
    listed = (await api["admin"].get("/api/v1/admin/invites")).json()
    assert listed[0]["used_by"] == user and "code" not in listed[0]
    assert (await _register(api, inv["code"], f"other-{api['tag']}")).status_code == 422


async def test_code_is_used_at_most_once_under_concurrency(api):  # noqa: F811
    code = (await _invite(api))["code"]
    rs = await asyncio.gather(*(_register(api, code, f"race{i}-{api['tag']}") for i in range(4)))
    assert sorted(r.status_code for r in rs) == [201, 422, 422, 422]


@pytest.mark.parametrize("role", ["admin", "owner", ""])
async def test_invites_cannot_grant_admin(api, role):  # noqa: F811
    assert (await api["admin"].post("/api/v1/admin/invites", json={"role": role})).status_code == 422


async def test_rejections_leave_the_code_usable(api):  # noqa: F811
    code, user = (await _invite(api))["code"], f"ok-{api['tag']}"
    taken = await _mk(api, "taken")
    for name, pw in ((taken.upper(), PW), (api["settings"].ADMIN_USERNAME, PW), ("agent:x", PW), ("a b", PW), (f"x{api['tag']}@corp.example", PW), (user, "short")):
        assert (await _register(api, code, name, pw)).status_code == 422
        from app.routers import auth as auth_router
        auth_router._failed_attempts.clear()
    assert (await _register(api, code, user)).status_code == 201


async def test_expired_and_withdrawn_codes(api):  # noqa: F811
    from sqlalchemy import update
    from app.models.registration_invite import RegistrationInvite
    a, b = await _invite(api), await _invite(api)
    async with api["Session"]() as db:
        await db.execute(update(RegistrationInvite).where(RegistrationInvite.id == a["id"])
                         .values(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1)))
        await db.commit()
    assert (await api["admin"].delete(f"/api/v1/admin/invites/{b['id']}")).status_code == 204
    for inv in (a, b):
        assert (await _register(api, inv["code"], f"x{uuid.uuid4().hex[:4]}-{api['tag']}")).status_code == 422


async def test_guessing_codes_is_rate_limited(api, monkeypatch):  # noqa: F811
    from app.routers import auth as auth_router
    from app.services.redis_client import redis_client

    async def off():
        return False

    monkeypatch.setattr(redis_client, "available", off)
    codes = [(await _register(api, f"AAAA-{i}", f"g{i}-{api['tag']}")).status_code for i in range(6)]
    assert codes == [422] * 5 + [429]
    auth_router._failed_attempts.clear()
    auth_router._lockout_until.clear()


async def test_only_admins_issue_codes(api):  # noqa: F811
    user = await _mk(api)
    r = await _mobile(api, user)
    assert (await api["anon"].post("/api/v1/admin/invites", json={}, headers=_auth(r))).status_code == 403
    assert (await api["anon"].post("/api/v1/admin/invites", json={})).status_code == 401


async def test_delete_my_account(api):  # noqa: F811
    user = await _mk(api)
    r = await _mobile(api, user)
    url = "/api/v1/auth/account/delete"
    assert (await api["anon"].post(url, json={"password": "wrong password!!"}, headers=_auth(r))).status_code == 403
    assert (await api["anon"].post(url, json={"password": PW})).status_code == 401
    assert (await api["anon"].post(url, json={"password": PW}, headers=_auth(r))).status_code == 200
    assert (await _refresh(api, r.json()["refresh_token"])).status_code == 401
    assert (await _mobile(api, user)).status_code == 401


async def test_bootstrap_admin_cannot_delete_itself(api):  # noqa: F811
    assert (await api["admin"].post("/api/v1/auth/account/delete", json={"password": "ci"})).status_code == 409
