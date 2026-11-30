"""Push notifications: registration, who is notified, what Apple gets to see, retries. Real PostgreSQL, fake APNs."""
import base64
import json
import os
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from app.services import push
from tests.test_accounts_db import api  # noqa: F401  (fixture)
from tests.test_roles_db import PW, _alert, _proposal, sign_in

DB_URL = os.environ.get("SIEMLESS_TEST_DATABASE_URL")
db_only = pytest.mark.skipif(not DB_URL, reason="SIEMLESS_TEST_DATABASE_URL not set")

KEY = ec.generate_private_key(ec.SECP256R1())
PEM = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                        serialization.NoEncryption()).decode()


@pytest.mark.parametrize("form", [PEM, PEM.replace("\n", "\\n"), base64.b64encode(PEM.encode()).decode(),
                                  "".join(PEM.strip().splitlines()[1:-1])])
def test_the_key_is_accepted_however_the_environment_carries_it(monkeypatch, form):
    monkeypatch.setattr(push.settings, "APNS_PRIVATE_KEY", form)
    assert serialization.load_pem_private_key(push.private_key().encode(), None)


def test_off_until_configured(monkeypatch):
    added = []
    db = type("Db", (), {"add": lambda self, x: added.append(x)})()
    alert = type("A", (), {"id": uuid.uuid4()})()
    monkeypatch.setattr(push.settings, "EXPO_PUSH", False)
    for name in ("APNS_TEAM_ID", "APNS_KEY_ID", "APNS_PRIVATE_KEY"):
        monkeypatch.setattr(push.settings, name, None)
    push.enqueue_alert(db, alert)
    assert not added and not push.enabled()


class Apple:
    """Answers like APNs: 200 unless told otherwise per device token."""

    def __init__(self):
        self.sent, self.answers = [], {}

    def __call__(self, request):
        token = request.url.path.rsplit("/", 1)[1]
        status, reason = self.answers.get(token, (200, ""))
        self.sent.append((token, request.url.host, json.loads(request.content), dict(request.headers), status))
        return httpx.Response(status, json={"reason": reason} if reason else None)

    def rang(self, token):
        return [s for s in self.sent if s[0] == token and s[4] == 200]


@pytest.fixture
async def apns(api, monkeypatch):  # noqa: F811
    from sqlalchemy import delete
    from app.models.mobile_session import MobileSession
    from app.models.outbox import OutboxMessage
    from app.models.push_device import PushDevice

    monkeypatch.setattr(push.settings, "APNS_TEAM_ID", "TEAM123456")
    monkeypatch.setattr(push.settings, "APNS_KEY_ID", "KEY1234567")
    monkeypatch.setattr(push.settings, "APNS_PRIVATE_KEY", PEM)
    apple = Apple()
    service = push.PushService()
    service._client = httpx.AsyncClient(transport=httpx.MockTransport(apple))
    monkeypatch.setattr(push, "push_service", service)
    import app.routers.push as router
    monkeypatch.setattr(router, "push_service", service)

    async def clean():
        async with api["Session"]() as db:
            await db.execute(delete(PushDevice))
            await db.execute(delete(OutboxMessage).where(OutboxMessage.kind.in_(["alert_push", "action_push", "push_receipts"])))
            await db.execute(delete(MobileSession).where(MobileSession.username.like(f"%{api['tag']}%")))
            await db.commit()
    await clean()
    yield apple, service
    await service.close()
    await clean()


def device_token():
    return uuid.uuid4().hex + uuid.uuid4().hex


async def register(api, headers, **prefs):  # noqa: F811
    token = device_token()
    r = await api["anon"].put("/api/v1/push/device", headers=headers, json={"token": token, **prefs})
    assert r.status_code == 200, r.text
    return token


async def queued(api, kind):  # noqa: F811
    from sqlalchemy import select
    from app.models.outbox import OutboxMessage
    async with api["Session"]() as db:
        return [m.payload for m in (await db.execute(select(OutboxMessage).where(OutboxMessage.kind == kind))).scalars()]


@db_only
async def test_register_read_change_and_remove(api, apns):  # noqa: F811
    _, h = await sign_in(api, "readonly")
    c = api["anon"]
    assert (await c.get("/api/v1/push", headers=h)).json() == {"enabled": True, "provider": "apns", "device": None}
    token = await register(api, h)
    got = (await c.get("/api/v1/push", headers=h)).json()["device"]
    assert got == {"min_severity": "critical", "approvals": True, "show_details": False}
    r = await c.put("/api/v1/push/device", headers=h, json={"token": token, "min_severity": "high", "approvals": False,
                                                           "show_details": True})
    assert r.json()["device"] == {"min_severity": "high", "approvals": False, "show_details": True}
    assert (await c.post("/api/v1/push/test", headers=h)).status_code == 200
    assert (await c.delete("/api/v1/push/device", headers=h)).status_code == 204
    assert (await c.get("/api/v1/push", headers=h)).json()["device"] is None
    assert (await c.post("/api/v1/push/test", headers=h)).status_code == 404
    for bad in ("", "../../etc", "zz" * 32):
        assert (await c.put("/api/v1/push/device", headers=h, json={"token": bad})).status_code == 422


@db_only
async def test_web_sessions_tokens_and_signed_out_apps_cannot_register(api, apns):  # noqa: F811
    c, body = api["anon"], {"token": device_token()}
    assert (await api["admin"].put("/api/v1/push/device", json=body)).status_code == 409  # not an app session
    assert (await c.put("/api/v1/push/device", json=body)).status_code == 401
    user, _ = await sign_in(api, "analyst")
    r = (await c.post("/api/v1/auth/mobile/login", json={"username": user, "password": PW})).json()
    h = {"Authorization": "Bearer " + r["access_token"]}
    await c.post("/api/v1/auth/mobile/logout", json={"refresh_token": r["refresh_token"]})
    assert (await c.put("/api/v1/push/device", headers=h, json=body)).status_code == 409


@db_only
async def test_refreshed_sessions_keep_their_device(api, apns):  # noqa: F811
    user, _ = await sign_in(api, "analyst")
    c = api["anon"]
    first = (await c.post("/api/v1/auth/mobile/login", json={"username": user, "password": PW})).json()
    await register(api, {"Authorization": "Bearer " + first["access_token"]})
    second = (await c.post("/api/v1/auth/mobile/refresh", json={"refresh_token": first["refresh_token"]})).json()
    got = (await c.get("/api/v1/push", headers={"Authorization": "Bearer " + second["access_token"]})).json()
    assert got["device"] is not None


@db_only
async def test_alerts_ring_by_severity_and_hide_details_unless_asked(api, apns):  # noqa: F811
    apple, service = apns
    _, a = await sign_in(api, "analyst", "a")
    _, b = await sign_in(api, "analyst", "b")
    quiet, chatty = await register(api, a), await register(api, b, min_severity="low", show_details=True, sandbox=True)
    r = await api["admin"].post("/api/v1/alerts", json={"title": f"Secret host dc01 {api['tag']}", "severity": "high"})
    await service.deliver("alert_push", (await queued(api, "alert_push"))[-1])
    assert not apple.rang(quiet)
    _, host, body, headers, _ = apple.rang(chatty)[0]
    assert host == "api.sandbox.push.apple.com" and "Secret host dc01" in body["aps"]["alert"]["body"]
    assert body["type"] == "alert" and body["id"] == r.json()["id"]
    claims = jwt.decode(headers["authorization"].split()[1], KEY.public_key(), algorithms=["ES256"])
    assert claims["iss"] == "TEAM123456" and headers["apns-topic"] == "com.rushingtechnologies.siemless"
    await api["admin"].post("/api/v1/alerts", json={"title": f"Secret host dc01 {api['tag']}", "severity": "critical"})
    payload = [p for p in await queued(api, "alert_push") if p["alert_id"] != r.json()["id"]][0]
    await service.deliver("alert_push", payload)
    _, host, body, _, _ = apple.rang(quiet)[0]
    assert host == "api.push.apple.com" and "Secret" not in json.dumps(body)


@db_only
async def test_revoked_expired_deactivated_and_deleted_accounts_are_not_notified(api, apns):  # noqa: F811
    from sqlalchemy import update
    from app.models.mobile_session import MobileSession
    from app.services import accounts
    apple, service = apns
    tokens = {}
    for name in ("out", "expired", "off", "gone", "kept"):
        user, h = await sign_in(api, "analyst", name)
        tokens[name] = await register(api, h)
    async with api["Session"]() as db:
        now = datetime.now(timezone.utc)
        for name, change in (("out", {"revoked_at": now}), ("expired", {"expires_at": now - timedelta(days=1)})):
            await db.execute(update(MobileSession).where(MobileSession.username == f"{name}-{api['tag']}").values(**change))
        await db.commit()
    assert (await api["admin"].patch(f"/api/v1/admin/users/off-{api['tag']}", json={"active": False})).status_code == 200
    assert (await api["admin"].delete(f"/api/v1/admin/users/gone-{api['tag']}")).status_code == 204
    accounts.invalidate_deactivated_cache()
    await _alert(api)
    await service.deliver("alert_push", (await queued(api, "alert_push"))[-1])
    assert [n for n, t in tokens.items() if apple.rang(t)] == ["kept"]


@db_only
async def test_resolved_and_old_alerts_do_not_ring(api, apns):  # noqa: F811
    from sqlalchemy import update
    from app.models.alert import Alert
    apple, service = apns
    _, h = await sign_in(api, "analyst")
    token = await register(api, h)
    done, old = await _alert(api), await _alert(api)
    await api["admin"].patch(f"/api/v1/alerts/{done}", json={"status": "resolved"})
    async with api["Session"]() as db:
        await db.execute(update(Alert).where(Alert.id == uuid.UUID(old)).values(
            created_at=datetime.now(timezone.utc) - timedelta(hours=2)))
        await db.commit()
    for alert_id in (done, old, str(uuid.uuid4())):
        await service.deliver("alert_push", {"alert_id": alert_id})
    assert not apple.rang(token)


@db_only
async def test_dead_devices_are_dropped_and_a_retry_skips_the_ones_reached(api, apns):  # noqa: F811
    apple, service = apns
    tokens, heads = {}, {}
    for name in ("ok", "dead", "busy"):
        _, heads[name] = await sign_in(api, "analyst", name)
        tokens[name] = await register(api, heads[name])
    apple.answers = {tokens["dead"]: (410, "Unregistered"), tokens["busy"]: (503, "ServiceUnavailable")}
    payload = {"alert_id": await _alert(api)}
    with pytest.raises(push.PushError) as err:
        await service.deliver("alert_push", payload)
    assert (await api["anon"].get("/api/v1/push", headers=heads["dead"])).json()["device"] is None
    apple.answers = {}
    await service.deliver("alert_push", {**payload, "delivered": err.value.delivered})
    assert len(apple.rang(tokens["ok"])) == 1 and len(apple.rang(tokens["busy"])) == 1


@db_only
async def test_a_rejected_provider_token_is_signed_again(api, apns):  # noqa: F811
    apple, service = apns
    _, h = await sign_in(api, "analyst")
    token = await register(api, h)
    apple.answers = {token: (403, "ExpiredProviderToken")}
    with pytest.raises(push.PushError):
        await service.deliver("alert_push", {"alert_id": await _alert(api)})
    assert service._token[1] == ""


@db_only
async def test_a_flood_of_alerts_stops_ringing(api, apns):  # noqa: F811
    apple, service = apns
    _, h = await sign_in(api, "analyst")
    token = await register(api, h)
    for _ in range(push.BURST + 5):
        await service.deliver("alert_push", {"alert_id": await _alert(api)})
    assert len(apple.rang(token)) == push.BURST


@db_only
async def test_a_phone_belongs_to_whoever_signed_in_last(api, apns):  # noqa: F811
    _, a = await sign_in(api, "analyst", "a")
    _, b = await sign_in(api, "analyst", "b")
    token = await register(api, a)
    r = await api["anon"].put("/api/v1/push/device", headers=b, json={"token": token.upper()})
    assert r.status_code == 200
    assert (await api["anon"].get("/api/v1/push", headers=a)).json()["device"] is None


@db_only
async def test_proposals_ring_for_analysts_who_want_them(api, apns):  # noqa: F811
    apple, service = apns
    tokens = {}
    for name, role, prefs in (("an", "analyst", {}), ("ro", "readonly", {}), ("no", "analyst", {"approvals": False})):
        _, h = await sign_in(api, role, name)
        tokens[name] = await register(api, h, **prefs)
    action = await _proposal(api, await _alert(api))
    await service.deliver("action_push", [p for p in await queued(api, "action_push") if p["action_id"] == action][0])
    assert [n for n, t in tokens.items() if apple.rang(t)] == ["an"]
    body = apple.rang(tokens["an"])[0][2]
    assert body["type"] == "action" and body["id"] == action and "203.0.113" not in json.dumps(body)


@db_only
async def test_other_customers_are_never_notified(api, apns, monkeypatch):  # noqa: F811
    from sqlalchemy import delete, update
    from app.models.alert import Alert
    from app.models.mobile_session import MobileSession
    from app.models.rbac import Organization, OrgUser
    apple, service = apns
    tokens, orgs = {}, {"acme": f"acme-{api['tag']}", "globex": f"globex-{api['tag']}"}
    for name in ("acme", "globex", "staff"):
        _, h = await sign_in(api, "analyst", name)
        tokens[name] = await register(api, h)
    alert_id = await _alert(api)
    async with api["Session"]() as db:
        for org in orgs.values():
            db.add(Organization(id=org, name=org, slug=org))
        await db.flush()
        for name, org in orgs.items():
            user = f"{name}-{api['tag']}"
            await db.execute(update(OrgUser).where(OrgUser.username == user).values(org_id=org))
            await db.execute(update(MobileSession).where(MobileSession.username == user).values(tenant_id=org))
        await db.execute(update(Alert).where(Alert.id == uuid.UUID(alert_id)).values(tenant_id=orgs["acme"]))
        await db.commit()
    monkeypatch.setattr(push.settings, "MULTI_TENANT", True)
    try:
        await service.deliver("alert_push", {"alert_id": alert_id})
    finally:
        async with api["Session"]() as db:
            await db.execute(delete(Alert).where(Alert.id == uuid.UUID(alert_id)))
            await db.execute(delete(OrgUser).where(OrgUser.username.like(f"%{api['tag']}%")))
            await db.execute(delete(Organization).where(Organization.id.in_(list(orgs.values()))))
            await db.commit()
    assert [n for n, t in tokens.items() if apple.rang(t)] == ["acme", "staff"]


@db_only
async def test_deleting_the_account_removes_the_device(api, apns):  # noqa: F811
    from sqlalchemy import func, select
    from app.models.push_device import PushDevice
    _, h = await sign_in(api, "analyst")
    await register(api, h)
    assert (await api["anon"].post("/api/v1/auth/account/delete", headers=h, json={"password": PW})).status_code == 200
    async with api["Session"]() as db:
        assert (await db.execute(select(func.count()).select_from(PushDevice))).scalar() == 0


@db_only
async def test_ended_sessions_leave_no_token_behind(api, apns):  # noqa: F811
    from sqlalchemy import select, update
    from app.models.mobile_session import MobileSession
    from app.models.push_device import PushDevice
    _, service = apns

    async def stored():
        async with api["Session"]() as db:
            return set((await db.execute(select(PushDevice.token))).scalars())

    user, _ = await sign_in(api, "analyst", "leaving")
    session = (await api["anon"].post("/api/v1/auth/mobile/login", json={"username": user, "password": PW})).json()
    signed_out = await register(api, {"Authorization": "Bearer " + session["access_token"]})
    r = await api["anon"].post("/api/v1/auth/mobile/logout", json={"refresh_token": session["refresh_token"]})
    assert r.status_code == 200 and signed_out not in await stored()

    other, h = await sign_in(api, "analyst", "revoked")
    revoked = await register(api, h)
    async with api["Session"]() as db:
        await db.execute(update(MobileSession).where(MobileSession.username == other)
                         .values(revoked_at=datetime.now(timezone.utc)))
        await db.commit()
    await _alert(api)
    await service.deliver("alert_push", (await queued(api, "alert_push"))[-1])
    assert revoked not in await stored()


class Expo:
    """Answers like Expo's push service: accepts everything unless told otherwise per device token or receipt."""

    def __init__(self):
        self.sent, self.answers, self.receipts, self.status, self.auth = [], {}, {}, 200, None

    def __call__(self, request):
        assert request.url.host == "exp.host"
        self.auth = request.headers.get("authorization")
        body = json.loads(request.content)
        if self.status != 200:
            return httpx.Response(self.status, json={"errors": [{"code": "TOO_MANY_REQUESTS", "message": "x"}]})
        if request.url.path.endswith("/getReceipts"):
            return httpx.Response(200, json={"data": {i: self.receipts[i] for i in body["ids"] if i in self.receipts}})
        error = self.answers.get(body["to"])
        if error:
            return httpx.Response(200, json={"data": {"status": "error", "message": "x", "details": {"error": error}}})
        self.sent.append(body)
        return httpx.Response(200, json={"data": {"status": "ok", "id": "r-" + body["to"]}})

    def rang(self, token):
        return [b for b in self.sent if b["to"] == token]


def failed(error):
    return {"status": "error", "message": "x", "details": {"error": error}}


@pytest.fixture
async def expo(apns, monkeypatch):
    import app.routers.push as router
    _, service = apns
    server = Expo()
    service._client = httpx.AsyncClient(transport=httpx.MockTransport(server))
    monkeypatch.setattr(push.settings, "EXPO_PUSH", True)  # wins over the Apple key, which is set too
    monkeypatch.setattr(router, "_RECEIPT_WAIT", 0)
    return server, service


async def expo_register(api, headers, **prefs):  # noqa: F811
    token = f"ExponentPushToken[{uuid.uuid4().hex[:22]}Aa]"
    r = await api["anon"].put("/api/v1/push/device", headers=headers, json={"token": token, **prefs})
    assert r.status_code == 200, r.text
    return token


async def has_device(api, headers):  # noqa: F811
    return (await api["anon"].get("/api/v1/push", headers=headers)).json()["device"] is not None


@db_only
async def test_expo_hides_details_unless_asked_and_keeps_the_token_as_given(api, expo, monkeypatch):  # noqa: F811
    server, service = expo
    _, a = await sign_in(api, "analyst", "a")
    _, b = await sign_in(api, "analyst", "b")
    assert (await api["anon"].get("/api/v1/push", headers=a)).json()["provider"] == "expo"
    quiet, chatty = await expo_register(api, a), await expo_register(api, b, show_details=True)
    r = await api["admin"].post("/api/v1/alerts", json={"title": f"Secret host dc01 {api['tag']}", "severity": "critical"})
    monkeypatch.setattr(push.settings, "EXPO_ACCESS_TOKEN", "tok")
    await service.deliver("alert_push", (await queued(api, "alert_push"))[-1])
    got = server.rang(quiet)[0]
    assert "Secret" not in json.dumps(got) and got["data"] == {"type": "alert", "id": r.json()["id"]}
    assert got["priority"] == "high" and got["ttl"] == 3600 and server.auth == "Bearer tok"
    assert "Secret host dc01" in server.rang(chatty)[0]["body"]


@db_only
async def test_expo_and_apple_tokens_are_not_mixed_up(api, expo, monkeypatch):  # noqa: F811
    server, service = expo
    _, h = await sign_in(api, "analyst")
    c = api["anon"]
    r = await c.put("/api/v1/push/device", headers=h, json={"token": device_token()})
    assert r.status_code == 409 and "Update the app" in r.json()["detail"]
    for bad in ("ExponentPushToken[]", "ExponentPushToken[a b c d e f g h]", "ExponentPushToken[" + "a" * 300 + "]"):
        assert (await c.put("/api/v1/push/device", headers=h, json={"token": bad})).status_code == 422
    token = await expo_register(api, h)
    monkeypatch.setattr(push.settings, "EXPO_PUSH", False)  # the operator goes back to sending straight to Apple
    await service.deliver("alert_push", {"alert_id": await _alert(api)})
    assert not server.rang(token) and await has_device(api, h)
    assert (await c.post("/api/v1/push/test", headers=h)).status_code == 409


@db_only
async def test_expo_errors_drop_dead_devices_and_retry_the_rest(api, expo):  # noqa: F811
    server, service = expo
    tokens, heads = {}, {}
    for name in ("ok", "dead", "busy"):
        _, heads[name] = await sign_in(api, "analyst", name)
        tokens[name] = await expo_register(api, heads[name])
    server.answers = {tokens["dead"]: "DeviceNotRegistered", tokens["busy"]: "MessageRateExceeded"}
    payload = {"alert_id": await _alert(api)}
    with pytest.raises(push.PushError) as err:
        await service.deliver("alert_push", payload)
    assert not await has_device(api, heads["dead"])
    server.answers = {}
    await service.deliver("alert_push", {**payload, "delivered": err.value.delivered})
    assert len(server.rang(tokens["ok"])) == 1 and len(server.rang(tokens["busy"])) == 1
    server.status = 429
    with pytest.raises(push.PushError, match="429 TOO_MANY_REQUESTS"):
        await service.deliver("alert_push", {"alert_id": await _alert(api)})


@db_only
async def test_expo_receipts_are_read_later_and_drop_dead_devices(api, expo, caplog):  # noqa: F811
    from sqlalchemy import select, update
    from app.models.outbox import OutboxMessage
    from app.models.push_device import PushDevice
    server, service = expo
    tokens, heads = {}, {}
    for name in ("ok", "dead", "again", "creds"):
        _, heads[name] = await sign_in(api, "analyst", name)
        tokens[name] = await expo_register(api, heads[name])
    await service.deliver("alert_push", {"alert_id": await _alert(api)})
    async with api["Session"]() as db:
        row = (await db.execute(select(OutboxMessage).where(OutboxMessage.kind == "push_receipts"))).scalar_one()
        assert row.available_at > datetime.now(timezone.utc) + timedelta(minutes=14)
        payload = row.payload
        await db.execute(update(PushDevice).where(PushDevice.token == tokens["again"])
                         .values(updated_at=datetime.now(timezone.utc) + timedelta(minutes=1)))
        await db.commit()
    assert len(payload["tickets"]) == 4
    server.receipts = {"r-" + tokens["ok"]: {"status": "ok"}, "r-" + tokens["dead"]: failed("DeviceNotRegistered"),
                       "r-" + tokens["again"]: failed("DeviceNotRegistered"),
                       "r-" + tokens["creds"]: failed("InvalidCredentials")}
    await service.check_receipts(payload)
    assert [n for n in tokens if await has_device(api, heads[n])] == ["ok", "again", "creds"]
    assert "InvalidCredentials" in caplog.text and tokens["creds"] not in caplog.text


@db_only
async def test_expo_test_notification_reports_what_the_receipt_says(api, expo):  # noqa: F811
    server, _ = expo
    _, h = await sign_in(api, "analyst")
    token = await expo_register(api, h)

    async def test():
        return await api["anon"].post("/api/v1/push/test", headers=h)

    assert (await test()).status_code == 200  # no receipt yet
    server.receipts = {"r-" + token: {"status": "ok"}}
    assert (await test()).status_code == 200
    server.receipts = {"r-" + token: failed("InvalidCredentials")}
    r = await test()
    assert r.status_code == 502 and "InvalidCredentials" in r.json()["detail"] and await has_device(api, h)
    server.receipts = {"r-" + token: failed("DeviceNotRegistered")}
    assert (await test()).status_code == 410 and not await has_device(api, h)
