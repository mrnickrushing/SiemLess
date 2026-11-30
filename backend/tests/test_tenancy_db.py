"""MSSP multi-tenancy: row-level security, request scoping, admin boundaries."""
import os
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

import httpx
import pytest

DB_URL = os.environ.get("SIEMLESS_TEST_DATABASE_URL")
db_only = pytest.mark.skipif(not DB_URL, reason="SIEMLESS_TEST_DATABASE_URL not set")


def test_customers_cannot_touch_shared_configuration():
    from app.services.tenancy import customer_may

    assert not customer_may("GET", "/integrations")
    assert not customer_may("POST", "/admin/audit/export")
    assert customer_may("POST", "/admin/users") and customer_may("GET", "/rules")
    assert not customer_may("POST", "/rules") and not customer_may("PATCH", "/playbooks/abc")
    assert not customer_may("POST", "/playbooks/abc/trigger")
    assert customer_may("POST", "/playbooks/abc/simulate") and customer_may("POST", "/threat-intel/retro-hunt")
    assert customer_may("POST", "/cases") and customer_may("POST", "/search/query")


def test_correlation_state_is_per_tenant():
    from app.services.detection.evaluator import DetectionState

    st = DetectionState()
    rule = SimpleNamespace(id="r1", condition={"group_by": "source_ip"}, time_window=300, threshold=3)
    fired = []
    for i, tenant in enumerate(["acme", "globex", "acme", "globex", "acme"]):
        ev = {"source_ip": "10.0.0.5", "tenant_id": tenant}
        fired.append(st.observe(rule, ev, 1000.0 + i, f"e{i}") is not None)
    # Three acme events reach the threshold; globex's two never add to acme's count.
    assert fired == [False, False, False, False, True]


def test_clickhouse_queries_always_carry_the_tenant():
    from app.services import tenancy
    from app.services.query.clickhouse import Compiler, _where

    c = Compiler()
    with tenancy.scope("acme"):
        sql = _where(c, [])
    assert "`tenant_id` = {p0:String}" in sql and c.params["p0"] == "acme"
    with tenancy.scope(tenancy.ALL):
        assert "tenant_id" not in _where(Compiler(), [])


@pytest.fixture
async def mt(monkeypatch):
    from sqlalchemy import delete, text
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    import app.database as database
    from app.config import settings
    from app.deps import create_access_token
    from app.main import app
    from app.models.alert import Alert
    from app.models.case import Case
    from app.models.event import SecurityEvent
    from app.models.rbac import APIToken, Organization, OrgUser
    from app.models.ueba import UEBAAnomaly, UserBehaviorProfile
    from app.services import tenancy

    monkeypatch.setattr(settings, "MULTI_TENANT", True)
    engine = create_async_engine(DB_URL)
    Session = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(database, "AsyncSessionLocal", Session)
    tag = uuid.uuid4().hex[:8]
    acme, globex = f"acme{tag}", f"globex{tag}"
    tenancy.forget()
    now = datetime.now(timezone.utc)
    ids = {}
    with tenancy.scope(None):
        async with Session() as db:
            db.add_all([Organization(id=acme, name=f"Acme {tag}", slug=acme, created_at=now),
                        Organization(id=globex, name=f"Globex {tag}", slug=globex, created_at=now)])
            await db.flush()
            db.add_all([OrgUser(id=str(uuid.uuid4()), org_id=acme, username=f"ana-{tag}", role="analyst"),
                        OrgUser(id=str(uuid.uuid4()), org_id=acme, username=f"adm-{tag}", role="admin"),
                        OrgUser(id=str(uuid.uuid4()), org_id=globex, username=f"gus-{tag}", role="analyst"),
                        OrgUser(id=str(uuid.uuid4()), org_id=acme, username=f"shared-{tag}", role="analyst"),
                        OrgUser(id=str(uuid.uuid4()), org_id=globex, username=f"shared-{tag}", role="admin"),
                        OrgUser(id=str(uuid.uuid4()), org_id="default", username=f"shared-{tag}", role="analyst")])
            for tenant in (acme, globex, "default"):
                for _ in range(3 if tenant == acme else 2):
                    db.add(SecurityEvent(id=uuid.uuid4(), timestamp=now, log_source=f"mt-{tag}", log_type="ssh",
                                         severity="low", category="authentication", action="failed",
                                         source_ip="10.0.0.5", hostname="dc01", tenant_id=tenant, message="x"))
                a = Alert(id=uuid.uuid4(), title=f"mt-{tag} {tenant}", severity="high", status="open",
                          tenant_id=tenant)
                c = Case(id=str(uuid.uuid4()), title=f"mt-{tag} {tenant}", severity="high", status="open",
                         tenant_id=tenant) if hasattr(Case, "status") else None
                db.add(a)
                if tenant in (acme, globex):
                    db.add(UserBehaviorProfile(
                        id=str(uuid.uuid4()), tenant_id=tenant, username=f"shared-{tag}",
                        baseline_login_hours=[tenant == acme and 8 or 17],
                        baseline_source_ips=[f"192.0.2.{3 if tenant == acme else 4}"],
                    ))
                    db.add(UEBAAnomaly(
                        id=str(uuid.uuid4()), tenant_id=tenant, username=f"shared-{tag}",
                        event_id=None, anomaly_type="new_source_ip", score=70,
                        details={"tenant_marker": tenant},
                    ))
                if c is not None:
                    db.add(c)
                ids[tenant] = {"alert": str(a.id), "case": str(c.id) if c is not None else None}
            await db.commit()

    def client(username=None, headers=None, token=None):
        auth = token or create_access_token(username or settings.ADMIN_USERNAME)
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1",
                                 headers={"Authorization": f"Bearer {auth}", **(headers or {})})

    yield SimpleNamespace(tag=tag, acme=acme, globex=globex, ids=ids, client=client, Session=Session)

    tenancy.forget()
    with tenancy.scope(None):
        async with Session() as db:
            await db.execute(delete(SecurityEvent).where(SecurityEvent.log_source == f"mt-{tag}"))
            await db.execute(delete(Alert).where(Alert.title.like(f"mt-{tag}%")))
            await db.execute(delete(Case).where(Case.title.like(f"mt-{tag}%")))
            await db.execute(delete(UEBAAnomaly).where(UEBAAnomaly.username == f"shared-{tag}"))
            await db.execute(delete(UserBehaviorProfile).where(UserBehaviorProfile.username == f"shared-{tag}"))
            await db.execute(delete(APIToken).where(APIToken.tenant_id.in_([acme, globex])))
            await db.execute(delete(OrgUser).where(OrgUser.org_id.in_([acme, globex])))
            await db.execute(delete(OrgUser).where(OrgUser.username.like(f"%-{tag}")))
            await db.execute(delete(Organization).where(Organization.id.in_([acme, globex])))
            await db.execute(text("SELECT 1"))
            await db.commit()
    await engine.dispose()


def _count_by_tenant(rows):
    return {r["tenant_id"]: r["count"] for r in rows}


@db_only
async def test_each_principal_sees_only_its_tenant(mt):
    async with mt.client(f"ana-{mt.tag}") as c:
        me = (await c.get("/auth/me")).json()
        assert me["tenant"] == mt.acme and me["provider"] is False
        r = await c.post("/search/query", json={"q": f"log_source:mt-{mt.tag} | stats count() as n"})
        assert r.status_code == 200 and r.json()["rows"] == [{"n": 3}]
        ra = await c.get("/alerts", params={"page_size": 100})
        assert ra.status_code == 200, ra.text
        alerts = ra.json()["items"]
        assert {a["title"] for a in alerts if mt.tag in a["title"]} == {f"mt-{mt.tag} {mt.acme}"}
        assert (await c.get(f"/alerts/{mt.ids[mt.globex]['alert']}")).status_code == 404
        assert (await c.get("/alerts", headers={"X-Tenant": mt.globex})).status_code == 403
        assert (await c.get("/integrations")).status_code == 403
        # What an acme analyst creates is acme's
        r = await c.post("/cases", json={"title": f"mt-{mt.tag} new", "severity": "low"})
        assert r.status_code == 201, r.text
    async with mt.client(f"gus-{mt.tag}") as c:
        r = await c.post("/search/query", json={"q": f"log_source:mt-{mt.tag} | stats count() as n"})
        assert r.json()["rows"] == [{"n": 2}]
        cases = (await c.get("/cases", params={"page_size": 100})).json()
        titles = {x["title"] for x in cases["items"]}
        assert f"mt-{mt.tag} new" not in titles and f"mt-{mt.tag} {mt.globex}" in titles
    async with mt.client() as c:  # provider staff: everything, or one tenant with X-Tenant
        assert (await c.get("/auth/me")).json()["tenant"] == "*"
        r = await c.post("/search/query", json={"q": f"log_source:mt-{mt.tag} | stats count() as n"})
        assert r.json()["rows"] == [{"n": 7}]
        r = await c.post("/search/query", json={"q": f"log_source:mt-{mt.tag} | stats count() as n"},
                         headers={"X-Tenant": mt.globex})
        assert r.json()["rows"] == [{"n": 2}]
        assert (await c.get("/alerts", headers={"X-Tenant": "nope-nope"})).status_code == 403
        listed = (await c.get("/tenants")).json()
        assert {mt.acme, mt.globex} <= {t["id"] for t in listed["tenants"]}


@db_only
async def test_ingest_tokens_write_into_their_tenant(mt):
    async with mt.client(f"adm-{mt.tag}") as c:
        r = await c.post("/admin/tokens", json={"username": f"shipper-{mt.tag}", "scope": "ingest"})
        assert r.status_code == 201, r.text
        token = r.json()["raw_token"]
        assert r.json().get("username") == f"shipper-{mt.tag}"
    async with mt.client(token=token) as c:
        r = await c.post("/ingest/event", json={"message": "fail", "log_source": f"mt-{mt.tag}", "log_type": "ssh",
                                                "source_ip": "10.9.9.9", "action": "failed"})
        assert r.status_code in (200, 201, 202), r.text
    async with mt.client(f"ana-{mt.tag}") as c:
        r = await c.post("/search/query", json={"q": f"log_source:mt-{mt.tag} | stats count() as n"})
        assert r.json()["rows"] == [{"n": 4}]
    async with mt.client(f"gus-{mt.tag}") as c:
        r = await c.post("/search/query", json={"q": f"log_source:mt-{mt.tag} | stats count() as n"})
        assert r.json()["rows"] == [{"n": 2}]


@db_only
async def test_customer_admins_manage_only_their_org(mt):
    from app.config import settings

    async with mt.client(f"adm-{mt.tag}") as c:
        users = (await c.get("/admin/users")).json()
        assert {u["org_id"] for u in users} == {mt.acme}
        r = await c.post("/admin/users", json={"username": f"new-{mt.tag}", "role": "admin", "org_id": "default"})
        assert r.status_code == 201 and r.json()["org_id"] == mt.acme      # forced into acme
        assert (await c.patch(f"/admin/users/gus-{mt.tag}", json={"role": "admin"})).status_code == 404
        assert (await c.patch(f"/admin/users/new-{mt.tag}", json={"org_id": "default"})).status_code == 403
        assert (await c.post("/admin/tokens", json={"username": settings.ADMIN_USERNAME})).status_code in (201, 404)
        assert (await c.post("/tenants", json={"id": f"x{mt.tag}", "name": "x"})).status_code == 403
        assert (await c.get("/admin/audit")).status_code == 403
        assert (await c.post("/rules", json={})).status_code == 403


@db_only
async def test_customer_invites_and_account_deletion_stay_in_their_org(mt):
    from sqlalchemy import delete

    from app.models.mobile_session import MobileSession
    from app.models.registration_invite import RegistrationInvite

    pw, user = "correct horse battery", f"reg-{mt.tag}"
    try:
        async with mt.client() as c:
            theirs = (await c.post("/admin/invites", json={"org_id": mt.globex})).json()
        async with mt.client(f"adm-{mt.tag}") as c:
            r = await c.post("/admin/invites", json={"org_id": mt.globex, "role": "analyst"})
            assert r.status_code == 201 and r.json()["org_id"] == mt.acme      # forced into acme
            assert {i["org_id"] for i in (await c.get("/admin/invites")).json()} == {mt.acme}
            assert (await c.delete(f"/admin/invites/{theirs['id']}")).status_code == 404
        async with mt.client() as c:
            c.headers.pop("Authorization")
            pair = await c.post("/auth/register", json={"code": r.json()["code"], "username": user, "password": pw})
            assert pair.status_code == 201, pair.text
        async with mt.client(token=pair.json()["access_token"]) as c:
            events = (await c.get("/alerts")).json()["items"]
            assert {e["title"] for e in events if mt.tag in e["title"]} == {f"mt-{mt.tag} {mt.acme}"}
            assert (await c.post("/auth/account/delete", json={"password": "wrong wrong"})).status_code == 403
            assert (await c.post("/auth/account/delete", json={"password": pw})).status_code == 200
        async with mt.client(f"adm-{mt.tag}") as c:
            assert user not in {u["username"] for u in (await c.get("/admin/users")).json()}
            assert f"shared-{mt.tag}" in {u["username"] for u in (await c.get("/admin/users")).json()}
    finally:
        async with mt.Session() as db:
            await db.execute(delete(RegistrationInvite).where(RegistrationInvite.org_id.in_([mt.acme, mt.globex])))
            await db.execute(delete(MobileSession).where(MobileSession.username == user))
            await db.commit()


@db_only
async def test_database_enforces_isolation_even_without_the_api(mt):
    from sqlalchemy import func, select, text
    from sqlalchemy.exc import DBAPIError, ProgrammingError

    from app.models.case import CaseComment
    from app.models.event import SecurityEvent
    from app.services import tenancy

    with tenancy.scope(mt.acme):
        async with mt.Session() as db:
            n = (await db.execute(select(func.count()).select_from(SecurityEvent)
                                  .where(SecurityEvent.log_source == f"mt-{mt.tag}"))).scalar()
            assert n == 3
            # A row for another tenant is refused by the policy's WITH CHECK
            db.add(SecurityEvent(id=uuid.uuid4(), timestamp=datetime.now(timezone.utc), log_source=f"mt-{mt.tag}",
                                 log_type="ssh", severity="low", category="x", tenant_id=mt.globex))
            with pytest.raises((DBAPIError, ProgrammingError)):
                await db.commit()
            await db.rollback()
            # A comment on another tenant's case is refused by the inheritance trigger
            if mt.ids[mt.globex]["case"]:
                db.add(CaseComment(id=str(uuid.uuid4()), case_id=mt.ids[mt.globex]["case"], author="x", body="x"))
                with pytest.raises((DBAPIError, ProgrammingError)):
                    await db.commit()
                await db.rollback()
            assert (await db.execute(text("SELECT current_user"))).scalar() == "siemless_tenant"


@db_only
async def test_deleted_or_orgless_identities_never_become_provider(mt):
    from app.services import tenancy

    async with mt.client(f"adm-{mt.tag}") as c:
        assert (await c.post("/admin/users", json={"username": f"tmp-{mt.tag}", "role": "analyst"})).status_code == 201
        tok = (await c.post("/admin/tokens", json={"username": f"tmp-{mt.tag}", "scope": "readonly"})).json()["raw_token"]
    async with mt.client(f"tmp-{mt.tag}") as c:
        me = await c.get("/auth/me")
        assert me.status_code == 200 and me.json()["tenant"] == mt.acme, me.text
    async with mt.client(f"adm-{mt.tag}") as c:
        assert (await c.delete(f"/admin/users/tmp-{mt.tag}")).status_code == 204
    tenancy.forget()
    async with mt.client(f"tmp-{mt.tag}") as c:          # the deleted user's still-valid session JWT
        r = await c.get("/alerts")
        assert r.status_code in (401, 403), r.text
    async with mt.client(token=tok) as c:                 # and their token went with them
        assert (await c.get("/alerts")).status_code == 401
    async with mt.client(f"nobody-{mt.tag}") as c:        # an identity in no organization
        assert (await c.get("/alerts")).status_code == 403
    async with mt.client() as c:                          # provider-minted token records its tenant
        r = await c.post("/admin/tokens", json={"username": f"svc-{mt.tag}", "scope": "readonly"})
        assert r.status_code == 201
    async with mt.client(token=r.json()["raw_token"]) as c:
        assert (await c.get("/auth/me")).json()["tenant"] == "*"


@db_only
async def test_ueba_data_and_legacy_identity_resolution_are_tenant_scoped(mt):
    from sqlalchemy import select
    from app.deps import create_access_token
    from app.models.ueba import UEBAAnomaly, UserBehaviorProfile
    from app.services import tenancy

    username = f"shared-{mt.tag}"
    tenancy.forget(username)
    # Username-only tokens are ambiguous and must fail closed; modern tokens
    # retain the tenant selected at authentication time.
    async with mt.client(username) as c:
        assert (await c.get("/auth/me")).status_code == 403
    async with mt.client(token=create_access_token(username, tenant_id=mt.acme)) as c:
        assert (await c.post("/ueba/baseline/refresh")).status_code == 403
        profiles = (await c.get("/ueba/profiles")).json()
        profile = (await c.get(f"/ueba/profiles/{username}")).json()
        assert profile["baseline_source_ips"] == ["192.0.2.3"]
        assert any(p["username"] == username for p in profiles["items"])
        anomalies = (await c.get("/ueba/anomalies", params={"username": username})).json()
        assert anomalies["total"] == 1 and anomalies["items"][0]["details"]["tenant_marker"] == mt.acme
    # A provider analyst must not inherit admin from a same-name customer
    # account after selecting that customer's tenant.
    async with mt.client(token=create_access_token(username, tenant_id="default"),
                         headers={"X-Tenant": mt.globex}) as c:
        assert (await c.get("/admin/users")).status_code == 403
    async with mt.client(token=create_access_token(username, tenant_id=mt.globex)) as c:
        profiles = (await c.get("/ueba/profiles")).json()
        profile = (await c.get(f"/ueba/profiles/{username}")).json()
        assert profile["baseline_source_ips"] == ["192.0.2.4"]
        assert any(p["username"] == username for p in profiles["items"])
        anomalies = (await c.get("/ueba/anomalies", params={"username": username})).json()
        assert anomalies["total"] == 1 and anomalies["items"][0]["details"]["tenant_marker"] == mt.globex
    with tenancy.scope(mt.acme):
        async with mt.Session() as db:
            assert (await db.execute(select(UserBehaviorProfile).where(
                UserBehaviorProfile.username == username
            ))).scalars().all()[0].tenant_id == mt.acme
            assert len((await db.execute(select(UEBAAnomaly).where(
                UEBAAnomaly.username == username
            ))).scalars().all()) == 1
