"""Remote control: the server passes approvals and bytes on, and can be stopped from doing even that."""
import asyncio
import os
import uuid
from datetime import timedelta

import pytest
from sqlalchemy import delete, select, text, update

from app.config import settings
from app.models.alert import Alert
from app.deps import create_access_token
from app.models.endpoint import Endpoint, EndpointCommand
from app.models.rbac import OrgUser
from app.models.remote import RemoteUse
from app.services import remote as rc
from app.services.scopes import scope_allows
from tests.test_computers_db import Box
from tests.test_endpoints_db import _enroll, api  # noqa: F401  (fixture)
from tests.test_tenancy_db import mt  # noqa: F401  (fixture)

db_only = pytest.mark.skipif(not os.environ.get("SIEMLESS_TEST_DATABASE_URL"), reason="SIEMLESS_TEST_DATABASE_URL not set")
OFFERS = {"services": ["nginx"], "commands": ["disk"], "reboot": True, "terminal": True, "tunnels": ["192.168.1.1:443"],
          "phones": ["phone"], "computers": ["laptop"]}


# ---------------------------------------------------------------------------
# without a database
# ---------------------------------------------------------------------------

async def test_a_pipe_keeps_order_and_repeats_are_harmless():
    p = rc.Pipe()
    assert await p.send(0, b"abc") and await p.send(3, b"def") and await p.send(3, b"def")
    assert await p.recv(0) == b"abcdef" and await p.recv(0) == b"abcdef"     # the answer got lost
    assert await p.recv(2) == b"cdef"
    for bad in (1, 7, 99):
        with pytest.raises(ValueError):
            await p.recv(bad)
    for at, b in ((5, b"xyz"), (9, b"x"), (4, b"xyz")):
        with pytest.raises(ValueError):
            await p.send(at, b)
    assert await p.recv(6 - 1) == b"f"
    await p.close()
    assert await p.recv(5) == b"f"                                             # what was said before the end still arrives
    with pytest.raises(rc.Gone):
        await p.recv(6)
    with pytest.raises(rc.Gone):
        await p.send(6, b"x")


async def test_of_two_readers_the_one_left_behind_gets_nothing():
    p = rc.Pipe()
    assert await p.send(0, b"abc")
    first = asyncio.create_task(p.recv(3))      # waits for what comes after "abc"
    await asyncio.sleep(0)
    assert await p.send(3, b"def") and await p.recv(5) == b"f"
    with pytest.raises(ValueError):
        await first


async def test_only_people_and_only_agents():
    from fastapi import HTTPException
    from app.routers.remote import _agent, _person
    from app.services.scopes import Principal
    for who in (Principal("admin", "full", "a-token"), Principal("agent:triage", "full"), Principal("admin", "agent"), Principal("endpoint:e", "endpoint")):
        with pytest.raises(HTTPException) as e:
            await _person(who, None, "admin")   # refused before anybody looks at roles
        assert e.value.status_code == 403
    for who in (Principal("endpoint:e", "full"), Principal("admin", "endpoint"), Principal("endpoint:e", "ingest")):
        with pytest.raises(HTTPException) as e:
            await _agent("u", who)
        assert e.value.status_code == 403


async def test_a_pipe_waits_and_is_bounded(monkeypatch):
    monkeypatch.setattr(rc, "WAIT_S", 0.05)
    p = rc.Pipe()
    assert await p.recv(0) == b""
    for i in range(4):
        assert await p.send(i * rc.CHUNK, b"x" * rc.CHUNK)
    assert not await p.send(4 * rc.CHUNK, b"y") and len(p.data) == rc.ROOM
    monkeypatch.setattr(rc, "WAIT_S", 5)
    waiting = asyncio.create_task(p.send(4 * rc.CHUNK, b"y"))
    await asyncio.sleep(0.02)
    assert not waiting.done()
    assert len(await p.recv(0)) == rc.CHUNK and len(await p.recv(rc.CHUNK)) == rc.CHUNK
    assert await waiting
    q = rc.Pipe()
    reading = asyncio.create_task(q.recv(0))
    await asyncio.sleep(0.02)
    await q.send(0, b"z")
    assert await reading == b"z"
    reading = asyncio.create_task(q.recv(1))
    await asyncio.sleep(0.02)
    await q.close()
    with pytest.raises(rc.Gone):
        await reading


def test_only_who_may_use_a_relay():
    r = rc.Relay("u", "e", "default", "code")
    rc.RELAYS["u"] = r
    try:
        assert rc.relay_for("u", code="code") is r
        assert rc.relay_for("u", code="other") is None and rc.relay_for("u", code="") is None and rc.relay_for("u") is None
        assert rc.relay_for("x", code="code") is None
        assert rc.relay_for("u", endpoint_id="e") is None                      # not before the computer is there
        r.joined = True
        assert rc.relay_for("u", endpoint_id="e") is r and rc.relay_for("u", endpoint_id="f") is None
        assert "code" not in str(vars(r)["code"])
    finally:
        rc.RELAYS.clear()


def test_a_relay_is_over(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(rc.time, "monotonic", lambda: clock[0])
    r = rc.Relay("u", "e", "default", "c")
    clock[0] += 300
    assert not r.over()
    clock[0] += 1
    assert r.over()
    r = rc.Relay("u", "e", "default", "c")
    r.joined = True
    clock[0] += 89
    r.seen["agent"] = clock[0]
    assert not r.over()
    clock[0] += 2
    assert r.over()                                                             # one side is gone
    r.seen = {"agent": clock[0] + 9999, "computer": clock[0] + 9999}
    clock[0] += 9999
    assert r.over()


def test_never_in_the_demo(monkeypatch):
    for on, demo, want in ((False, False, False), (True, False, True), (True, True, False), (False, True, False)):
        monkeypatch.setattr(settings, "REMOTE_CONTROL", on)
        monkeypatch.setattr(settings, "DEMO_MODE", demo)
        assert rc.enabled() is want


def test_scopes():
    i = str(uuid.uuid4())
    for scope in ("readonly", "agent", "ingest", "enroll", "scim", "endpoint"):
        for m, p in (("GET", "/remote"), ("POST", "/remote/actions"), ("POST", "/remote/sessions"), ("POST", f"/remote/uses/{i}/stop")):
            assert not scope_allows(scope, m, "/api/v1" + p), (scope, p)
    for m, p, ok in (("POST", f"{i}/send", True), ("GET", f"{i}/recv", True), ("POST", f"{i}/end", True), ("GET", f"{i}/send", False),
                     ("POST", "../x/send", False)):
        assert scope_allows("endpoint", m, f"/api/v1/endpoints/self/relay/{p}") is ok


def test_offers_are_not_trusted():
    e = Endpoint(capabilities={"remote": {"services": ["a", 1, "", "x" * 101, "b\n"], "commands": "x", "reboot": 1, "terminal": True,
                                          "tunnels": ["t"] * 99, "phones": None}})
    o = rc.offers(e)
    assert o["services"] == ["a"] and o["commands"] == [] and not o["reboot"] and len(o["tunnels"]) == 30 and o["phones"] == []
    for r in (False, None, [], "x", True):
        assert rc.offers(Endpoint(capabilities={"remote": r})) is None
    assert rc.offers(Endpoint(capabilities=None)) is None


# ---------------------------------------------------------------------------
# with one
# ---------------------------------------------------------------------------

class Far(Box):
    caps = {"remote": OFFERS}

    def item(self, action="restart", target="nginx", **kw):
        return {"endpoint_id": self.id, "approver": "phone", "action": action, "target": target, "at": 1800000000000, "proof": "ab" * 32, **kw}

    async def ask(self, *items, ok=200, by=None, reason="it hangs"):
        r = await (by or self.admin).post("/remote/actions", json={"items": list(items) or [self.item()], "reason": reason})
        assert r.status_code == ok, r.text
        return r.json()

    async def open(self, ok=200, by=None):
        r = await (by or self.admin).post("/remote/sessions", json={"endpoint_id": self.id, "reason": "look at the router"})
        assert r.status_code == ok, r.text
        return r.json()

    async def fetch(self):
        return [c for c in (await self.c.get("/endpoints/self/commands", headers=self.h)).json() if c["kind"].startswith("remote")]

    async def result(self, cid, ok=True, output="", **details):
        assert (await self.c.post(f"/endpoints/self/commands/{cid}/result", headers=self.h,
                                  json={"ok": ok, "output": output, "details": details})).status_code == 200

    async def uses(self):
        return (await self.admin.get("/remote", params={"endpoint_id": self.id})).json()["uses"]

    async def alerts(self, kind):
        async with self.api["Session"]() as db:
            return (await db.execute(select(Alert).where(Alert.dedup_key.like(f"remote-{kind}:%")).order_by(Alert.created_at.desc()))).scalars().all()


@pytest.fixture
async def far(api, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "REMOTE_CONTROL", True)
    monkeypatch.setattr(rc, "WAIT_S", 0.2)
    rc.RELAYS.clear()
    f = Far(api, *await _enroll(api))
    await f.beat()
    yield f
    rc.RELAYS.clear()


def bearer(code):
    return {"Authorization": f"Bearer {code.split('.', 1)[1]}"}


@db_only
async def test_an_action(far):
    u = (await far.ask())["uses"][0]
    assert (u["status"], u["kind"], u["target"], u["approver"], u["reason"]) == ("sent", "restart", "nginx", "phone", "it hangs")
    [c] = await far.fetch()
    assert c["kind"] == "remote_action" and c["params"] == {"approver": "phone", "action": "restart", "target": "nginx", "at": 1800000000000,
                                                            "proof": "ab" * 32}
    assert await far.fetch() == []
    async with far.api["Session"]() as db:
        assert (await db.get(EndpointCommand, c["id"])).params == {}          # an approval is not kept
    await far.result(c["id"], True, "restarted\n")
    [u] = await far.uses()
    assert u["status"] == "done" and u["output"] == "restarted\n" and u["ended_at"]
    await far.result(c["id"], False, "again")
    assert (await far.uses())[0]["status"] == "done"
    # Neither the approval nor the output is in the endpoint's command list, which more people see.
    cmds = (await far.admin.get(f"/endpoints/{far.id}")).json()["commands"]
    assert [x["params"] for x in cmds] == [{}] and cmds[0]["result"] is None


@db_only
async def test_a_refusal_alerts(far):
    await far.ask()
    [c] = await far.fetch()
    await far.result(c["id"], False, "refused: the approval is not valid", refused=True)
    assert (await far.uses())[0]["status"] == "refused"
    [a] = [a for a in await far.alerts("refused") if a.dedup_key.endswith(far.id)]
    assert a.severity == "high" and "restart nginx" in a.description
    await far.ask(far.item("run", "disk"))
    [c] = await far.fetch()
    await far.result(c["id"], False, "exit status 1")
    assert (await far.uses())[0]["status"] == "failed"
    assert len([a for a in await far.alerts("refused") if a.dedup_key.endswith(far.id)]) == 1


@db_only
async def test_several_at_once(far):
    other = Far(far.api, *await _enroll(far.api))
    await other.beat()
    r = await far.ask(far.item("run", "disk"), other.item("run", "disk", proof="cd" * 32))
    assert len({u["batch_id"] for u in r["uses"]}) == 1 and len(r["uses"]) == 2
    assert [c["params"]["proof"][:2] for c in await far.fetch() + await other.fetch()] == ["ab", "cd"]
    # All or nothing.
    other.caps = {"remote": {**OFFERS, "commands": []}}
    await other.beat()
    await far.ask(far.item("run", "disk"), other.item("run", "disk"), ok=409)
    await far.ask(far.item(), far.item(), ok=422)
    await far.ask(*[far.item(endpoint_id=str(uuid.uuid4())) for _ in range(21)], ok=422)
    await far.ask(far.item(), far.item(endpoint_id=str(uuid.uuid4())), ok=404)
    assert await far.fetch() == [] and await other.fetch() == []


@db_only
async def test_what_is_not_offered_is_not_passed_on(far):
    for kw in ({"target": "ssh"}, {"action": "run", "target": "nginx"}, {"action": "reboot", "target": "nginx"}, {"approver": "laptop"},
               {"approver": "nobody"}, {"target": ""}):
        await far.ask(far.item(**kw), ok=409)
    for kw in ({"action": "terminal"}, {"target": "a b"}, {"target": "a\n"}, {"proof": "AB" * 32}, {"proof": "ab"}, {"at": -1}, {"at": 2 ** 53},
               {"approver": "A"}, {"endpoint_id": "x"}):
        await far.ask(far.item(**kw), ok=422)
    for reason in ("", "ab", "  a  ", "x" * 501):
        await far.ask(reason=reason, ok=422)
    await far.ask(far.item("reboot", ""))
    far.caps = {"remote": False}
    await far.beat()
    await far.ask(ok=409)
    await far.open(ok=409)
    for gone in ({"computers": []}, {"terminal": False, "tunnels": []}):
        far.caps = {"remote": {**OFFERS, **gone}}
        await far.beat()
        await far.open(ok=409)


@db_only
async def test_an_old_approval_is_not_passed_on(far):
    await far.ask()
    async with far.api["Session"]() as db:
        await db.execute(update(EndpointCommand).where(EndpointCommand.endpoint_id == far.id)
                         .values(created_at=rc.now_utc() - timedelta(minutes=5, seconds=2)))
        await db.commit()
    assert await far.fetch() == []
    async with far.api["Session"]() as db:
        [c] = (await db.execute(select(EndpointCommand).where(EndpointCommand.endpoint_id == far.id))).scalars()
        assert c.status == "expired" and c.params == {}
        await db.execute(update(RemoteUse).where(RemoteUse.endpoint_id == far.id).values(created_at=rc.now_utc() - timedelta(minutes=16)))
        await db.commit()
        await rc.tidy(db)
    assert (await far.uses())[0]["status"] == "expired"


@db_only
async def test_taking_it_back(far):
    u = (await far.ask())["uses"][0]
    assert (await far.admin.post(f"/remote/uses/{u['id']}/stop")).json() == {"status": "stopped"}
    assert await far.fetch() == []
    u = (await far.ask())["uses"][0]
    [c] = await far.fetch()
    assert (await far.admin.post(f"/remote/uses/{u['id']}/stop")).status_code == 409
    await far.result(c["id"])
    assert (await far.uses())[0]["status"] == "done"
    assert (await far.admin.post("/remote/uses/nothing/stop")).status_code == 404


@db_only
async def test_a_session(far):
    s = await far.open()
    use, code = s["code"].split(".", 1)
    up, down = f"/remote/relay/{use}", f"/endpoints/self/relay/{use}"
    assert use == s["id"] and len(code) >= 43 and s["minutes"] == 5
    async with far.api["Session"]() as db:
        assert code not in (await db.execute(text("select row_to_json(u)::text from remote_uses u where id = :i"), {"i": use})).scalar()
    assert await far.fetch() == []                                              # the agent is not called before somebody is there
    assert (await far.c.get(f"{down}/recv?after=0", headers=far.h)).status_code == 410
    for h in ({}, {"Authorization": "Bearer x"}, {"Authorization": f"Basic {code}"}, {"Authorization": "Bearer "}):
        assert (await far.c.post(f"{up}/send?at=0", headers=h, content=b"hi")).status_code == 404
    assert (await far.uses())[0]["status"] == "waiting"
    h = bearer(s["code"])
    assert (await far.c.post(f"{up}/send?at=0", headers=h, content=b"hello")).status_code == 200
    [c] = await far.fetch()
    assert c["kind"] == "remote_open" and c["params"] == {"session_id": use}
    [a] = [a for a in await far.alerts("session") if a.dedup_key.endswith(use)]
    assert a.severity == "medium" and "look at the router" in a.description and code not in a.description
    r = await far.c.get(f"{down}/recv?after=0", headers=far.h)
    assert r.content == b"hello" and (await far.uses())[0]["status"] == "running"
    assert (await far.c.post(f"{down}/send?at=0", headers=far.h, content=bytes(range(256)))).status_code == 200
    assert (await far.c.get(f"{up}/recv?after=0", headers=h)).content == bytes(range(256))
    assert (await far.c.get(f"{up}/recv?after=256", headers=h)).status_code == 204
    for bad, want in ((f"{up}/send?at=99", 409), (f"{up}/send?at=-1", 422), (f"{up}/send", 422)):
        assert (await far.c.post(bad, headers=h, content=b"x")).status_code == want
    assert (await far.c.post(f"{up}/send?at=5", headers=h, content=b"")).status_code == 422
    assert (await far.c.post(f"{up}/send?at=5", headers=h, content=b"x" * (rc.CHUNK + 1))).status_code == 413
    # Another agent, and the AI's or a person's token, get nowhere.
    other = Far(far.api, *await _enroll(far.api))
    assert (await far.c.get(f"{down}/recv?after=5", headers=other.h)).status_code == 410
    assert (await far.admin.get(f"{down}/recv?after=5")).status_code == 403
    assert (await far.c.get(f"{up}/recv?after=0", headers=far.h)).status_code == 404
    assert (await far.c.post(f"{up}/end", headers=h)).status_code == 204
    assert (await far.c.get(f"{down}/recv?after=5", headers=far.h)).status_code == 410
    assert (await far.c.post(f"{down}/send?at=256", headers=far.h, content=b"x")).status_code == 410
    await far.result(c["id"], True, "ended", approver="laptop", kind="tunnel", target="192.168.1.1:443", seconds=3)
    [u] = await far.uses()
    assert (u["status"], u["approver"], u["target"], u["transferred_kb"]) == ("done", "laptop", "tunnel 192.168.1.1:443", 0)
    assert rc.RELAYS == {} and len(await far.fetch()) == 0


@db_only
async def test_stopping_a_session(far):
    s = await far.open()
    h, up, down = bearer(s["code"]), f"/remote/relay/{s['id']}", f"/endpoints/self/relay/{s['id']}"
    await far.c.post(f"{up}/send?at=0", headers=h, content=b"x" * 3000)
    [c] = await far.fetch()
    await far.c.get(f"{down}/recv?after=0", headers=far.h)
    assert (await far.admin.post(f"/remote/uses/{s['id']}/stop")).json() == {"status": "stopped"}
    assert (await far.c.get(f"{up}/recv?after=0", headers=h)).status_code == 404
    assert (await far.c.get(f"{down}/recv?after=3000", headers=far.h)).status_code == 410
    await far.result(c["id"], False, "ended", approver="laptop", kind="terminal", target="ana")
    [u] = await far.uses()
    assert (u["status"], u["target"], u["stopped_by"], u["transferred_kb"]) == ("stopped", "terminal ana", "admin", 2)
    # Before anybody joined, and before the agent fetched it.
    s = await far.open()
    await far.admin.post(f"/remote/uses/{s['id']}/stop")
    assert (await far.c.post(f"/remote/relay/{s['id']}/send?at=0", headers=bearer(s["code"]), content=b"x")).status_code == 404
    s = await far.open()
    await far.c.post(f"/remote/relay/{s['id']}/send?at=0", headers=bearer(s["code"]), content=b"x")
    await far.admin.post(f"/remote/uses/{s['id']}/stop")
    assert await far.fetch() == [] and [u["status"] for u in await far.uses()] == ["stopped"] * 3


@db_only
async def test_a_code_runs_out(far):
    s = await far.open()
    rc.RELAYS[s["id"]].made -= rc.CODE_TTL.total_seconds() + 1
    assert (await far.c.post(f"/remote/relay/{s['id']}/send?at=0", headers=bearer(s["code"]), content=b"x")).status_code == 410
    assert await far.fetch() == []
    async with far.api["Session"]() as db:
        await rc.tidy(db)
    assert (await far.uses())[0]["status"] == "expired" and rc.RELAYS == {}


@db_only
async def test_ending_does_not_call_the_agent(far):
    s = await far.open()
    assert (await far.c.post(f"/remote/relay/{s['id']}/end", headers=bearer(s["code"]))).status_code == 204
    assert (await far.c.post(f"/remote/relay/{s['id']}/send?at=0", headers=bearer(s["code"]), content=b"x")).status_code == 410
    assert await far.fetch() == []


@db_only
async def test_two_requests_call_the_agent_once(far):
    s = await far.open()
    h, up = bearer(s["code"]), f"/remote/relay/{s['id']}"
    await asyncio.gather(far.c.post(f"{up}/send?at=0", headers=h, content=b"x"), *[far.c.get(f"{up}/recv?after=0", headers=h) for _ in range(5)])
    assert len(await far.fetch()) == 1


@db_only
async def test_after_a_restart_of_the_server(far):
    s = await far.open()
    await far.c.post(f"/remote/relay/{s['id']}/send?at=0", headers=bearer(s["code"]), content=b"x")
    rc.RELAYS.clear()
    assert (await far.c.get(f"/remote/relay/{s['id']}/recv?after=0", headers=bearer(s["code"]))).status_code == 404
    assert (await far.c.get(f"/endpoints/self/relay/{s['id']}/recv?after=0", headers=far.h)).status_code == 410
    async with far.api["Session"]() as db:
        await db.execute(update(RemoteUse).where(RemoteUse.id == s["id"]).values(created_at=rc.now_utc() - timedelta(minutes=71)))
        await db.commit()
        await rc.tidy(db)
    assert (await far.uses())[0]["status"] == "expired"


@db_only
async def test_not_too_many_sessions(far):
    for _ in range(rc.SESSIONS_AT_ONCE):
        await far.open()
    await far.open(ok=409)
    rc.RELAYS.clear()
    await far.open()


@db_only
async def test_switched_off(far, monkeypatch):
    s = await far.open()
    monkeypatch.setattr(settings, "REMOTE_CONTROL", False)
    await far.ask(ok=403)
    await far.open(ok=403)
    assert (await far.c.post(f"/remote/relay/{s['id']}/send?at=0", headers=bearer(s["code"]), content=b"x")).status_code == 404
    o = (await far.admin.get("/remote")).json()
    assert o["enabled"] is False and o["may_use"] is False
    assert (await far.admin.post(f"/remote/uses/{s['id']}/stop")).status_code == 200    # stopping always works


@db_only
async def test_a_revoked_agent(far):
    s = await far.open()
    await far.ask()
    assert (await far.admin.delete(f"/endpoints/{far.id}")).status_code == 200
    await far.ask(ok=404)
    await far.open(ok=404)
    assert (await far.c.post(f"/remote/relay/{s['id']}/send?at=0", headers=bearer(s["code"]), content=b"x")).status_code == 410
    assert (await far.c.get("/endpoints/self/commands", headers=far.h)).status_code == 401


@db_only
async def test_who_may(far):
    c = far.c
    for role, see, use in (("readonly", 403, 403), ("analyst", 200, 403), ("admin", 200, 200)):
        name = f"{role}-{uuid.uuid4().hex[:8]}"
        async with far.api["Session"]() as db:
            db.add(OrgUser(id=str(uuid.uuid4()), org_id="default", username=name, role=role, active=True))
            await db.commit()
        h = {"Authorization": f"Bearer {create_access_token(name)}"}
        r = await c.get("/remote", headers=h)
        assert r.status_code == see, (role, r.text)
        if see == 200:
            assert r.json()["may_use"] is (use == 200)
        assert (await c.post("/remote/actions", headers=h, json={"items": [far.item()], "reason": "test"})).status_code == use, role
        assert (await c.post("/remote/sessions", headers=h, json={"endpoint_id": far.id, "reason": "test"})).status_code == use, role
        async with far.api["Session"]() as db:
            await db.execute(delete(OrgUser).where(OrgUser.username == name))
            await db.commit()
    # A token is not a person, whatever it may do otherwise.
    for scope in ("full", "agent", "readonly"):
        r = await far.admin.post("/admin/tokens", json={"description": f"x {far.api['tag']}", "scope": scope})
        assert r.status_code == 201, r.text
        h = {"Authorization": f"Bearer {r.json()['raw_token']}"}
        assert (await c.get("/remote", headers=h)).status_code == 403, scope
        assert (await c.post("/remote/sessions", headers=h, json={"endpoint_id": far.id, "reason": "test"})).status_code == 403, scope
    assert (await c.get("/remote")).status_code == 401


@db_only
async def test_another_tenant_sees_and_does_nothing(mt, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "REMOTE_CONTROL", True)
    monkeypatch.setattr(rc, "WAIT_S", 0.1)
    rc.RELAYS.clear()
    async with mt.client(headers={"X-Tenant": mt.acme}) as provider:
        enroll = (await provider.post("/admin/tokens", json={"scope": "enroll"})).json()["raw_token"]
    async with mt.client(token="x") as anon, mt.client(f"adm-{mt.tag}") as adm, mt.client(f"gus-{mt.tag}") as gus:
        e = (await anon.post("/endpoints/enroll", headers={"Authorization": f"Bearer {enroll}"},
                             json={"hostname": f"lab-{mt.tag}", "os": "linux", "capabilities": {"remote": OFFERS}})).json()
        i, h = e["endpoint_id"], {"Authorization": f"Bearer {e['token']}"}
        item = {"endpoint_id": i, "approver": "phone", "action": "restart", "target": "nginx", "at": 1, "proof": "ab" * 32}
        ask, look = {"items": [item], "reason": "test"}, {"endpoint_id": i, "reason": "test"}
        async with mt.Session() as db:                       # make them admin there, so that only the tenant is in the way
            await db.execute(update(OrgUser).where(OrgUser.username == f"gus-{mt.tag}").values(role="admin"))
            await db.commit()
        assert (await gus.post("/remote/actions", json=ask)).status_code == 404
        assert (await gus.post("/remote/sessions", json=look)).status_code == 404
        r = await adm.post("/remote/actions", json=ask)
        assert r.status_code == 200, r.text
        s = (await adm.post("/remote/sessions", json=look)).json()
        assert (await anon.post(f"/remote/relay/{s['id']}/send?at=0", headers=bearer(s["code"]), content=b"x")).status_code == 200
        o = (await gus.get("/remote")).json()
        assert o["computers"] == [] and o["uses"] == []
        for u in (s["id"], r.json()["uses"][0]["id"]):
            assert (await gus.post(f"/remote/uses/{u}/stop")).status_code == 404
        o = (await adm.get("/remote")).json()
        assert [c["id"] for c in o["computers"]] == [i] and len(o["uses"]) == 2
        assert len((await anon.get("/endpoints/self/commands", headers=h)).json()) == 2
    async with mt.Session() as db:
        for t in ("remote_uses", "endpoint_commands"):
            assert (await db.execute(text(f"SELECT DISTINCT tenant_id FROM {t} WHERE endpoint_id = :k"), {"k": i})).all() == [(mt.acme,)], t
        assert (await db.execute(select(Alert.tenant_id).where(Alert.dedup_key == f"remote-session:{s['id']}"))).scalar() == mt.acme
        assert tuple((await db.execute(text("SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'remote_uses'"))).one()) == (True, True)
        for m in (Alert, Endpoint):
            await db.execute(delete(m).where(m.tenant_id == mt.acme))
        await db.commit()
    rc.RELAYS.clear()
