"""Inspecting a device: who may ask, what the agent may answer, and what is kept. Against PostgreSQL."""
import os
import uuid

import pytest
from sqlalchemy import text, update

from tests.test_endpoints_db import _enroll, api  # noqa: F401  (fixture)
from tests.test_network_db import host, probe  # noqa: F401  (fixture)
from tests.test_tenancy_db import mt  # noqa: F401  (fixture)

pytestmark = pytest.mark.skipif(not os.environ.get("SIEMLESS_TEST_DATABASE_URL"), reason="SIEMLESS_TEST_DATABASE_URL not set")
MAC = "a4:2b:b0:00:00:01"


async def beat(p, **caps):
    r = await p.c.post("/endpoints/self/heartbeat", headers=p.h, json={"capabilities": {"network": True, "inspect": True, **caps}})
    assert r.status_code == 200


async def ask(p, d, **body):
    return await p.admin.post(f"/network/devices/{d['id']}/inspect", json=body)


async def answer(p, ok=True, output="", target="192.168.77.1", cid=None, **details):
    if cid is None:
        c = [c for c in await p.commands() if c["kind"] == "net_tool"]
        assert len(c) == 1 and c[0]["params"]["tool"] == "inspect" and c[0]["params"]["target"] == target
        cid = c[0]["id"]
    body = {"address": target, "ports": [80, 443], "every": False, "mac": MAC,
            "facts": [{"section": "UPnP", "label": "Name", "value": "Den"}], **details}
    r = await p.c.post(f"/endpoints/self/commands/{cid}/result", headers=p.h, json={"ok": ok, "output": output, "details": body})
    assert r.status_code == 200, r.text
    return cid


async def seen(p, d):
    return (await p.admin.get(f"/network/devices/{d['id']}")).json()


@pytest.fixture
async def ready(probe):  # noqa: F811
    await beat(probe)
    return probe, {d["ip_address"]: d for d in await probe.devices()}


async def test_a_device_is_asked_and_its_answer_is_kept(ready):
    p, d = ready
    d = d["192.168.77.1"]
    x = await seen(p, d)
    assert x["inspect"] is True and x["inspection"] is None
    r = await ask(p, d, every=True)
    assert r.status_code == 202 and r.json()["status"] == "waiting" and r.json()["facts"] == []
    assert (await ask(p, d)).status_code == 409
    await answer(p, every=True)
    x = (await seen(p, d))["inspection"]
    assert x["status"] == "done" and x["ports"] == [80, 443] and x["every"] is True and x["done_at"]
    assert x["facts"] == [{"section": "UPnP", "label": "Name", "value": "Den"}]
    assert (await ask(p, d)).json()["facts"] == x["facts"]  # what was known stays while it is asked again
    await answer(p, ok=False, output="away from its router\x00\n")
    y = (await seen(p, d))["inspection"]
    assert y["status"] == "failed" and y["error"] == "away from its router" and y["facts"] == x["facts"] and y["done_at"] == x["done_at"]


async def test_hostile_answers_are_cut_down(ready):
    p, d = ready
    d = d["192.168.77.1"]
    await ask(p, d)
    await answer(p, ports=[443, 80, 80, 0, 70000, True, "22", None, 1.5], every="yes", facts=[
        {"section": "a‮b\n", "label": "x" * 100, "value": "y" * 1000}, {"section": None, "label": "n", "value": 5}, {"label": "", "value": "x"},
        {"label": "x", "value": ""}, "text", None, {"section": ["x"], "label": {"a": 1}, "value": "v"}] + [{"label": "l", "value": str(i)} for i in range(900)])
    x = (await seen(p, d))["inspection"]
    assert x["ports"] == [80, 443] and x["every"] is False
    assert x["facts"][0] == {"section": "ab", "label": "x" * 60, "value": "y" * 300} and x["facts"][1] == {"section": "Other", "label": "n", "value": "5"}
    assert len(x["facts"]) <= 400
    assert all(f["label"] and f["value"] for f in x["facts"]) and len(x["facts"]) == 400 - 4
    for bad in ({"facts": "x", "ports": {"a": 1}}, {"facts": None, "ports": None}):
        await ask(p, d)
        await answer(p, **bad)
        x = (await seen(p, d))["inspection"]
        assert x["facts"] == [] and x["ports"] == []


async def test_another_device_at_the_address_does_not_count(ready):
    p, d = ready
    d = d["192.168.77.1"]
    for bad in ({"mac": "a4:2b:b0:00:00:99"}, {"address": "192.168.77.2"}):
        await ask(p, d)
        await answer(p, **bad)
        x = (await seen(p, d))["inspection"]
        assert x["status"] == "failed" and "Another device" in x["error"] and x["facts"] == []
    await ask(p, d)
    await answer(p, mac=MAC.upper())
    assert (await seen(p, d))["inspection"]["status"] == "done"


async def test_an_answer_counts_once_and_only_for_the_last_question(ready):
    p, d = ready
    d = d["192.168.77.1"]
    await ask(p, d)
    cid = await answer(p)
    await answer(p, cid=cid, facts=[{"label": "Name", "value": "changed"}])
    assert (await seen(p, d))["inspection"]["facts"][0]["value"] == "Den"


async def test_other_agents_cannot_answer(ready):
    p, d = ready
    d = d["192.168.77.1"]
    await ask(p, d)
    c = [c for c in await p.commands() if c["kind"] == "net_tool"][0]
    _, h = await _enroll(p.api)
    assert (await p.c.post(f"/endpoints/self/commands/{c['id']}/result", headers=h, json={"ok": True})).status_code == 404
    assert (await seen(p, d))["inspection"]["status"] == "waiting"


async def test_an_agent_that_never_answers_does_not_block(ready):
    from app.models.network import NetworkInspection

    p, d = ready
    d = d["192.168.77.1"]
    await ask(p, d)
    async with p.api["Session"]() as db:
        await db.execute(update(NetworkInspection).where(NetworkInspection.device_id == d["id"]).values(asked_at=text("now() - interval '16 minutes'")))
        await db.commit()
    x = (await seen(p, d))["inspection"]
    assert x["status"] == "failed" and "did not finish" in x["error"]
    old = [c for c in await p.commands() if c["kind"] == "net_tool"]
    assert (await ask(p, d)).status_code == 202
    await answer(p, cid=old[0]["id"])  # too late: it answers a question nobody asks any more
    assert (await seen(p, d))["inspection"]["status"] == "waiting"


async def test_a_probe_gets_only_so_many_at_once(ready):
    p, _ = ready
    await p.scan(*[host(n, f"a4:2b:b0:00:01:{n:02x}") for n in range(10, 15)])
    await beat(p)
    codes = [(await ask(p, d)).status_code for d in (await p.devices()) if d["ip_address"] in {f"192.168.77.{n}" for n in range(10, 15)}]
    assert sorted(codes) == [202, 202, 202, 202, 409]


async def test_an_old_agent_is_not_asked(probe):  # noqa: F811
    await beat(probe, inspect=False)
    d = (await probe.devices())[0]
    assert (await seen(probe, d))["inspect"] is False
    r = await ask(probe, d)
    assert r.status_code == 409 and "1.8.0" in r.json()["detail"]


async def test_who_may_ask(ready):
    p, d = ready
    path = f"/network/devices/{d['192.168.77.1']['id']}/inspect"
    from app.deps import create_access_token
    for t in (create_access_token("viewer-" + uuid.uuid4().hex[:6]), create_access_token("demo", scope="readonly")):
        assert (await p.c.post(path, headers={"Authorization": "Bearer " + t}, json={})).status_code == 403
    assert (await p.c.post(path, json={})).status_code == 401
    assert (await p.admin.post(f"/network/devices/{uuid.uuid4()}/inspect", json={})).status_code == 404


async def test_forgetting_a_device_forgets_what_it_said(ready):
    p, d = ready
    d = d["192.168.77.1"]
    await ask(p, d)
    await answer(p)
    assert (await p.admin.delete(f"/network/devices/{d['id']}")).status_code == 204
    async with p.api["Session"]() as db:
        assert (await db.execute(text("select count(*) from network_inspections where device_id = :d"), {"d": d["id"]})).scalar() == 0


async def test_tenants_do_not_see_each_others(ready):
    p, d = ready
    await ask(p, d["192.168.77.1"])
    async with p.api["Session"]() as db:
        assert (await db.execute(text("select relrowsecurity and relforcerowsecurity from pg_class where relname = 'network_inspections'"))).scalar() is True
        assert (await db.execute(text("select count(*) from pg_policies where tablename = 'network_inspections'"))).scalar() == 1
        assert (await db.execute(text("select count(*) from pg_trigger where tgrelid = 'network_inspections'::regclass and tgname = 'siemless_tenant_inherit'"))).scalar() == 1


async def test_vendors(ready):
    from app.services.network_inspect import vendor

    p, d = ready
    assert vendor("00:00:0c:01:02:03") == "Cisco Systems, Inc" and vendor("00:00:0C:01:02:03") and vendor(None) is None
    assert vendor("02:60:8c:01:02:03") is None  # on the list, but this bit says that the device made it up
    assert vendor("02:00:0c:01:02:03") is None and vendor("zz") is None and vendor("ff") is None
    assert d["192.168.77.1"]["vendor"] == vendor(MAC)


async def test_nearby_wifi(ready):
    from app.deps import create_access_token

    p, _ = ready
    r = await p.admin.post("/network/wifi", json={"endpoint_id": p.id})
    assert r.status_code == 409 and "wifi" in r.json()["detail"]
    await beat(p, wifi=True)
    viewer = {"Authorization": "Bearer " + create_access_token("viewer-" + uuid.uuid4().hex[:6])}
    assert (await p.c.post("/network/wifi", headers=viewer, json={"endpoint_id": p.id})).status_code == 403
    first = (await p.admin.post("/network/wifi", json={"endpoint_id": p.id})).json()["id"]
    r = await p.admin.post("/network/wifi", json={"endpoint_id": p.id})
    assert r.status_code == 202 and r.json()["status"] == "pending" and r.json()["stations"] is None
    cid = r.json()["id"]
    assert (await p.admin.get(f"/network/wifi/{first}")).status_code == 404  # only the latest is kept
    c = [c for c in await p.commands() if c["kind"] == "net_tool"]
    assert [x["id"] for x in c] == [cid] and c[0]["params"]["tool"] == "wifi"
    s = {"ssid": "a\u202eb" + "z" * 60, "bssid": "02:00:00:00:00:01", "channel": 6, "mhz": 2437, "signal": 80, "security": "WPA2", "joined": True}
    odd = [s, {"ssid": 5, "channel": "x", "mhz": True, "signal": -1, "joined": "yes"}, None, "x"] + [s] * 400
    await p.c.post(f"/endpoints/self/commands/{cid}/result", headers=p.h, json={"ok": True, "details": {"stations": odd}})
    x = (await p.admin.get(f"/network/wifi/{cid}")).json()
    assert x["status"] == "done" and x["stations"][0] == {**s, "ssid": ("ab" + "z" * 60)[:32]} and len(x["stations"]) <= 200
    assert x["stations"][1] == {"ssid": "5", "bssid": None, "security": None, "channel": None, "mhz": None, "signal": None, "joined": False}
    # It tells where the probe is, so nobody else gets it in another way.
    assert (await p.c.get(f"/network/wifi/{cid}", headers=viewer)).status_code == 403
    for h in (viewer, None):
        get = p.c.get if h else p.admin.get
        assert (await get(f"/network/tools/{cid}", **({"headers": h} if h else {}))).status_code == 404
        e = await get(f"/endpoints/{p.id}", **({"headers": h} if h else {}))
        assert e.status_code == 200 and "02:00:00:00:00:01" not in e.text and cid in e.text
