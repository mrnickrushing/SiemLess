"""Network probes: what agents may report, what people may ask for, and who sees it. Against PostgreSQL."""
import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import delete, select, text, update

from tests.test_endpoints_db import _enroll, api  # noqa: F401  (fixture)
from tests.test_tenancy_db import mt  # noqa: F401  (fixture)

pytestmark = pytest.mark.skipif(not os.environ.get("SIEMLESS_TEST_DATABASE_URL"),
                                reason="SIEMLESS_TEST_DATABASE_URL not set")
NET = "192.168.77.0/24"


def host(n, mac=None, ports=(80,), name=None):
    return {"ip": f"192.168.77.{n}", "mac": mac, "hostname": name, "latency_ms": 1.5, "ports": list(ports)}


class Probe:
    def __init__(self, api, ep_id, headers):  # noqa: F811
        self.api, self.id, self.h, self.c, self.admin = api, ep_id, headers, api["anon"], api["admin"]

    async def beat(self):
        r = await self.c.post("/endpoints/self/heartbeat", headers=self.h, json={"capabilities": {"network": True}})
        assert r.status_code == 200

    async def report(self, networks=(NET,), **kw):
        await self.beat()
        r = await self.c.post("/endpoints/self/network", headers=self.h, json={"networks": list(networks), **kw})
        assert r.status_code == 200, r.text
        return r.json()["checks"]

    async def commands(self):
        return (await self.c.get("/endpoints/self/commands", headers=self.h)).json()

    async def scan(self, *hosts, cidr=NET, ports=None, **kw):
        r = await self.admin.post("/network/scans", json={"endpoint_id": self.id, "cidr": cidr, "ports": ports or []})
        assert r.status_code == 202, r.text
        return await self.finish(r.json()["id"], *hosts, **kw)

    async def finish(self, scan_id, *hosts, **kw):
        await self.commands()
        r = await self.c.post(f"/endpoints/self/network/scans/{scan_id}", headers=self.h,
                              json={"scanned": 254, "total": 254, "final": True, "hosts": list(hosts), **kw})
        assert r.status_code == 200, r.text
        return scan_id

    async def devices(self, **kw):
        r = await self.admin.get("/network/devices", params={"endpoint_id": self.id, **kw})
        assert r.status_code == 200, r.text
        return r.json()["items"]

    async def alerts(self, prefix):
        from app.models.alert import Alert
        async with self.api["Session"]() as db:
            return (await db.execute(select(Alert).where(
                Alert.dedup_key.like(f"{prefix}:%"), Alert.description.like(f"%{self.api['tag']}%")))).scalars().all()


@pytest.fixture
async def probe(api):  # noqa: F811
    p = Probe(api, *await _enroll(api))
    await p.report()
    for c in await p.commands():  # the first report queues a scan by itself
        assert c["kind"] == "net_scan" and c["params"]["cidr"] == NET
        await p.finish(c["params"]["scan_id"], host(1, "a4:2b:b0:00:00:01", (53, 80)), host(2, "a4:2b:b0:00:00:02"))
    yield p
    from app.models.alert import Alert
    async with api["Session"]() as db:
        await db.execute(delete(Alert).where(Alert.dedup_key.like("network-%")))
        await db.commit()


async def test_first_scan_is_the_baseline_and_later_devices_alert(probe):
    assert [d["known"] for d in await probe.devices()] == [True, True] and await probe.alerts("network-new") == []
    await probe.scan(host(1, "a4:2b:b0:00:00:01", (53, 80)), host(3, "a4:2b:b0:00:00:03", (23,), "cam‮\nX"),
                     host(4, "da:2b:b0:00:00:04", ()))
    by = {d["ip_address"]: d for d in await probe.devices()}
    assert not by["192.168.77.3"]["known"] and by["192.168.77.3"]["risks"][0]["port"] == 23
    assert by["192.168.77.3"]["hostname"] == "camX" and by["192.168.77.1"]["kind"] == "router"
    assert by["192.168.77.2"]["online"] is False and by["192.168.77.4"]["private_mac"] is True
    assert sorted(a.severity for a in await probe.alerts("network-new")) == ["low", "medium"]
    assert {d["id"] for d in await probe.devices(show="new")} == {by[f"192.168.77.{n}"]["id"] for n in (3, 4)}
    assert [d["ip_address"] for d in await probe.devices(show="risky")] == ["192.168.77.3"]
    assert [d["ip_address"] for d in await probe.devices(search="camx")] == ["192.168.77.3"]
    assert await probe.devices(search="%") == []
    r = await probe.admin.post("/network/devices/known", json={"ids": [by["192.168.77.3"]["id"]]})
    assert r.json() == {"marked": 1} and len(await probe.devices(show="new")) == 1


async def test_a_device_is_followed_by_its_hardware_address(probe):
    first = {d["mac_address"]: d["id"] for d in await probe.devices()}
    await probe.scan(host(9, "a4:2b:b0:00:00:01"), host(2))  # moved; and .2 without its address this time
    now = await probe.devices()
    assert len(now) == 2 and {d["ip_address"]: d["id"] for d in now} == {
        "192.168.77.9": first["a4:2b:b0:00:00:01"], "192.168.77.2": first["a4:2b:b0:00:00:02"]}


async def test_a_device_first_seen_without_its_hardware_address_is_not_duplicated(probe):
    await probe.scan(host(5))
    [old] = [d for d in await probe.devices() if d["ip_address"] == "192.168.77.5"]
    await probe.scan(host(5, "a4:2b:b0:00:00:05"))
    [new] = [d for d in await probe.devices() if d["ip_address"] == "192.168.77.5"]
    assert new["id"] == old["id"] and new["mac_address"] == "a4:2b:b0:00:00:05"


async def test_a_device_at_two_addresses_does_not_break_the_scan(probe):
    await probe.scan(host(5))
    await probe.scan(host(5, "a4:2b:b0:00:00:05"), host(6, "a4:2b:b0:00:00:05"))
    assert [d["mac_address"] for d in await probe.devices()].count("a4:2b:b0:00:00:05") == 1


async def test_alerts_reach_the_configured_channels(probe, api):  # noqa: F811
    from app.models.outbox import OutboxMessage
    await probe.scan(host(3, "a4:2b:b0:00:00:03"))
    [a] = await probe.alerts("network-new")
    async with api["Session"]() as db:
        rows = (await db.execute(select(OutboxMessage))).scalars().all()
        mine = [m for m in rows if m.kind == "alert_notification" and str(a.id) in str(m.payload)]
        assert len(mine) == 1
        await db.execute(delete(OutboxMessage).where(OutboxMessage.id == mine[0].id))
        await db.commit()


async def test_many_new_devices_are_one_alert_and_can_be_switched_off(probe):
    await probe.scan(*[host(n, f"a4:2b:b0:00:01:{n:02x}") for n in range(10, 30)])
    assert len(await probe.alerts("network-new")) == 1
    r = await probe.admin.patch(f"/network/probes/{probe.id}", json={"alert_new": False, "scan_interval_hours": 24})
    assert r.json() == {"alert_new": False, "scan_interval_hours": 24, "cve_daily": False}
    await probe.scan(host(99, "a4:2b:b0:00:00:99"))
    assert len(await probe.alerts("network-new")) == 1


async def test_a_scan_of_chosen_ports_keeps_the_others(probe):
    await probe.scan(host(1, "a4:2b:b0:00:00:01", (8080,)), ports=[80, 8080])
    [d] = [d for d in await probe.devices() if d["ip_address"] == "192.168.77.1"]
    assert [p["port"] for p in d["ports"]] == [53, 8080]


async def test_only_this_probes_networks_and_one_scan_at_a_time(probe):
    async def ask(cidr, **kw):
        return await probe.admin.post("/network/scans", json={"endpoint_id": probe.id, "cidr": cidr, **kw})
    for bad in ("10.0.0.0/24", "192.168.0.0/16", "8.8.8.0/24", "127.0.0.1/32", "169.254.169.254/32", "x"):
        assert (await ask(bad)).status_code == 409, bad
    assert (await ask(NET, ports=[0])).status_code == 422
    assert (await ask(NET, ports=list(range(1, 300)))).status_code == 422
    assert (await ask(NET)).status_code == 202
    assert (await ask(NET)).status_code == 409
    # What an agent claims to have is bounded too.
    await probe.report(networks=("8.8.8.0/24", "10.0.0.0/8", "127.0.0.0/24", "nonsense", NET))
    [p] = [p for p in (await probe.admin.get("/network")).json()["probes"] if p["id"] == probe.id]
    assert p["networks"] == [NET]


async def test_agent_cannot_smuggle_in_other_addresses_or_other_scans(probe, api):  # noqa: F811
    sid = await probe.scan({**host(1), "ip": "8.8.8.8"}, host(50, "a4:2b:b0:00:00:50"), host(50, "a4:2b:b0:00:00:51"))
    ips = [d["ip_address"] for d in await probe.devices()]
    assert "8.8.8.8" not in ips and ips.count("192.168.77.50") == 1
    for bad in ({"ip": "x"}, {"ip": "192.168.77.3", "mac": "<b>"}, {"ip": "192.168.77.3", "ports": [70000]}):
        r = await probe.c.post(f"/endpoints/self/network/scans/{sid}", headers=probe.h, json={"hosts": [bad]})
        assert r.status_code == 422, bad
    # A finished scan takes no more results, and another agent's scan does not exist for this one.
    await probe.finish(sid, host(60, "a4:2b:b0:00:00:60"))
    assert "192.168.77.60" not in [d["ip_address"] for d in await probe.devices()]
    other = Probe(api, *await _enroll(api))
    await other.report()
    r = await other.c.post(f"/endpoints/self/network/scans/{sid}", headers=other.h, json={"final": True})
    assert r.status_code == 404
    d = (await probe.devices())[0]
    await probe.admin.patch(f"/network/devices/{d['id']}", json={"watched": True})
    await other.report(checks=[{"id": d["id"], "up": False}] )
    assert (await probe.admin.get(f"/network/devices/{d['id']}")).json()["history"] == []


async def test_failed_and_abandoned_scans(probe, api):  # noqa: F811
    from app.models.asset import NetworkScan
    sid = await probe.scan(error="a scan is already running")
    assert (await probe.admin.get(f"/network/scans/{sid}")).json()["error"] == "a scan is already running"
    assert [d["online"] for d in await probe.devices()] == [True, True]  # it says nothing about the devices
    r = await probe.admin.post("/network/scans", json={"endpoint_id": probe.id, "cidr": NET})
    async with api["Session"]() as db:
        await db.execute(update(NetworkScan).where(NetworkScan.id == r.json()["id"]).values(
            created_at=datetime.now(timezone.utc) - timedelta(hours=1)))
        await db.commit()
    await probe.report()
    assert (await probe.admin.get(f"/network/scans/{r.json()['id']}")).json()["status"] == "failed"


async def test_scans_repeat_on_schedule_only(probe, api):  # noqa: F811
    from app.models.network import NetworkProbe
    await probe.report()
    assert await probe.commands() == []
    async with api["Session"]() as db:
        await db.execute(update(NetworkProbe).where(NetworkProbe.endpoint_id == probe.id).values(
            scan_queued={NET: (datetime.now(timezone.utc) - timedelta(hours=7)).isoformat()}))
        await db.commit()
    await probe.report()
    [c] = await probe.commands()
    assert c["kind"] == "net_scan"
    await probe.finish(c["params"]["scan_id"])
    await probe.admin.patch(f"/network/probes/{probe.id}", json={"scan_interval_hours": 0})
    await probe.report()
    assert await probe.commands() == []


async def test_a_watched_device_goes_down_and_comes_back(probe):
    d = (await probe.devices())[0]
    r = await probe.admin.patch(f"/network/devices/{d['id']}", json={"watched": True, "watch_port": 443, "name": "Router"})
    assert r.json()["label"] == "Router"
    [c] = await probe.report()
    assert c == {"id": d["id"], "ip": d["ip_address"], "port": 443}
    down = {"checks": [{"id": d["id"], "up": False}]}
    await probe.report(**down)
    await probe.report(**down)
    assert await probe.alerts("network-down") == []
    for _ in range(3):
        await probe.report(**down)
    [a] = await probe.alerts("network-down")
    assert a.status == "open" and a.severity == "high" and a.title == "Port 443 on Router is down" and a.hit_count == 1
    # A scan that still sees the machine does not end the outage of its service.
    await probe.scan(host(1, "a4:2b:b0:00:00:01"), host(2, "a4:2b:b0:00:00:02"))
    [still] = await probe.devices(show="down")
    assert still["id"] == d["id"] and still["online"] is False
    await probe.report(checks=[{"id": d["id"], "up": True, "latency_ms": 4}])
    [a] = await probe.alerts("network-down")
    assert a.status == "resolved" and "is back" in a.notes
    full = (await probe.admin.get(f"/network/devices/{d['id']}")).json()
    assert sum(b["failed"] for b in full["history"]) == 5 and sum(b["ok"] for b in full["history"]) == 1
    assert full["alerts"][0]["id"] == str(a.id) and full["probe_online"] is True


async def test_a_device_that_fails_again_under_investigation_is_the_same_alert(probe):
    d = (await probe.devices())[0]["id"]
    await probe.admin.patch(f"/network/devices/{d}", json={"watched": True})
    for up in (False, False, False):
        await probe.report(checks=[{"id": d, "up": up}])
    [a] = await probe.alerts("network-down")
    assert (await probe.admin.patch(f"/alerts/{a.id}", json={"status": "investigating"})).status_code == 200
    for up in (True, False, False, False):
        await probe.report(checks=[{"id": d, "up": up}])
    [a] = await probe.alerts("network-down")
    assert a.status == "investigating" and a.hit_count == 2 and "is back" in a.notes


async def test_changing_the_check_ends_its_outage(probe):
    d = (await probe.devices())[0]
    await probe.admin.patch(f"/network/devices/{d['id']}", json={"watched": True})
    for _ in range(3):
        await probe.report(checks=[{"id": d["id"], "up": False}])
    r = await probe.admin.patch(f"/network/devices/{d['id']}", json={"watched": False})
    assert r.json()["down_since"] is None and (await probe.alerts("network-down"))[0].status == "resolved"
    assert await probe.report(checks=[{"id": d["id"], "up": False}]) == []
    assert (await probe.admin.delete(f"/network/devices/{d['id']}")).status_code == 204
    assert (await probe.admin.get(f"/network/devices/{d['id']}")).status_code == 404


async def test_a_quiet_probe_raises_one_alert_and_recovers(probe, api):  # noqa: F811
    from app.models.endpoint import Endpoint
    from app.services import network_probe
    async with api["Session"]() as db:
        await network_probe.sweep(db)
        assert await probe.alerts("network-probe") == []
        await db.execute(update(Endpoint).where(Endpoint.id == probe.id).values(
            last_seen=datetime.now(timezone.utc) - timedelta(minutes=10)))
        await db.commit()
        await network_probe.sweep(db)
        await network_probe.sweep(db)
    [a] = await probe.alerts("network-probe")
    assert a.status == "open" and a.hit_count == 1
    r = await probe.admin.post("/network/tools", json={"endpoint_id": probe.id, "tool": "ping", "target": "192.168.77.1"})
    assert r.status_code == 409 and "offline" in r.json()["detail"]
    start = datetime.now(timezone.utc) - timedelta(minutes=10)
    await probe.report(internet={"up": True, "latency_ms": 12, "outages": [
        {"start": start.isoformat(), "end": (start + timedelta(minutes=9)).isoformat()}]})
    [a] = await probe.alerts("network-probe")
    assert a.status == "resolved"
    [p] = [p for p in (await probe.admin.get("/network")).json()["probes"] if p["id"] == probe.id]
    assert p["internet_up"] is True and len(p["outages"]) == 1
    assert (await probe.admin.get(f"/network/probes/{probe.id}/history")).json()[0]["ms"] == 12


async def test_a_probe_that_travels_may_go_quiet_and_is_asked_for_nothing_when_away(probe, api):  # noqa: F811
    from app.models.endpoint import Endpoint
    from app.models.network import NetworkProbe
    from app.services import network_probe
    caps = {"network": True, "roams": True}
    assert (await probe.c.post("/endpoints/self/heartbeat", headers=probe.h, json={"capabilities": caps})).status_code == 200
    async with api["Session"]() as db:
        await db.execute(update(Endpoint).where(Endpoint.id == probe.id).values(
            last_seen=datetime.now(timezone.utc) - timedelta(minutes=10)))
        await db.commit()
        await network_probe.sweep(db)
    assert await probe.alerts("network-probe") == []
    # Away, it reports no networks: nothing is scheduled, nothing can be asked for, and no device counts as down.
    before = await probe.devices()
    async with api["Session"]() as db:
        await db.execute(update(NetworkProbe).where(NetworkProbe.endpoint_id == probe.id).values(
            scan_queued={NET: (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()}))
        await db.commit()
    await probe.report(networks=())
    assert await probe.commands() == []
    r = await probe.admin.post("/network/scans", json={"endpoint_id": probe.id, "cidr": NET, "ports": []})
    assert r.status_code == 409
    assert [(d["id"], d["online"]) for d in await probe.devices()] == [(d["id"], d["online"]) for d in before]
    await probe.report()
    [c] = await probe.commands()
    assert c["kind"] == "net_scan" and c["params"]["cidr"] == NET
    await probe.finish(c["params"]["scan_id"], error="the scan was stopped: this machine is not behind the router")
    assert [(d["id"], d["online"]) for d in await probe.devices()] == [(d["id"], d["online"]) for d in before]


async def test_tools(probe):
    async def ask(**kw):
        return await probe.admin.post("/network/tools", json={"endpoint_id": probe.id, "tool": "ping",
                                                              "target": "192.168.77.1", **kw})
    for bad in ({"target": "-f x"}, {"target": "a;b"}, {"target": ""}, {"tool": "shell"}, {"tool": "port"},
                {"tool": "port", "ports": [0]}):
        assert (await ask(**bad)).status_code == 422, bad
    t = (await ask(tool="port", ports=[443, 22, 22])).json()
    [c] = await probe.commands()
    assert c["kind"] == "net_tool" and c["params"] == {"tool": "port", "target": "192.168.77.1", "ports": [22, 443]}
    await probe.c.post(f"/endpoints/self/commands/{c['id']}/result", headers=probe.h,
                       json={"ok": True, "details": {"ports": {"22": "open"}}})
    r = (await probe.admin.get(f"/network/tools/{t['id']}")).json()
    assert r["status"] == "done" and r["result"] == {"ports": {"22": "open"}}
    t = (await ask()).json()
    [c] = await probe.commands()
    await probe.c.post(f"/endpoints/self/commands/{c['id']}/result", headers=probe.h,
                       json={"ok": False, "output": "not in this agent's list\x1b[31m"})
    r = await probe.c.post(f"/endpoints/self/commands/{c['id']}/result", headers=probe.h,
                           json={"ok": False, "output": "not in this agent's list\x1b[31m", "details": None})
    assert r.status_code == 200, r.text  # agents before 1.2.0 send null
    assert (await probe.admin.get(f"/network/tools/{t['id']}")).json()["error"] == "not in this agent's list[31m"
    assert [(await ask()).status_code for _ in range(6)] == [202] * 5 + [429]
    # Other commands of the endpoint cannot be read through here.
    iso = (await probe.admin.post(f"/endpoints/{probe.id}/isolate", json={"reason": "test"})).json()
    assert (await probe.admin.get(f"/network/tools/{iso['id']}")).status_code == 404


async def test_an_isolated_probe_is_not_asked(probe):
    await probe.c.post("/endpoints/self/heartbeat", headers=probe.h, json={"isolated": True, "capabilities": {"network": True}})
    r = await probe.admin.post("/network/scans", json={"endpoint_id": probe.id, "cidr": NET})
    assert r.status_code == 409 and "isolated" in r.json()["detail"]


async def test_who_may_change_things(probe, api):  # noqa: F811
    from app.deps import create_access_token
    d = (await probe.devices())[0]["id"]
    writes = [("POST", "/network/scans", {"endpoint_id": probe.id, "cidr": NET}),
              ("POST", "/network/tools", {"endpoint_id": probe.id, "tool": "ping", "target": "192.168.77.1"}),
              ("POST", "/network/devices/known", {"ids": [d]}), ("PATCH", f"/network/devices/{d}", {"name": "x"}),
              ("PATCH", f"/network/probes/{probe.id}", {"alert_new": False}), ("DELETE", f"/network/devices/{d}", None)]
    tokens = [create_access_token("viewer-" + uuid.uuid4().hex[:6]), create_access_token("demo", scope="readonly"),
              create_access_token("agent:x", scope="agent"), probe.h["Authorization"].split()[1]]
    for token in tokens:
        for method, path, body in writes:
            r = await api["anon"].request(method, path, json=body, headers={"Authorization": f"Bearer {token}"})
            assert r.status_code == 403, (token[:8], method, path, r.status_code)
    for token in tokens[:2]:
        h = {"Authorization": f"Bearer {token}"}
        for path in ("/network", "/network/devices", f"/network/devices/{d}", "/network/scans"):
            assert (await api["anon"].get(path, headers=h)).status_code == 200
    for method, path, body in writes:
        assert (await api["anon"].request(method, path, json=body)).status_code == 401
    # People cannot report as a probe.
    assert (await probe.admin.post("/endpoints/self/network", json={})).status_code == 403


async def test_another_tenant_sees_and_reaches_nothing(mt):  # noqa: F811
    from app.models.endpoint import Endpoint
    async with mt.client(headers={"X-Tenant": mt.acme}) as admin, mt.client(token="x") as anon:
        enroll = (await admin.post("/admin/tokens", json={"scope": "enroll"})).json()["raw_token"]
        e = (await anon.post("/endpoints/enroll", headers={"Authorization": f"Bearer {enroll}"},
                             json={"hostname": f"lab-{mt.tag}", "os": "linux"})).json()
        p = Probe({"anon": anon, "admin": admin, "tag": mt.tag, "Session": mt.Session}, e["endpoint_id"],
                  {"Authorization": f"Bearer {e['token']}"})
        await p.report()
        [c] = await p.commands()
        sid = await p.finish(c["params"]["scan_id"], host(1, "a4:2b:b0:00:00:01"))
        d = (await p.devices())[0]["id"]
        await p.scan(host(2, "a4:2b:b0:00:00:02"))
        async with mt.client(f"ana-{mt.tag}") as ana, mt.client(f"gus-{mt.tag}") as gus:
            assert len((await ana.get("/network/devices")).json()["items"]) == 2
            assert any("New device" in a["title"] for a in (await ana.get("/alerts")).json()["items"])
            assert (await ana.get("/network-scanner/scans")).status_code == 403
            assert (await gus.get("/network/devices")).json()["items"] == []
            assert (await gus.get("/network")).json()["probes"] == []
            assert (await gus.get("/network/scans")).json() == []
            assert not any("New device" in a["title"] for a in (await gus.get("/alerts")).json()["items"])
            for path in (f"/network/devices/{d}", f"/network/scans/{sid}", f"/network/probes/{p.id}/history"):
                assert (await gus.get(path)).status_code == 404, path
            assert (await gus.patch(f"/network/devices/{d}", json={"name": "x"})).status_code == 404
            assert (await gus.post("/network/devices/known", json={"ids": [d]})).json() == {"marked": 0}
            for path, body in (("/network/scans", {"cidr": NET}), ("/network/tools", {"tool": "ping", "target": "192.168.77.1"})):
                assert (await gus.post(path, json={"endpoint_id": p.id, **body})).status_code == 404
    async with mt.Session() as db:
        for t in ("network_probes", "network_devices", "network_scans", "network_scan_hosts"):
            rows = (await db.execute(text(f"SELECT DISTINCT tenant_id FROM {t} WHERE tenant_id = :t"), {"t": mt.acme})).all()
            assert rows, t
        await db.execute(delete(Endpoint).where(Endpoint.tenant_id == mt.acme))
        from app.models.alert import Alert
        await db.execute(delete(Alert).where(Alert.tenant_id == mt.acme))
        await db.commit()


async def test_the_servers_own_scanner(api, monkeypatch):  # noqa: F811
    from app.config import settings
    from app.deps import create_access_token
    from app.services import network_scanner as ns
    monkeypatch.setattr(ns.network_scanner_service, "start_background_scan", lambda i: None)
    body = {"target_cidr": "10.0.0.0/30", "ports": "22"}
    assert (await api["admin"].post("/network-scanner/scans", json=body)).status_code == 409  # off by default
    monkeypatch.setattr(settings, "NETWORK_SCAN_FROM_SERVER", True)
    viewer = {"Authorization": "Bearer " + create_access_token("viewer-" + uuid.uuid4().hex[:6])}
    assert (await api["anon"].post("/network-scanner/scans", json=body, headers=viewer)).status_code == 403
    for bad in ("127.0.0.1/32", "169.254.169.254/32", "0.0.0.0/32", "8.8.8.0/30", "10.0.0.0/8", "fd00::/8", "::1/128"):
        r = await api["admin"].post("/network-scanner/scans", json={"target_cidr": bad, "ports": "22"})
        assert r.status_code == 400, bad
    assert (await api["admin"].post("/network-scanner/scans", json={**body, "ports": "1-999999999"})).status_code == 400
    assert (await api["admin"].post("/network-scanner/scans", json=body)).status_code == 202
