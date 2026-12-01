"""Traffic by device and service, and versions of device configurations."""
import os
import random
import time
import uuid
from datetime import timedelta

import pytest
from sqlalchemy import func, select, update

from app.services import network_config as nc, network_traffic as nt
from tests.test_endpoints_db import api  # noqa: F401  (fixture)
from tests.test_network_db import Probe, host, probe  # noqa: F401  (fixture)
from tests.test_tenancy_db import mt  # noqa: F401  (fixture)

db_only = pytest.mark.skipif(not os.environ.get("SIEMLESS_TEST_DATABASE_URL"), reason="SIEMLESS_TEST_DATABASE_URL not set")
SW, RT = "192.168.77.2", "192.168.77.1"


# ---------------------------------------------------------------------------
# comparing
# ---------------------------------------------------------------------------

def apply(a, b, steps):
    assert [a[i] for op, i, _ in steps if op != "+"] == a and [b[j] for op, _, j in steps if op != "-"] == b
    assert all(a[i] == b[j] for op, i, j in steps if op == "=")
    return sum(op != "=" for op, _, _ in steps)


def lcs(a, b):
    row = [0] * (len(b) + 1)
    for x in a:
        prev = 0
        for j, y in enumerate(b, 1):
            prev, row[j] = row[j], prev + 1 if x == y else max(row[j], row[j - 1])
    return row[-1]


def test_comparing_finds_the_shortest_way():
    rnd = random.Random(7)
    for _ in range(3000):
        a, b = ([rnd.choice("abc") for _ in range(rnd.randrange(9))] for _ in range(2))
        assert apply(a, b, nc.compare(a, b)) == len(a) + len(b) - 2 * lcs(a, b), (a, b)
    for _ in range(50):
        a = [str(rnd.randrange(40)) for _ in range(300)]
        b = list(a)
        for _ in range(rnd.randrange(40)):
            at = rnd.randrange(len(b))
            b[at:at + rnd.randrange(2)] = [str(rnd.randrange(40))] * rnd.randrange(3)
        assert apply(a, b, nc.compare(a, b)) == len(a) + len(b) - 2 * lcs(a, b)


def test_comparing_is_bounded():
    assert nc.compare(["a"] * 10, ["b"] * 10, limit=20) is not None and nc.compare(["a"] * 10, ["b"] * 10, limit=19) is None
    assert nc.compare(["x"], ["x"] * (nc.MAX_CHANGES + 2)) is None
    rnd = random.Random(1)
    a, b = ([rnd.choice("ab") for _ in range(nc.MAX_LINES)] for _ in range(2))
    start = time.monotonic()
    assert nc.compare(a, b) is None
    assert time.monotonic() - start < 15
    many = ["x"] * nc.MAX_LINES
    assert nc.compare(many, many) is not None and nc.compare(many + ["x"], many + ["y"]) is None
    assert nc.hunks("a\n" * 900, "b\n" * 900) is None and nc.counts("a\n" * 900, "b\n" * 901) == (901, 900)


def test_changes_say_where_they_are():
    a = "\n".join(["hostname sw"] + [f"interface {i}\n description old{i}\n mtu 1500\n no shutdown\n speed auto" for i in range(5)]) + "\n"
    b = a.replace("old3\n mtu 1500\n no shutdown\n speed auto", "old3\n mtu 1500\n no shutdown\n speed 100").replace("hostname sw", "hostname s2")
    first, second = nc.hunks(a, b)
    assert first["line"] == 1 and first["under"] is None
    assert [(x["op"], x["text"]) for x in first["lines"]][:3] == [("-", "hostname sw"), ("+", "hostname s2"), ("=", "interface 0")]
    assert second["under"] == "interface 3" and [(x["op"], x["text"]) for x in second["lines"] if x["op"] != "="] == [("-", " speed auto"), ("+", " speed 100")]
    assert second["line"] == 18 and len(second["lines"]) == 8
    near = nc.hunks(a, a.replace("old1", "new1").replace("old2", "new2"))
    assert len(near) == 1 and sum(x["op"] == "+" for x in near[0]["lines"]) == 2
    assert nc.hunks(a, a) == [] and nc.hunks("", "x\n")[0]["lines"] == [{"op": "+", "text": "x"}]
    assert nc.counts(a, b) == (2, 2)


def test_names_of_services():
    assert [nt.app_name(*x) for x in ((6, 443), (17, 443), (6, 22), (17, 51820), (6, 47123), (17, 9), (1, 0), (200, 0), (0, 0))] == [
        "Web (TLS)", "Web (QUIC)", "SSH", "VPN (WireGuard)", "TCP 47123", "UDP 9", "Ping (ICMP)", "IP protocol 200", nt.REST]


# ---------------------------------------------------------------------------
# traffic
# ---------------------------------------------------------------------------

def row(n, port=443, i=1000, o=100, proto=6, **kw):
    return {"device": f"192.168.77.{n}", "proto": proto, "port": port, "in": i, "out": o, **kw}


async def count(p, *rows, exporter=RT, rid=None, age=0, seconds=300, peers=False, ok=200, **kw):
    r = await p.c.post("/endpoints/self/network/traffic", headers=p.h, json={
        "id": rid or uuid.uuid4().hex, "age_s": age, "seconds": seconds, "peers": peers, "exporters": [
            {"exporter": exporter, "format": "NetFlow 9", "in": sum(r["in"] for r in rows), "out": sum(r["out"] for r in rows),
             "rows": list(rows), **kw}]})
    assert r.status_code == ok, r.text


async def seen(p, **kw):
    r = await p.admin.get(f"/network/probes/{p.id}/traffic", params=kw)
    assert r.status_code == 200, r.text
    return r.json()


@db_only
async def test_traffic_by_device_and_service(probe):  # noqa: F811
    assert (await seen(probe))["exporters"] == []
    await count(probe, row(1, i=5000), row(2, 22, 50, 70), row(9, 53, 10, 10, 17), row(1, 0, 7, 7, 0), internal=11, v6=12, other=13, sampled=True)
    await count(probe, row(1, i=1000, proto=17), row(2, 80, 1, 1), row(2, 8080, 2, 2))
    v = await seen(probe, hours=1)
    assert v["exporter"] == RT and v["total"] == {"in": 6070, "out": 290, "internal": 11, "v6": 12, "other": 13}, v["total"]
    assert [(d["ip"], d["in"], d["out"], bool(d["id"])) for d in v["devices"]] == [
        ("192.168.77.1", 6007, 207, True), (SW, 53, 73, True), ("192.168.77.9", 10, 10, False)]
    assert [(a["name"], a["in"]) for a in v["apps"]][:2] == [("Web (TLS)", 5000), ("Web (QUIC)", 1000)]
    assert v["apps"][-1]["name"] == nt.REST and v["apps"][-1]["in"] == 7 and v["apps"][0]["ports"] == ["TCP 443"]
    assert sum(a["in"] for a in v["apps"]) == sum(d["in"] for d in v["devices"])
    assert sum(s["in"] for s in v["series"]) == v["total"]["in"] and v["step_s"] == 300
    [x] = v["exporters"]
    assert x["sampled"] is False and x["format"] == "NetFlow 9" and x["silent"] is False and x["peers"] is False  # as of the last report
    one = await seen(probe, device=SW, hours=1)
    assert one["total"]["in"] == 53 and one["device"]["id"] and one["devices"] == [] and {a["name"] for a in one["apps"]} >= {"SSH", "Web"}
    assert sum(s["out"] for s in one["series"]) == 73
    assert (await seen(probe, hours=168))["step_s"] == 12600
    [p] = (await probe.admin.get("/network")).json()["probes"][:1]
    assert p["flows"] is False and p["configs"] is False


@db_only
async def test_a_report_sent_twice_counts_once(probe):  # noqa: F811
    rid = uuid.uuid4().hex
    for _ in range(3):
        await count(probe, row(1), rid=rid)
    await count(probe, row(1), rid=rid, exporter=SW)
    v = await seen(probe)
    assert v["total"]["in"] == 1000 and len(v["exporters"]) == 2
    from app.models.network import NetworkFlow, NetworkTraffic
    for age in (1800, 1800):  # two reports for the same five minutes add up
        await count(probe, row(2, 22), age=age)
    async with probe.api["Session"]() as db:
        for t in (NetworkFlow, NetworkTraffic):
            got = (await db.execute(select(t.bytes_in).where(t.endpoint_id == probe.id, t.exporter == RT,
                                                             t.bucket < nt.now_utc() - timedelta(minutes=25)))).scalars().all()
            assert got == [2000], t


@db_only
async def test_exporters_are_not_added_together(probe):  # noqa: F811
    await count(probe, row(1))
    await count(probe, row(1, i=9000), exporter=SW)
    assert (await seen(probe))["total"]["in"] == 9000 and (await seen(probe))["exporter"] == SW  # the one that sees most comes first
    assert (await seen(probe, exporter=RT))["total"]["in"] == 1000
    assert (await seen(probe, exporter="192.168.77.99"))["exporter"] == SW


@db_only
async def test_late_reports_land_where_they_belong(probe):  # noqa: F811
    await count(probe, row(1), age=3600)
    await count(probe, row(1), age=7 * 86400 - 1)  # cannot be put into the far past
    from app.models.network import NetworkTraffic
    async with probe.api["Session"]() as db:
        buckets = (await db.execute(select(NetworkTraffic.bucket).where(NetworkTraffic.endpoint_id == probe.id))).scalars().all()
    now = nt.now_utc()
    assert [round((now - b).total_seconds() / 3600) for b in sorted(buckets)] == [3, 1]


@db_only
async def test_whom_devices_talk_to_is_only_kept_if_the_agent_says_so(probe):  # noqa: F811
    await count(probe, row(1, peer="93.184.216.34"))
    from app.models.network import NetworkFlow
    async with probe.api["Session"]() as db:
        assert (await db.execute(select(NetworkFlow.peer_ip).where(NetworkFlow.endpoint_id == probe.id))).scalars().all() == [""]
    await count(probe, row(1, peer="93.184.216.34"), row(1, peer=SW), peers=True)
    v = await seen(probe)
    assert {p["ip"] for p in v["peers"]} == {"93.184.216.34", SW} and v["exporters"][0]["peers"] is True
    await count(probe, row(1, peer="93.184.216.34"))  # switched off again: what there is is not shown any more
    assert (await seen(probe))["peers"] == []


@db_only
async def test_only_what_is_in_the_networks_counts(probe):  # noqa: F811
    await count(probe, row(1), exporter="10.0.0.1")
    await count(probe, row(1), exporter="8.8.8.8")
    assert (await seen(probe))["exporters"] == []
    await count(probe, {**row(1), "device": "8.8.8.8"}, {**row(1), "device": "192.168.78.1"}, row(1))
    assert [d["ip"] for d in (await seen(probe))["devices"]] == ["192.168.77.1"]
    for bad in ({"in": -1}, {"in": 2**50 + 1}, {"format": "<b>"}, {"rows": [row(1)] * 1001}, {"rows": [row(1, 70000)]},
                {"rows": [{**row(1), "device": "::1"}]}, {"rows": [row(1, peer="x")]}):
        await count(probe, row(1), ok=422, **bad)
    for bad in ({"rid": "x"}, {"seconds": 0}, {"seconds": 3601}, {"age": -1}):
        await count(probe, row(1), ok=422, **bad)
    assert (await probe.admin.get(f"/network/probes/{probe.id}/traffic", params={"hours": "9"})).status_code == 422
    assert (await probe.admin.get(f"/network/probes/{probe.id}/traffic", params={"device": "x"})).status_code == 422


@db_only
async def test_the_number_of_exporters_is_bounded(probe):  # noqa: F811
    for n in range(1, 12):
        await count(probe, row(1), exporter=f"192.168.77.{n}")
    assert len((await seen(probe))["exporters"]) == nt.MAX_EXPORTERS
    from app.models.network import NetworkExporter as E
    async with probe.api["Session"]() as db:
        await db.execute(update(E).where(E.endpoint_id == probe.id, E.ip_address == RT).values(reported_at=nt.now_utc() - timedelta(days=8)))
        await db.commit()
    await count(probe, row(1), exporter="192.168.77.50")
    ips = {e["ip"] for e in (await seen(probe))["exporters"]}
    assert "192.168.77.50" in ips and RT not in ips and len(ips) == nt.MAX_EXPORTERS


@db_only
async def test_many_services_are_folded_and_nothing_is_lost(probe):  # noqa: F811
    for start in (10000, 20000):
        await count(probe, *[row(1, start + i, 1000 + i, 0) for i in range(400)])
    v = await seen(probe)
    assert len(v["apps"]) == nt.TOP + 1 and v["apps"][-1]["name"] == nt.REST
    assert sum(a["in"] for a in v["apps"]) == v["total"]["in"] == v["devices"][0]["in"]
    many = [row(n, i=n) for n in range(1, 200)]
    await count(probe, *many)
    assert len((await seen(probe))["devices"]) == nt.TOP


@db_only
async def test_traffic_is_forgotten_after_a_week_and_silence_shows(probe):  # noqa: F811
    from app.models.network import NetworkExporter, NetworkFlow, NetworkTraffic
    await count(probe, row(1))
    async with probe.api["Session"]() as db:
        await nt.clean(db)
        await db.commit()
    assert (await seen(probe))["total"]["in"] == 1000
    async with probe.api["Session"]() as db:
        for t in (NetworkTraffic, NetworkFlow):
            await db.execute(update(t).where(t.endpoint_id == probe.id).values(bucket=nt.now_utc() - timedelta(days=7, minutes=1)))
        await db.execute(update(NetworkExporter).values(reported_at=nt.now_utc() - timedelta(minutes=21)))
        await nt.clean(db)
        await db.commit()
        for t in (NetworkTraffic, NetworkFlow):
            assert (await db.execute(select(func.count()).select_from(t).where(t.endpoint_id == probe.id))).scalar() == 0
    v = await seen(probe, hours=168)
    assert v["total"]["in"] == 0 and v["exporters"][0]["silent"] is True


# ---------------------------------------------------------------------------
# configurations
# ---------------------------------------------------------------------------

async def send(p, text=None, ip=SW, error=None, kind="ios", ok=200):
    await p.beat()
    r = await p.c.post("/endpoints/self/network/config", headers=p.h, json={"ip": ip, "type": kind, "text": text, "error": error})
    assert r.status_code == ok, r.text


async def dev(p, ip=SW):
    [d] = [d for d in await p.devices() if d["ip_address"] == ip]
    return d["id"]


async def config(p, ip=SW):
    return (await p.admin.get(f"/network/devices/{await dev(p, ip)}")).json()["config"]


async def alerts(p, kind):
    i = await dev(p)
    from app.models.alert import Alert
    async with p.api["Session"]() as db:
        return (await db.execute(select(Alert).where(Alert.dedup_key.like(f"network-{kind}:{i}%")).order_by(Alert.created_at))).scalars().all()


A = "hostname sw\ninterface 1\n description a\nend\n"
B = A.replace("description a", "description SECRETPLACE\n shutdown")


@db_only
async def test_a_change_is_noticed_and_shown(probe):  # noqa: F811
    assert await config(probe) is None
    await send(probe, A)
    await send(probe, A.replace("\n", "\r\n"))
    c = await config(probe)
    assert c["type"] == "ios" and c["error"] is None and not c["failing"] and not c["stale"] and len(c["versions"]) == 1
    assert c["versions"][0]["added"] is None and await alerts(probe, "config") == []
    await send(probe, B)
    c = await config(probe)
    assert [(v["added"], v["removed"]) for v in c["versions"]] == [(2, 1), (None, None)]
    [a] = await alerts(probe, "config")
    assert a.severity == "medium" and "2 added and 1 removed" in a.description and "SECRETPLACE" not in a.title + a.description
    i = await dev(probe)
    d = (await probe.admin.get(f"/network/devices/{i}")).json()
    assert [x["title"] for x in d["alerts"] if "configuration changed" in x["title"]] and "SECRETPLACE" not in str(d)
    new, old = (v["id"] for v in c["versions"])
    r = (await probe.admin.get(f"/network/devices/{i}/configs/{new}")).json()
    assert r["text"] == B and r["against"]["id"] == old and r["lines"] == 5
    assert [(x["op"], x["text"]) for x in r["changes"][0]["lines"] if x["op"] != "="] == [("-", " description a"), ("+", " description SECRETPLACE"), ("+", " shutdown")]
    r = (await probe.admin.get(f"/network/devices/{i}/configs/{old}")).json()
    assert r["against"] is None and r["changes"] is None and r["too_different"] is False
    r = (await probe.admin.get(f"/network/devices/{i}/configs/{old}", params={"against": new})).json()
    assert sum(x["op"] == "-" for h in r["changes"] for x in h["lines"]) == 2
    for bad in (str(uuid.uuid4()), "x"):
        assert (await probe.admin.get(f"/network/devices/{i}/configs/{bad}")).status_code == 404
        assert (await probe.admin.get(f"/network/devices/{i}/configs/{new}", params={"against": bad})).status_code == 404
    other = await dev(probe, RT)
    assert (await probe.admin.get(f"/network/devices/{other}/configs/{new}")).status_code == 404
    await send(probe, A, ip=RT)
    theirs = (await config(probe, RT))["versions"][0]["id"]
    assert (await probe.admin.get(f"/network/devices/{i}/configs/{new}", params={"against": theirs})).status_code == 404
    await send(probe, A)  # back again is a change too
    assert len(await alerts(probe, "config")) == 2


@db_only
async def test_reordered_lines_are_a_change(probe):  # noqa: F811
    await send(probe, "a\n" * 600 + "b\n" * 600)
    await send(probe, "b\n" * 600 + "a\n" * 600)
    [a] = await alerts(probe, "config")
    assert "reordered" in a.description
    v = (await config(probe))["versions"][0]
    r = (await probe.admin.get(f"/network/devices/{await dev(probe)}/configs/{v['id']}")).json()
    assert r["too_different"] is True and r["changes"] is None and r["text"].startswith("b")


@db_only
async def test_failing_backups_alert_once_and_recover(probe):  # noqa: F811
    for _ in range(5):
        await send(probe, error="the device refuses this user or key")  # never worked: no alert, it is being set up
    assert await alerts(probe, "backup") == [] and (await config(probe))["failing"] and (await config(probe))["ok_at"] is None
    await send(probe, A)
    for n in range(1, 5):
        await send(probe, error="the device did not answer")
        assert len(await alerts(probe, "backup")) == (n >= nc.FAILED_AFTER), n
    [a] = await alerts(probe, "backup")
    assert a.hit_count == 1 and "did not answer" in a.description
    c = await config(probe)
    assert c["error"] == "the device did not answer" and c["failing"] and len(c["versions"]) == 1
    await send(probe, A)
    [a] = await alerts(probe, "backup")
    assert a.status == "resolved" and not (await config(probe))["failing"] and await alerts(probe, "config") == []
    for text in ("", " \n "):
        await send(probe, text)
    assert (await config(probe))["error"] == "The device sent nothing."


@db_only
async def test_a_device_that_is_down_does_not_alert_twice(probe):  # noqa: F811
    from app.models.network import NetworkDevice as D
    await send(probe, A)
    i = await dev(probe)

    async def down(at):
        async with probe.api["Session"]() as db:
            await db.execute(update(D).where(D.id == i).values(down_since=at))
            await db.commit()
    await down(nc.now_utc())
    for _ in range(4):
        await send(probe, error="the device did not answer")
    assert await alerts(probe, "backup") == []
    await down(None)
    await send(probe, error="the device did not answer")  # it is back, and backing it up still fails
    assert len(await alerts(probe, "backup")) == 1


@db_only
async def test_another_type_starts_over(probe):  # noqa: F811
    await send(probe, A)
    await send(probe, B, kind="eos")
    c = await config(probe)
    assert c["type"] == "eos" and len(c["versions"]) == 1 and await alerts(probe, "config") == []


@db_only
async def test_texts_are_cleaned_and_bounded(probe):  # noqa: F811
    await send(probe, "a\x00b‮\tc  \nd\x1b[31m\n\n")
    v = (await config(probe))["versions"][0]["id"]
    assert (await probe.admin.get(f"/network/devices/{await dev(probe)}/configs/{v}")).json()["text"] == "ab\tc\nd[31m\n"
    await send(probe, "x" * (512 * 1024 + 1), ok=422)
    await send(probe, "x", kind="bash", ok=422)
    for ip in ("8.8.8.8", "127.0.0.1", "169.254.1.1", "::1", "x"):
        await send(probe, "x", ip=ip, ok=422)
    await send(probe, error="<b>\x00‮x" + "y" * 400)
    e = (await config(probe))["error"]
    assert len(e) <= 300 and "‮" not in e


@db_only
async def test_old_versions_go(probe, monkeypatch):  # noqa: F811
    monkeypatch.setattr(nc, "KEEP", 3)
    for n in range(5):
        await send(probe, f"x {n}\n")
    c = await config(probe)
    i = await dev(probe)
    assert len(c["versions"]) == 3
    texts = [(await probe.admin.get(f"/network/devices/{i}/configs/{v['id']}")).json()["text"] for v in c["versions"]]
    assert texts == ["x 4\n", "x 3\n", "x 2\n"]
    from app.models.network import NetworkConfig
    async with probe.api["Session"]() as db:
        assert (await db.execute(select(func.count()).select_from(NetworkConfig).where(NetworkConfig.device_id == i))).scalar() == 3


@db_only
async def test_stale_backups_show(probe):  # noqa: F811
    from app.models.network import NetworkBackup as B_
    await send(probe, A)
    async with probe.api["Session"]() as db:
        await db.execute(update(B_).where(B_.endpoint_id == probe.id).values(ok_at=nc.now_utc() - timedelta(hours=3, minutes=1)))
        await db.commit()
    assert (await config(probe))["stale"]


@db_only
async def test_back_up_now(probe):  # noqa: F811
    from app.models.endpoint import EndpointCommand as C
    i = await dev(probe)
    url = f"/network/devices/{i}/configs"
    assert (await probe.admin.post(url)).status_code == 409  # the agent does not back it up
    await send(probe, A)
    for _ in range(2):  # asking twice does not make it happen twice
        assert (await probe.admin.post(url)).status_code == 202
    [c] = [c for c in await probe.commands() if c["kind"] == "net_config"]
    assert c["params"] == {"target": SW} and (await config(probe))["waiting"]
    await send(probe, B)
    assert not (await config(probe))["waiting"]
    assert (await probe.admin.post(url)).status_code == 202
    [c] = [c for c in await probe.commands() if c["kind"] == "net_config"]
    r = await probe.c.post(f"/endpoints/self/commands/{c['id']}/result", headers=probe.h, json={"ok": False, "output": "this agent is busy"})
    assert r.status_code == 200 and not (await config(probe))["waiting"]
    assert (await probe.admin.post(url)).status_code == 202
    async with probe.api["Session"]() as db:
        await db.execute(update(C).where(C.endpoint_id == probe.id, C.kind == "net_config").values(created_at=nc.now_utc() - timedelta(minutes=4)))
        await db.commit()
    assert not (await config(probe))["waiting"]  # no answer


@db_only
async def test_backing_up_needs_an_agent_that_is_there(probe):  # noqa: F811
    from app.models.endpoint import Endpoint
    await send(probe, A)
    i = await dev(probe)
    async with probe.api["Session"]() as db:
        await db.execute(update(Endpoint).where(Endpoint.id == probe.id).values(last_seen=nc.now_utc() - timedelta(hours=1)))
        await db.commit()
    assert (await probe.admin.post(f"/network/devices/{i}/configs")).status_code == 409
    assert (await probe.admin.post(f"/network/devices/{uuid.uuid4()}/configs")).status_code == 404


@db_only
async def test_who_may_do_what(probe, api):  # noqa: F811
    from app.deps import create_access_token
    await count(probe, row(1))
    await send(probe, A)
    i, v = await dev(probe), (await config(probe))["versions"][0]["id"]
    viewer, demo, robot, agent = (create_access_token("viewer-" + api["tag"]), create_access_token("demo", scope="readonly"),
                                  create_access_token("agent:x", scope="agent"), probe.h["Authorization"].split()[1])
    ask = lambda m, path, token=None: api["anon"].request(  # noqa: E731
        m, path, headers={"Authorization": f"Bearer {token}"} if token else {})
    for method, path in (("get", f"/network/devices/{i}/configs/{v}"), ("post", f"/network/devices/{i}/configs")):
        assert (await ask(method, path)).status_code == 401, path
        for token in (viewer, demo, robot, agent):
            r = await ask(method, path, token)
            assert r.status_code == 403 and "hostname" not in r.text, (path, r.status_code)
    path = f"/network/probes/{probe.id}/traffic"
    assert (await ask("get", path)).status_code == 401 and (await ask("get", path, agent)).status_code == 403
    assert (await ask("get", path, demo)).status_code == 200
    assert "hostname sw" not in (await ask("get", f"/network/devices/{i}", demo)).text
    for path, body in (("traffic", {"id": "0" * 32, "seconds": 300}), ("config", {"ip": SW, "type": "ios", "text": "x"})):
        path = f"/endpoints/self/network/{path}"
        assert (await api["anon"].post(path, json=body)).status_code == 401
        for token in (viewer, robot, demo):
            assert (await api["anon"].post(path, json=body, headers={"Authorization": f"Bearer {token}"})).status_code == 403
        assert (await probe.admin.post(path, json=body)).status_code == 403  # people cannot report as a probe


@db_only
async def test_forgetting_a_device_takes_everything_along(probe):  # noqa: F811
    from app.models.network import NetworkBackup, NetworkConfig
    await send(probe, A)
    await send(probe, B)
    i = await dev(probe)
    before = await alerts(probe, "config")
    assert (await probe.admin.delete(f"/network/devices/{i}")).status_code == 204
    from app.models.alert import Alert
    async with probe.api["Session"]() as db:
        for m in (NetworkBackup, NetworkConfig):
            assert (await db.execute(select(m).where(m.device_id == i))).first() is None
        assert (await db.get(Alert, before[0].id)).status == "resolved"


@db_only
async def test_another_tenant_sees_and_reaches_nothing(mt):  # noqa: F811
    from sqlalchemy import delete, text

    from app.models.alert import Alert
    from app.models.endpoint import Endpoint
    async with mt.client(headers={"X-Tenant": mt.acme}) as admin, mt.client(token="x") as anon:
        enroll = (await admin.post("/admin/tokens", json={"scope": "enroll"})).json()["raw_token"]
        e = (await anon.post("/endpoints/enroll", headers={"Authorization": f"Bearer {enroll}"},
                             json={"hostname": f"lab-{mt.tag}", "os": "linux"})).json()
        p = Probe({"anon": anon, "admin": admin, "tag": mt.tag, "Session": mt.Session}, e["endpoint_id"],
                  {"Authorization": f"Bearer {e['token']}"})
        await p.report()
        await count(p, row(1))
        await send(p, A)
        await send(p, B)
        d, v = await dev(p), (await config(p))["versions"][0]["id"]
        async with mt.client(f"ana-{mt.tag}") as ana, mt.client(f"gus-{mt.tag}") as gus:
            assert (await ana.get(f"/network/devices/{d}/configs/{v}")).json()["text"] == B
            assert (await ana.get(f"/network/probes/{p.id}/traffic")).json()["total"]["in"] == 1000
            for method, path in (("get", f"/network/devices/{d}/configs/{v}"), ("post", f"/network/devices/{d}/configs"),
                                 ("get", f"/network/probes/{p.id}/traffic")):
                assert (await gus.request(method, path)).status_code == 404, path
    async with mt.Session() as db:
        for t, column, key in (("network_exporters", "endpoint_id", p.id), ("network_traffic", "endpoint_id", p.id),
                               ("network_flows", "endpoint_id", p.id), ("network_backups", "device_id", d), ("network_configs", "device_id", d)):
            assert (await db.execute(text(f"SELECT DISTINCT tenant_id FROM {t} WHERE {column} = :k"), {"k": key})).all() == [(mt.acme,)], t
            rls = (await db.execute(text("SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = :t"), {"t": t})).one()
            assert tuple(rls) == (True, True), t
        await db.execute(delete(Endpoint).where(Endpoint.tenant_id == mt.acme))
        await db.execute(delete(Alert).where(Alert.tenant_id == mt.acme))
        await db.commit()
