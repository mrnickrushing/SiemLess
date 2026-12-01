"""Health of computers with an agent, and cloud apps."""
import os
import re
import uuid
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import delete, func, select, text, update

from app.models.alert import Alert
from app.models.computer import CloudApp, CloudAppUse, Computer, ComputerMetric
from app.models.endpoint import Endpoint
from app.services import cloud_apps as ca, computers as pc
from tests.test_endpoints_db import _enroll, api  # noqa: F401  (fixture)
from tests.test_network_db import Probe, host, probe  # noqa: F401  (fixture)
from tests.test_tenancy_db import mt  # noqa: F401  (fixture)

db_only = pytest.mark.skipif(not os.environ.get("SIEMLESS_TEST_DATABASE_URL"), reason="SIEMLESS_TEST_DATABASE_URL not set")
GB = 10 ** 9


def disk(percent, total=1000, name="/"):
    return {"name": name, "used": int(total * GB * percent / 100), "total": total * GB}


# ---------------------------------------------------------------------------
# without a database
# ---------------------------------------------------------------------------

def test_a_large_disk_has_space_at_ninety_percent():
    assert not pc.is_full(disk(94), False) and pc.is_full(disk(95), False)        # 50 GB left
    assert not pc.is_full(disk(89, 50), False) and pc.is_full(disk(91, 50), False)  # 4.5 GB left
    assert not pc.is_full(disk(90, 100), False)                                    # 10 GB left
    # Once it is full, it takes more than the limit to end that.
    assert pc.is_full(disk(93), True) and not pc.is_full(disk(92), True)
    assert pc.is_full(disk(89, 50), True) and not pc.is_full(disk(87, 50), True) and not pc.is_full(disk(88, 100), True)
    assert not pc.is_full({"name": "x", "used": 0, "total": 0}, False) and pc.percent(5, 1) == 100 and pc.percent(1, 0) == 0


def test_the_catalog_is_the_one_of_the_agent():
    agent = Path(__file__).parents[2] / "agent/internal/cloudapps/catalog.json"
    assert agent.read_bytes() == (Path(ca.__file__).parent.parent / "data/cloud_apps.json").read_bytes()
    assert {a["kind"] for a in ca.CATALOG.values()} == set(ca.KINDS) >= set(ca.SENSITIVE)
    assert all(re.fullmatch(r"[a-z0-9]{1,30}", i) and a["name"] for i, a in ca.CATALOG.items())


def test_installed_software():
    for name, app in {"Slack": "slack", "slack-desktop": "slack", "Zoom (64-bit)": "zoom", "zoom": "zoom", "TeamViewer": "teamviewer",
                      "Microsoft Teams classic": "teams", "signal-desktop": "signal", "Zoomify": None, "slackware-base": None,
                      "parsec-service": None, "Boxes": None, "libzoom": None, "": None, "cursor-theme": None, "Duo": "duo", "duokan": None}.items():
        assert ca.installed(name) == app, name


# ---------------------------------------------------------------------------
# computers
# ---------------------------------------------------------------------------

class Box(Probe):
    caps = {"computer": True, "apps": True}

    async def beat(self):
        assert (await self.c.post("/endpoints/self/heartbeat", headers=self.h, json={"capabilities": self.caps})).status_code == 200

    async def say(self, ok=200, **kw):
        body = {"always_on": True, "os": "Debian GNU/Linux 13", "uptime": 90000, "cores": 4, "cpu": 12.5, "mem_used": 3 * GB, "mem_total": 8 * GB,
                "disks": [disk(40)], "in_bps": 1000.0, "out_bps": 500.0, "way": {"gateway_ms": 1.5, "internet_ms": 12.0}, **kw}
        r = await self.c.post("/endpoints/self/computer", headers=self.h, json=body)
        assert r.status_code == ok, r.text

    async def seen(self, **kw):
        r = await self.admin.get(f"/network/computers/{self.id}", params=kw)
        assert r.status_code == 200, r.text
        return r.json()

    async def found(self, kind):
        async with self.api["Session"]() as db:
            return (await db.execute(select(Alert).where(Alert.dedup_key.like(f"{kind}%:{self.id}%")).order_by(Alert.created_at))).scalars().all()

    async def uses(self, *uses, ok=200):
        r = await self.c.post("/endpoints/self/apps", headers=self.h, json={"uses": [{"device": d, "app": a} if d else {"app": a} for d, a in uses]})
        assert r.status_code == ok, r.text

    async def apps(self):
        return {a["id"]: a for a in (await self.admin.get("/network/apps")).json()["apps"]}

    async def app_alerts(self, app):
        async with self.api["Session"]() as db:
            return (await db.execute(select(Alert).where(Alert.dedup_key.in_([f"cloud-app-new:{app}", f"cloud-app:{app}"]))
                                     .order_by(Alert.created_at))).scalars().all()

    async def decide(self, app, state, ok=200):
        assert (await self.admin.patch(f"/network/apps/{app}", json={"state": state})).status_code == ok

    async def sql(self, *statements):
        async with self.api["Session"]() as db:
            for s in statements:
                await db.execute(s)
            await db.commit()


async def wipe(Session):
    async with Session() as db:
        await db.execute(delete(Alert).where(Alert.dedup_key.like("computer-%") | Alert.dedup_key.like("cloud-app%")))
        for m in (CloudApp, CloudAppUse):
            await db.execute(delete(m).where(m.tenant_id == "default"))
        await db.commit()


@pytest.fixture
async def box(api):  # noqa: F811
    await wipe(api["Session"])
    b = Box(api, *await _enroll(api))
    await b.beat()
    yield b
    await wipe(api["Session"])


@db_only
async def test_a_report_is_shown(box):
    await box.say(swap_used=1, swap_total=2, services=[{"name": "nginx", "state": "running"}], processes=[{"name": "python3", "cpu": 5.5, "mem": GB}],
                  wifi={"name": "Home", "signal": 76, "rate": 866.7}, mbps=93.5, disks=[disk(40), disk(10, name="/data")])
    d = await box.seen()
    assert (d["cpu"], d["mem"], d["disk"], d["cores"], d["os"], d["uptime_s"]) == (12.5, 37.5, 40.0, 4, "Debian GNU/Linux 13", 90000)
    assert d["wifi"] == {"name": "Home", "signal": 76, "rate": 866.7} and (d["gateway_ms"], d["internet_ms"], d["mbps"]) == (1.5, 12.0, 93.5)
    assert d["services"] == [{"name": "nginx", "state": "running"}] and d["processes"] == [{"name": "python3", "cpu": 5.5, "mem": GB}]
    assert [x["percent"] for x in d["disks"]] == [40.0, 10.0] and not d["problems"] and not d["stale"] and d["mbps_at"]
    assert len(d["series"]) == 1 and d["series"][0] | {"at": 0} == {"at": 0, "cpu": 12.5, "mem": 37.5, "signal": 76, "in_bps": 1000.0, "out_bps": 500.0,
                                                                    "gateway_ms": 1.5, "internet_ms": 12.0, "mbps": 93.5}
    [x] = [x for x in (await box.admin.get("/network/computers")).json() if x["id"] == box.id]
    assert x["hostname"].startswith("lab-") and x["always_on"] and "processes" not in x
    assert (await box.admin.get("/network")).json()["computers"] >= 1
    # A cable: no Wi-Fi any more. The speed is kept until it is measured again, and the history keeps what it had.
    await box.say(cpu=None, way=None)
    d = await box.seen()
    assert d["wifi"] is None and d["cpu"] is None and d["gateway_ms"] is None and d["mbps"] == 93.5 and d["series"][0]["mbps"] == 93.5
    await box.sql(update(Computer).where(Computer.endpoint_id == box.id).values(reported_at=func.now() - timedelta(minutes=11)))
    assert (await box.seen())["stale"]
    assert (await box.admin.get("/network/computers/nope")).status_code == 404
    assert (await box.admin.get(f"/network/computers/{box.id}?hours=2")).status_code == 422


@db_only
async def test_history_is_averaged_in_whole_steps(box):
    await box.say()
    now = pc.now_utc()
    day = now - timedelta(days=2)
    base = day - timedelta(seconds=int(day.timestamp()) % 6300)
    await box.sql(*(update(ComputerMetric).where(ComputerMetric.endpoint_id == box.id).values(cpu=1),),
                  *(ComputerMetric.__table__.insert().values(endpoint_id=box.id, tenant_id="default", bucket=base + timedelta(minutes=5 * i), cpu=v)
                    for i, v in enumerate((10, 20, None, 60))))
    s = (await box.seen(hours=168))["series"]
    assert [r["cpu"] for r in s] == [30.0, 1.0] and s[0]["mem"] is None and s[0]["at"] == base.replace(microsecond=0).isoformat()
    assert len((await box.seen(hours=24))["series"]) == 1


@db_only
async def test_what_a_machine_says_is_bounded(box):
    ok = {"name": "x", "state": "running"}
    for bad in ({"cpu": 101}, {"cpu": -1}, {"uptime": -1}, {"mem_used": -1}, {"mem_total": 2**61}, {"disks": [disk(1)] * 17}, {"services": [ok] * 21},
                {"services": [{"name": "x", "state": "<b>"}]}, {"processes": [{"name": "x", "cpu": 1, "mem": 1}] * 11}, {"wifi": {"signal": 101}},
                {"mbps": -1}, {"in_bps": -1}, {"out_bps": 1e16}, {"way": {"gateway_ms": -1}}, {"os": "x" * 201}):
        await box.say(ok=422, **bad)
    for raw in ('{"cpu": NaN}', '{"in_bps": Infinity}', '{"wifi": {"signal": 1, "rate": NaN}}', '{"way": {"gateway_ms": NaN}}', '{"processes": [{"name": "x", "cpu": NaN, "mem": 1}]}'):
        assert (await box.c.post("/endpoints/self/computer", headers=box.h | {"Content-Type": "application/json"}, content=raw)).status_code == 422, raw
    await box.say(os="Debian\n\x1b[31m13", disks=[disk(1, name="/a\x00\nb"), disk(1, name="\n")], services=[{"name": "a\x07b", "state": "running"}],
                  wifi={"name": "\x1bHome", "signal": 50}, processes=[{"name": "p\nq", "cpu": 1, "mem": 1}, {"name": "\x00", "cpu": 1, "mem": 1}])
    d = await box.seen()
    assert d["os"] == "Debian[31m13" and [x["name"] for x in d["disks"]] == ["/ab"] and d["services"][0]["name"] == "ab"
    assert d["wifi"]["name"] == "Home" and [p["name"] for p in d["processes"]] == ["pq"]


@db_only
async def test_a_full_disk(box):
    await box.say(disks=[disk(96), disk(50, name="/data")])
    await box.say(disks=[disk(97), disk(50, name="/data")])
    [a] = await box.found("computer-disk")
    assert a.severity == "medium" and "/ is almost full" in a.title and "96% full, with 40.0 GB left" in a.description and a.hit_count == 1
    d = await box.seen()
    assert d["problems"] == ["/ is almost full"] and [x["full"] for x in d["disks"]] == [True, False]
    await box.say(disks=[disk(94), disk(99, name="/data")])
    assert [(a.severity, a.status) for a in await box.found("computer-disk")] == [("medium", "open"), ("high", "open")]
    await box.say(disks=[disk(90)])
    assert [a.status for a in await box.found("computer-disk")] == ["resolved", "resolved"] and not (await box.seen())["problems"]
    await box.say(disks=[disk(96)])
    assert len(await box.found("computer-disk")) == 3


@db_only
async def test_services(box):
    s = lambda **k: [{"name": n, "state": v} for n, v in k.items()]  # noqa: E731
    for _ in range(2):
        await box.say(services=s(nginx="stopped", db="running", old="missing"))
    assert not await box.found("computer-service")
    await box.say(services=s(nginx="unknown", db="unknown", old="missing"))  # says nothing
    assert [a.title.split(": ")[1] for a in await box.found("computer-service")] == ["old is not running"]
    await box.say(services=s(nginx="changing", db="running", old="missing"))
    await box.say(services=s(nginx="stopped", db="stopped", old="missing"))
    one, two = await box.found("computer-service")
    assert one.severity == "high" and "no service called old" in one.description and "does not come up" in two.description
    assert sorted((await box.seen())["problems"]) == ["nginx is not running", "old is not running"]
    await box.say(services=s(nginx="running", db="running"))
    one, two = await box.found("computer-service")
    assert one.status == two.status == "resolved" and "no longer names old" in one.notes and "running again" in two.notes
    for _ in range(3):  # coming back in between starts over
        await box.say(services=s(nginx="stopped"))
        await box.say(services=s(nginx="running"))
    assert len(await box.found("computer-service")) == 2


@db_only
async def test_load(box):
    assert (pc.HIGH_AFTER, pc.STOPPED_AFTER) == (5, 3)  # as the documentation says
    for _ in range(pc.HIGH_AFTER - 1):
        await box.say(cpu=99, mem_used=8 * GB)
    assert not await box.found("computer-cpu") and not await box.found("computer-mem")
    await box.say(cpu=None, mem_used=8 * GB)  # not measured: neither busy nor calm
    await box.say(cpu=95, mem_used=8 * GB)
    [c], [m] = await box.found("computer-cpu"), await box.found("computer-mem")
    assert c.severity == m.severity == "medium" and (await box.seen())["problems"] == ["processor busy", "memory almost full"]
    await box.say(cpu=86, mem_used=int(7.3 * GB))
    assert (await box.found("computer-cpu"))[0].status == "open" and (await box.found("computer-mem"))[0].status == "open"
    await box.say(cpu=84, mem_used=7 * GB)
    assert (await box.found("computer-cpu"))[0].status == (await box.found("computer-mem"))[0].status == "resolved"
    await box.say(cpu=99)
    await box.say(cpu=50)
    for _ in range(pc.HIGH_AFTER):
        await box.say(cpu=99, always_on=False)
    assert [a.severity for a in await box.found("computer-cpu")] == ["medium", "low"]


@db_only
async def test_restarts_of_servers(box):
    await box.say(uptime=500000)
    await box.say(uptime=500120)
    assert not await box.found("computer-restart")
    await box.say(uptime=60)
    [a] = await box.found("computer-restart")
    assert a.severity == "low" and "running for 1 min" in a.description and "5 days" in a.description
    await box.say(uptime=180)
    assert len(await box.found("computer-restart")) == 1
    await box.say(uptime=0)  # unknown
    await box.say(uptime=300)
    await box.say(uptime=30, always_on=False)  # a laptop
    assert len(await box.found("computer-restart")) == 1


@db_only
async def test_a_server_that_goes_quiet(box):
    await box.say()

    async def quiet(minutes=6):
        await box.sql(update(Endpoint).where(Endpoint.id == box.id).values(last_seen=func.now() - timedelta(minutes=minutes)))
        async with box.api["Session"]() as db:
            await pc.sweep(db)
            await pc.sweep(db)
    await quiet(4)
    assert not await box.found("computer-offline")
    await quiet()
    [a] = await box.found("computer-offline")
    assert a.severity == "high" and (await box.seen())["problems"] == ["stopped reporting"]
    await box.beat()
    await box.say()
    assert (await box.found("computer-offline"))[0].status == "resolved" and not (await box.seen())["problems"]
    await box.say(always_on=False)
    await quiet()
    await box.say()
    box.caps = {"computer": True, "network": True}  # the probe alert already says so
    await box.beat()
    await quiet()
    box.caps = {"computer": False}  # taken out of its config
    await box.beat()
    await quiet()
    assert len(await box.found("computer-offline")) == 1
    await box.admin.delete(f"/endpoints/{box.id}")
    assert (await box.admin.get(f"/network/computers/{box.id}")).status_code == 404
    assert box.id not in [x["id"] for x in (await box.admin.get("/network/computers")).json()]


@db_only
async def test_problems_come_first(box):
    other = Box(box.api, *await _enroll(box.api))
    for bad, good in ((other, box), (box, other)):
        await good.say()
        await bad.say(disks=[disk(99)])
        assert [x["id"] for x in (await box.admin.get("/network/computers")).json() if x["id"] in (box.id, other.id)] == [bad.id, good.id]


@db_only
async def test_clean_up(box):
    await box.say()
    await box.uses((None, "slack"))
    old = pc.now_utc()
    await box.sql(ComputerMetric.__table__.insert().values(endpoint_id=box.id, tenant_id="default", bucket=old - timedelta(days=8), cpu=1),
                  CloudAppUse.__table__.insert().values(endpoint_id=box.id, tenant_id="default", device_ip="", app_id="zoom", day=(old - timedelta(days=31)).date()),
                  CloudAppUse.__table__.insert().values(endpoint_id=box.id, tenant_id="default", device_ip="", app_id="box", day=(old - timedelta(days=30)).date()))
    async with box.api["Session"]() as db:
        await pc.clean_up(db)
        await ca.clean_up(db)
        await db.commit()
        assert (await db.execute(select(func.count()).select_from(ComputerMetric).where(ComputerMetric.endpoint_id == box.id))).scalar() == 1
        assert set((await db.execute(select(CloudAppUse.app_id).where(CloudAppUse.endpoint_id == box.id))).scalars()) == {"slack", "box"}
        for days, offline, left in ((29, None, True), (31, old, True), (31, None, False)):
            await db.execute(update(Computer).where(Computer.endpoint_id == box.id).values(reported_at=old - timedelta(days=days), offline_since=offline))
            await pc.clean_up(db)
            assert ((await db.execute(select(Computer.endpoint_id).where(Computer.endpoint_id == box.id))).first() is not None) == left
        await db.commit()


# ---------------------------------------------------------------------------
# cloud apps
# ---------------------------------------------------------------------------

@db_only
async def test_apps_and_who_looked_them_up(box):
    p = Box(box.api, box.id, box.h)
    p.caps = {"network": True, "apps": True}
    await p.report()
    for c in await p.commands():
        await p.finish(c["params"]["scan_id"], host(5, "a4:2b:b0:00:00:05"))
    ip = "192.168.77.5"
    await box.uses((None, "slack"), (ip, "slack"), (ip, "dropbox"), ("192.168.77.9", "slack"), ("10.0.0.1", "mega"), ("8.8.8.8", "mega"), (None, "nosuchapp"))
    await box.uses((ip, "slack"))
    apps = await box.apps()
    assert set(apps) == {"slack", "dropbox"} and apps["slack"]["devices"] == 3 and apps["slack"]["state"] == "new"
    assert apps["slack"]["kind_name"] == "Chat" and apps["slack"]["last_day"] == pc.now_utc().date().isoformat() and apps["slack"]["why"] is None
    d = (await box.admin.get("/network/apps/slack")).json()
    assert {(x["ip"], x["days"], bool(x["device_id"])) for x in d["devices"]} == {(None, 1, False), (ip, 1, True), ("192.168.77.9", 1, False)}
    assert d["domains"] and d["state"] == "new" and not d["installed"] and d["decided_by"] is None
    over = (await box.admin.get("/network/apps")).json()
    assert over["watching"] >= 1 and over["known"] == len(ca.CATALOG) and (await box.admin.get("/network")).json()["apps"] >= 1
    assert (await box.admin.get("/network/apps/nosuchapp")).status_code == 404
    await box.uses((None, "A B"), ok=422)
    await box.uses(("fe80::1", "slack"), ok=422)
    await box.uses(*[(None, "slack")] * 5001, ok=422)
    await box.uses()


@db_only
async def test_without_networks_only_the_machine_itself_counts(box):
    await box.uses((None, "slack"), ("192.168.77.5", "zoom"))
    assert set(await box.apps()) == {"slack"}


@db_only
async def test_installed_software_is_found(box):
    await box.c.post("/endpoints/self/inventory", headers=box.h, json={"packages": [
        {"name": "AnyDesk", "version": "9"}, {"name": "slack-desktop", "version": "4"}, {"name": "bash", "version": "5"}, {"name": "zoomify"}]})
    apps = await box.apps()
    assert {"anydesk", "slack"} <= set(apps) and "zoom" not in apps
    assert apps["anydesk"]["installed"] == 1 and apps["anydesk"]["devices"] == 0 and apps["anydesk"]["first_seen"] is None and apps["anydesk"]["why"]
    d = (await box.admin.get("/network/apps/anydesk")).json()
    assert [x["endpoint_id"] for x in d["installed"]] == [box.id] and not d["devices"]
    await box.admin.delete(f"/endpoints/{box.id}")
    assert "anydesk" not in await box.apps()


async def settled(box):
    """The first day is over."""
    await box.uses((None, "github"))
    await box.sql(update(CloudApp).where(CloudApp.app_id == "github").values(first_seen=func.now() - timedelta(days=2)))


@db_only
async def test_a_new_sensitive_app_alerts_once_the_first_day_is_over(box):
    await box.uses((None, "teamviewer"))
    assert not await box.app_alerts("teamviewer")
    await settled(box)
    await box.uses((None, "teamviewer"), (None, "anydesk"), (None, "figma"))
    [a] = await box.app_alerts("anydesk")
    assert a.severity == "low" and "New app: AnyDesk" == a.title
    assert not await box.app_alerts("teamviewer") and not await box.app_alerts("figma")
    await box.uses((None, "anydesk"))
    [a] = await box.app_alerts("anydesk")
    assert a.hit_count == 1
    await box.decide("anydesk", "approved")
    assert (await box.app_alerts("anydesk"))[0].status == "resolved" and "allowed AnyDesk" in (await box.app_alerts("anydesk"))[0].notes
    await box.decide("ngrok", "approved")  # decided before anybody used it
    await box.uses((None, "ngrok"))
    assert not await box.app_alerts("ngrok") and (await box.apps())["ngrok"]["first_seen"]


@db_only
async def test_an_app_that_is_not_allowed(box):
    await box.uses((None, "dropbox"))
    await box.decide("dropbox", "blocked")
    d = (await box.admin.get("/network/apps/dropbox")).json()
    assert d["state"] == "blocked" and d["decided_by"] and d["decided_at"]
    await box.uses((None, "dropbox"))
    assert not await box.app_alerts("dropbox")  # once a day, and today was before the decision
    async with box.api["Session"]() as db:
        day = (await db.execute(select(CloudAppUse.day).where(CloudAppUse.app_id == "dropbox"))).scalar_one()
    await box.sql(update(CloudAppUse).where(CloudAppUse.app_id == "dropbox").values(day=day - timedelta(days=1)))
    await box.uses((None, "dropbox"))
    await box.uses((None, "dropbox"))
    [a] = await box.app_alerts("dropbox")
    assert a.severity == "medium" and "Dropbox is not allowed" in a.title and a.hit_count == 1 and "does not prove" in a.description
    await box.decide("dropbox", "new")
    assert (await box.app_alerts("dropbox"))[0].status == "open" and (await box.admin.get("/network/apps/dropbox")).json()["decided_by"] is None
    await box.decide("dropbox", "approved")
    assert (await box.app_alerts("dropbox"))[0].status == "resolved"
    assert [a["state"] for a in (await box.apps()).values()] == ["approved"]
    await box.decide("nosuchapp", "blocked", ok=404)
    await box.decide("dropbox", "maybe", ok=422)


@db_only
async def test_alerts_do_not_say_who_looked_an_app_up(box):
    p = Box(box.api, box.id, box.h)
    p.caps = {"network": True, "apps": True}
    await p.report()
    await settled(box)
    await box.decide("dropbox", "blocked")
    await box.uses(*((f"192.168.77.{n}", a) for n in range(2, 40) for a in ("dropbox", "anydesk")), (None, "dropbox"), (None, "anydesk"))
    for app in ("dropbox", "anydesk"):
        [a] = await box.app_alerts(app)
        everything = " ".join(str(getattr(a, c.key)) for c in Alert.__table__.columns)
        assert "192.168.77" not in everything and box.api["tag"] not in everything and box.id not in everything and not a.source_ips
        assert "by 39 devices" not in everything and (await box.apps())[app]["devices"] == 39
    # A device that comes later in the day is noticed too, however many there were before.
    async with box.api["Session"]() as db:
        await db.execute(update(Alert).where(Alert.dedup_key == "cloud-app:dropbox").values(status="resolved"))
        await db.commit()
    await box.uses(("192.168.77.20", "dropbox"))
    assert [a.status for a in await box.app_alerts("dropbox")] == ["resolved"]
    await box.uses(("192.168.77.200", "dropbox"))
    assert [a.status for a in await box.app_alerts("dropbox")] == ["resolved", "open"]


@db_only
async def test_the_largest_report_is_taken(box):
    p = Box(box.api, box.id, box.h)
    p.caps = {"network": True, "apps": True}
    await p.report()
    await box.uses(*[(f"192.168.77.{n}", a) for a in ca.CATALOG for n in range(1, 255)][:5000])
    assert sum(a["devices"] for a in (await box.apps()).values()) == 5000


@db_only
async def test_agents_that_report_at_once_raise_one_alert(box):
    import asyncio
    boxes = [box] + [Box(box.api, *await _enroll(box.api)) for _ in range(5)]
    await settled(box)
    await box.decide("dropbox", "blocked")
    await asyncio.gather(*(b.uses((None, "dropbox"), (None, "anydesk")) for b in boxes))
    for app, hits in (("dropbox", 6), ("anydesk", 1)):
        assert [(a.status, a.hit_count) for a in await box.app_alerts(app)] == [("open", hits)], app
        assert (await box.apps())[app]["devices"] == 6


@db_only
async def test_what_needs_a_decision_comes_first(box):
    await box.uses(*((None, a) for a in ("figma", "slack", "dropbox", "teamviewer")))
    await box.decide("figma", "approved")
    await box.decide("dropbox", "blocked")
    await box.decide("mega", "blocked")
    assert list(await box.apps()) == ["dropbox", "teamviewer", "slack", "figma", "mega"]


# ---------------------------------------------------------------------------
# who may
# ---------------------------------------------------------------------------

@db_only
async def test_who_may_look_and_decide(box):
    await box.say()
    await box.uses((None, "slack"))

    async def token(scope="full", username=None):
        r = await box.admin.post("/admin/tokens", json={"scope": scope, "description": f"t {box.api['tag']}", **({"username": username} if username else {})})
        return r.json()["raw_token"]
    robot, demo = await token("agent"), await token("readonly")
    ask = lambda m, p, t=None, **k: box.c.request(m, p, headers={"Authorization": f"Bearer {t}"} if t else {}, **k)  # noqa: E731
    for path in ("/network/computers", f"/network/computers/{box.id}", "/network/apps", "/network/apps/slack"):
        assert (await ask("get", path)).status_code == 401, path
        assert (await ask("get", path, robot)).status_code == 403, path
        assert (await ask("get", path, demo)).status_code == (403 if path.endswith("slack") else 200), path
    for t in (robot, demo, None):
        assert (await ask("patch", "/network/apps/slack", t, json={"state": "approved"})).status_code in (401, 403)
    assert (await box.apps())["slack"]["state"] == "new"
    for path, body in (("computer", {}), ("apps", {"uses": []})):
        assert (await ask("post", f"/endpoints/self/{path}", json=body)).status_code == 401
        for t in (robot, demo):
            assert (await ask("post", f"/endpoints/self/{path}", t, json=body)).status_code == 403
        assert (await box.admin.post(f"/endpoints/self/{path}", json=body)).status_code == 403  # people cannot report as a machine
    for path in ("/network/computers", "/network/apps"):  # and a machine cannot look
        assert (await box.c.get(path, headers=box.h)).status_code == 403


@db_only
async def test_an_analyst_may_and_a_viewer_may_not(box):
    await box.uses((None, "slack"))
    tag = uuid.uuid4().hex[:6]
    for role, look, change in (("analyst", 200, 200), ("readonly", 403, 403)):
        name, pw = f"{role}-{tag}", "correct horse battery"
        r = await box.admin.post("/admin/users", json={"username": name, "password": pw, "role": role})
        assert r.status_code in (200, 201), r.text
        t = (await box.c.post("/auth/mobile/login", json={"username": name, "password": pw})).json()["access_token"]
        h = {"Authorization": f"Bearer {t}"}
        assert (await box.c.get("/network/apps", headers=h)).status_code == 200
        assert (await box.c.get("/network/apps/slack", headers=h)).status_code == look
        assert (await box.c.patch("/network/apps/slack", headers=h, json={"state": "approved"})).status_code == change
        await box.admin.delete(f"/admin/users/{name}")


@db_only
async def test_revoking_or_deleting_an_endpoint_takes_everything_along(box):
    await box.say()
    await box.uses((None, "slack"))
    await box.sql(delete(Endpoint).where(Endpoint.id == box.id))
    async with box.api["Session"]() as db:
        for m in (Computer, ComputerMetric, CloudAppUse):
            assert (await db.execute(select(m).where(m.endpoint_id == box.id))).first() is None


@db_only
async def test_another_tenant_sees_nothing_and_decides_for_itself(mt):  # noqa: F811
    async def join(tenant):
        async with mt.client(headers={"X-Tenant": tenant}) as admin:
            enroll = (await admin.post("/admin/tokens", json={"scope": "enroll"})).json()["raw_token"]
        async with mt.client(token="x") as anon:
            e = (await anon.post("/endpoints/enroll", headers={"Authorization": f"Bearer {enroll}"}, json={"hostname": f"lab-{mt.tag}", "os": "linux"})).json()
        return e["endpoint_id"], {"Authorization": f"Bearer {e['token']}"}
    a_id, a = await join(mt.acme)
    g_id, g = await join(mt.globex)
    async with mt.client(token="x") as anon, mt.client(f"ana-{mt.tag}") as ana, mt.client(f"gus-{mt.tag}") as gus:
        for h in (a, g):
            assert (await anon.post("/endpoints/self/computer", headers=h, json={"uptime": 5, "cpu": 1, "disks": [disk(99)]})).status_code == 200
        assert (await anon.post("/endpoints/self/apps", headers=a, json={"uses": [{"app": "slack"}, {"app": "mega"}]})).status_code == 200
        assert (await anon.post("/endpoints/self/apps", headers=g, json={"uses": [{"app": "zoom"}]})).status_code == 200
        await anon.post("/endpoints/self/inventory", headers=a, json={"packages": [{"name": "AnyDesk"}]})
        ids = lambda r: {x["id"] for x in (r.json() if isinstance(r.json(), list) else r.json()["apps"])}  # noqa: E731
        assert ids(await ana.get("/network/computers")) == {a_id} and ids(await gus.get("/network/computers")) == {g_id}
        assert (await gus.get(f"/network/computers/{a_id}")).status_code == 404 and (await ana.get(f"/network/computers/{a_id}")).status_code == 200
        assert ids(await ana.get("/network/apps")) == {"slack", "mega", "anydesk"} and ids(await gus.get("/network/apps")) == {"zoom"}
        assert (await ana.patch("/network/apps/slack", json={"state": "blocked"})).status_code == 200
        theirs = (await gus.get("/network/apps/slack")).json()
        assert theirs["state"] == "new" and not theirs["devices"] and not theirs["installed"]
        assert len((await ana.get("/network/apps/slack")).json()["devices"]) == 1
    async with mt.Session() as db:
        for t, column, value in (("computers", "endpoint_id", a_id), ("computer_metrics", "endpoint_id", a_id), ("cloud_app_uses", "endpoint_id", a_id),
                                 ("cloud_apps", "app_id", "mega")):
            assert (await db.execute(text(f"SELECT DISTINCT tenant_id FROM {t} WHERE {column} = :k AND tenant_id <> 'default'"), {"k": value})).all() == [(mt.acme,)], t
            assert tuple((await db.execute(text("SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = :t"), {"t": t})).one()) == (True, True), t
        for tenant in (mt.acme, mt.globex):
            for m in (Alert, CloudApp, Endpoint):
                await db.execute(delete(m).where(m.tenant_id == tenant))
        await db.commit()
