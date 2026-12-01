"""Device health, the map and vulnerabilities of network devices. Against PostgreSQL."""
import os
from datetime import timedelta
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import select, update

from tests.test_endpoints_db import api  # noqa: F401  (fixture)
from tests.test_network_db import Probe, host, probe  # noqa: F401  (fixture)
from tests.test_tenancy_db import mt  # noqa: F401  (fixture)

pytestmark = pytest.mark.skipif(not os.environ.get("SIEMLESS_TEST_DATABASE_URL"),
                                reason="SIEMLESS_TEST_DATABASE_URL not set")
SW, RT = "192.168.77.2", "192.168.77.1"


def port(index, name=None, up=True, **kw):
    return {"index": index, "name": name or f"Gi0/{index}", "enabled": True, "up": up, "speed": 10**9, **kw}


def ok(**kw):
    return {"name": "sw1", "descr": "Cisco IOS Software, C2960X Software, Version 15.2(7)E3, RELEASE SOFTWARE (fc3)",
            "object_id": "1.3.6.1.4.1.9.1.1208", "services": 2, "uptime": 5000, "cpu": 12.0, "mem_used": 300, "mem_total": 1000,
            "ports": [port(1), port(2), port(3, up=False)], **kw}


async def send(p, ip=SW, error=None, **kw):
    await p.beat()
    return await p.c.post("/endpoints/self/network/health", headers=p.h,
                          json={"ip": ip, "error": error} if error else {"ip": ip, "health": ok(**kw)})


async def good(p, ip=SW, times=1, **kw):
    for _ in range(times):
        r = await send(p, ip, **kw)
        assert r.status_code == 200, r.text


async def dev(p, ip=SW):
    [d] = [d for d in await p.devices() if d["ip_address"] == ip]
    return d["id"]


async def detail(p, ip=SW):
    return (await p.admin.get(f"/network/devices/{await dev(p, ip)}")).json()


async def alerts(p, kind):
    i = await dev(p)
    from app.models.alert import Alert
    async with p.api["Session"]() as db:
        return (await db.execute(select(Alert).where(Alert.dedup_key.like(f"network-{kind}:{i}%")))).scalars().all()


async def test_health_is_shown_with_its_device(probe):  # noqa: F811
    await good(probe, ports=[port(1, in_bps=1000.0, out_bps=500.0, mac="a4:2b:b0:00:00:02"), port(1 + 1, up=False)])
    h = (await detail(probe))["health"]
    assert h["cpu"] == 12 and h["mem"] == 30 and h["problems"] == [] and h["stale"] is False and len(h["history"]) == 1
    assert [(p["name"], p["up"], p["in_bps"]) for p in h["ports"]] == [("Gi0/1", True, 1000.0), ("Gi0/2", False, None)]
    i = await dev(probe)
    r = (await probe.admin.get(f"/network/devices/{i}/ports/1")).json()
    assert [(x["in"], x["out"]) for x in r] == [(1000, 500)]
    [row] = [d for d in await probe.devices() if d["id"] == i]
    assert row["health"]["cpu"] == 12
    other = [d for d in await probe.devices() if d["id"] != i]
    assert other and all(d["health"] is None for d in other)


async def test_what_devices_say_is_cleaned_and_bounded(probe):  # noqa: F811
    await good(probe, name="<b>sw‮1", descr="x\n\ty\x00z", ports=[port(1, "a"), port(2, "a"), port(3, " ")])
    h = (await detail(probe))["health"]
    assert h["name"] == "bsw1" and h["descr"] == "xyz" and [p["name"] for p in h["ports"]] == ["a", "a #2", "Port 3"]
    for bad in ({"ports": [port(i) for i in range(257)]}, {"cpu": 101}, {"descr": "x" * 501}, {"object_id": "1;2"},
                {"learned": [{"port": 1, "mac": "zz"}]}, {"neighbours": [{"port": 1, "protocol": "x"}]}):
        assert (await send(probe, **bad)).status_code == 422, bad
    for ip in ("8.8.8.8", "127.0.0.1", "169.254.1.1", "::1"):
        assert (await send(probe, ip)).status_code == 422, ip


async def test_a_device_nobody_scanned_yet_appears_and_is_not_duplicated_by_a_scan(probe):  # noqa: F811
    await good(probe, "192.168.77.9")
    i = await dev(probe, "192.168.77.9")
    await probe.scan(host(9, "a4:2b:b0:00:00:09"))
    [d] = [d for d in await probe.devices() if d["ip_address"] == "192.168.77.9"]
    assert d["id"] == i and d["mac_address"] == "a4:2b:b0:00:00:09" and d["known"] and await probe.alerts("network-new") == []


async def test_load_alerts_after_ten_minutes_once_and_clears(probe):  # noqa: F811
    await good(probe, times=4, cpu=99.0)
    await good(probe, cpu=85.0)
    await good(probe, times=4, cpu=99.0)
    assert await alerts(probe, "cpu") == []
    await good(probe, times=3, cpu=99.0)
    [a] = await alerts(probe, "cpu")
    assert a.status == "open" and a.hit_count == 1 and (await detail(probe))["health"]["problems"] == ["Processor at 99%"]
    assert [d["ip_address"] for d in await probe.devices(show="problems")] == [SW]
    await good(probe, cpu=85.0)  # not calm yet
    assert (await alerts(probe, "cpu"))[0].status == "open"
    await good(probe, cpu=20.0)
    assert (await alerts(probe, "cpu"))[0].status == "resolved" and await probe.devices(show="problems") == []
    await good(probe, times=5, mem_used=990)
    assert len(await alerts(probe, "mem")) == 1


async def test_a_restart_is_noticed_and_a_wrapped_counter_is_not(probe):  # noqa: F811
    await good(probe, uptime=90000)
    await good(probe, uptime=50)
    [a] = await alerts(probe, "restart")
    assert a.severity == "low" and "25 h" in a.description
    await good(probe, uptime=42949600)
    await good(probe, uptime=30)
    [a] = await alerts(probe, "restart")
    assert a.hit_count == 1


async def test_a_device_that_stops_answering(probe):  # noqa: F811
    for _ in range(7):
        assert (await send(probe, error="the device does not answer SNMP")).status_code == 200
    assert await alerts(probe, "snmp") == []  # it never did
    assert (await detail(probe))["health"]["problems"] == ["Does not answer SNMP"]
    await good(probe)
    for _ in range(7):
        await send(probe, error="the device does not answer SNMP")
    [a] = await alerts(probe, "snmp")
    assert a.hit_count == 1
    await good(probe)
    assert (await alerts(probe, "snmp"))[0].status == "resolved"


async def test_ports_alert_only_if_they_matter(probe):  # noqa: F811
    i = await dev(probe)
    near = [{"port": 2, "protocol": "lldp", "name": "router"}]
    up = {"ports": [port(1), port(2, alias="uplink"), port(3), port(4, up=False)], "mapped": True, "neighbours": near}
    await good(probe, **up)
    w = lambda name, on=True: probe.admin.post(f"/network/devices/{i}/ports", json={"name": name, "watched": on})  # noqa: E731
    assert (await w("Gi0/3")).json() == {"watched": ["Gi0/3"]} and (await w("Gi0/4")).status_code == 200
    assert (await w("nope")).status_code == 404
    down = {"ports": [port(n, up=False) for n in (1, 2, 3, 4)]}
    await good(probe, **down)
    assert await alerts(probe, "port") == []  # once may be a restart
    await good(probe, mapped=True, **down)    # the neighbour is gone from this map, and the port still matters
    await good(probe, times=3, **down)
    got = {a.title.split("port ")[1]: a for a in await alerts(probe, "port")}
    assert set(got) == {"Gi0/2 is down", "Gi0/3 is down"}  # 1 is a computer, 4 was down all along
    assert "lost its connection to router" in got["Gi0/2 is down"].description and got["Gi0/2 is down"].hit_count == 1
    assert (await detail(probe))["health"]["problems"] == ["Port Gi0/2 is down", "Port Gi0/3 is down"]
    await good(probe, ports=[port(1), port(2), {**port(3, up=False), "enabled": False}, port(4)])
    assert {a.status for a in await alerts(probe, "port")} == {"resolved"}
    await w("Gi0/3", False)
    await good(probe, ports=[port(3)])
    await good(probe, times=3, ports=[port(3, up=False)])
    assert len(await alerts(probe, "port")) == 2


async def test_an_uplink_that_goes_down_as_the_map_is_read_still_alerts(probe):  # noqa: F811
    await good(probe, mapped=True, neighbours=[{"port": 2, "protocol": "lldp", "name": "router"}])
    gone = [port(1), port(2, up=False), port(3, up=False)]
    await good(probe, mapped=True, ports=gone)
    await good(probe, mapped=True, ports=gone)
    [a] = await alerts(probe, "port")
    assert "lost its connection to router" in a.description
    await good(probe, mapped=True)  # back, and nothing is there any more
    m = (await probe.admin.get(f"/network/probes/{probe.id}/map")).json()
    assert (await alerts(probe, "port"))[0].status == "resolved" and all(n["link"] is None for n in m["nodes"])


async def test_a_device_that_never_answered_has_no_place_on_the_map(probe):  # noqa: F811
    await send(probe, error="refused")
    await good(probe, RT, name="router", services=4, mapped=True)
    m = (await probe.admin.get(f"/network/probes/{probe.id}/map")).json()
    assert [n["ip"] for n in m["nodes"]] == [RT] and [n["ip"] for n in m["unplaced"]] == [SW]
    assert (await detail(probe))["kind"] == "unknown"
    await good(probe, services=2)
    assert (await detail(probe))["kind"] == "switch"
    assert {d["ip_address"]: d["kind"] for d in await probe.devices()}[SW] == "switch"
    r = await probe.admin.patch(f"/network/devices/{await dev(probe)}", json={"watched": False})
    assert r.json()["kind"] == "switch"


async def test_a_reading_that_goes_missing_while_the_load_is_high(probe):  # noqa: F811
    await good(probe, times=5, cpu=95.0, mem_used=990)
    await good(probe, cpu=None, mem_used=None, mem_total=None)
    d = await detail(probe)
    assert d["health"]["problems"] == ["Processor load was high", "Memory use was high"]
    for path in (f"/network/probes/{probe.id}/map", "/network/devices"):
        assert (await probe.admin.get(path)).status_code == 200


async def test_a_missed_answer_does_not_keep_a_load_alert_open_for_ever(probe):  # noqa: F811
    await good(probe, times=5, cpu=95.0, mem_used=990)
    await send(probe, error="no answer")
    await good(probe, cpu=10.0, mem_used=300)
    for kind in ("cpu", "mem"):
        [a] = await alerts(probe, kind)
        assert a.status == "resolved", kind
    await good(probe, times=4, cpu=95.0)
    await send(probe, error="no answer")
    await good(probe, cpu=95.0)
    assert len(await alerts(probe, "cpu")) == 1  # the count starts over


async def test_a_person_resolving_a_port_alert_is_not_told_again(probe):  # noqa: F811
    from app.models.alert import Alert
    await good(probe)
    await probe.admin.post(f"/network/devices/{await dev(probe)}/ports", json={"name": "Gi0/1", "watched": True})
    await good(probe, times=2, ports=[port(1, up=False)])
    async with probe.api["Session"]() as db:
        await db.execute(update(Alert).where(Alert.dedup_key.like("network-port:%")).values(status="resolved"))
        await db.commit()
    await good(probe, times=3, ports=[port(1, up=False)])
    assert len(await alerts(probe, "port")) == 1


# --- the map ---------------------------------------------------------------

MAC = "a4:2b:b0:00:00:{:02x}".format


async def network(probe):  # noqa: F811
    """router .1 - switch .2 - switch .3; computers .11 on sw1, .12 and .13 behind one port of sw2; .14 nowhere."""
    await probe.scan(*[host(n, MAC(n)) for n in (1, 2, 3, 11, 12, 13, 14)])
    await good(probe, RT, name="router", services=4, object_id="", mapped=True, ports=[port(1, "lan", mac=MAC(1))])
    await good(probe, SW, name="sw1", mapped=True, ports=[port(1, mac="a4:2b:b0:aa:00:01"), port(2), port(3)],
               neighbours=[{"port": 1, "protocol": "lldp", "mac": MAC(1), "remote_port": "lan"},
                           {"port": 2, "protocol": "lldp", "name": "sw2", "ip": "192.168.77.3", "remote_port": "up"}],
               learned=[{"port": 1, "mac": MAC(1)}, {"port": 3, "mac": MAC(11)},
                        *[{"port": 2, "mac": MAC(n)} for n in (3, 12, 13)]])
    await good(probe, "192.168.77.3", name="sw2", mapped=True, ports=[port(1, "up"), port(2, "p2")],
               neighbours=[{"port": 1, "protocol": "lldp", "name": "sw1", "mac": "a4:2b:b0:aa:00:01"}],
               learned=[*[{"port": 1, "mac": MAC(n)} for n in (1, 2, 11)], *[{"port": 2, "mac": MAC(n)} for n in (12, 13)]])


async def test_the_map(probe):  # noqa: F811
    await network(probe)
    m = (await probe.admin.get(f"/network/probes/{probe.id}/map")).json()
    by = {n["ip"]: n for n in m["nodes"]}
    ids = {n["id"]: n["ip"] for n in m["nodes"]}
    up = {ip.rsplit(".", 1)[1]: (ids.get(n["parent"], "").rsplit(".", 1)[-1], n["link"] and n["link"]["how"],
                                 n["link"] and n["link"]["port"]) for ip, n in by.items()}
    assert up == {"1": ("", None, None), "2": ("1", "reported", "lan"), "3": ("2", "reported", "Gi0/2"),
                  "11": ("2", "seen", "Gi0/3"), "12": ("3", "shared", "p2"), "13": ("3", "shared", "p2")}
    assert [n["ip"] for n in m["unplaced"]] == ["192.168.77.14"] and m["loops"] == [] and m["managed"] == 3
    assert by[RT]["kind"] == "router" and by[SW]["kind"] == "switch" and by["192.168.77.12"]["managed"] is False


async def test_the_map_from_switch_tables_alone(probe):  # noqa: F811
    await probe.scan(*[host(n, MAC(n)) for n in (1, 2, 3, 11, 12)])
    for ip, n, far in ((SW, 2, {1: [3, 11, 12]}), ("192.168.77.3", 3, {1: [2], 2: [11], 3: [12]})):
        await good(probe, ip, name=f"s{n}", mapped=True, ports=[port(x) for x in (1, 2, 3)],
                   learned=[{"port": k, "mac": MAC(x)} for k, v in far.items() for x in v])
    m = (await probe.admin.get(f"/network/probes/{probe.id}/map")).json()
    ids = {n["id"]: n["ip"] for n in m["nodes"]}
    ends = {frozenset((n["ip"], ids[n["parent"]])): n["link"]["how"] for n in m["nodes"] if n["parent"]}
    assert ends == {frozenset((SW, "192.168.77.3")): "seen", frozenset(("192.168.77.11", "192.168.77.3")): "seen",
                    frozenset(("192.168.77.12", "192.168.77.3")): "seen"} and m["loops"] == []


async def test_a_table_does_not_connect_what_is_connected_already(probe):  # noqa: F811
    await network(probe)
    await good(probe, RT, name="router", services=4, object_id="", mapped=True, ports=[port(1, "lan", mac=MAC(1))],
               learned=[{"port": 1, "mac": MAC(n)} for n in (3, 11)])
    m = (await probe.admin.get(f"/network/probes/{probe.id}/map")).json()
    by = {n["ip"]: n["id"] for n in m["nodes"]}
    parents = {n["ip"]: n["parent"] for n in m["nodes"]}
    assert m["loops"] == [] and parents["192.168.77.3"] == by[SW] and parents["192.168.77.11"] == by[SW]


async def test_the_map_survives_contradictions(probe):  # noqa: F811
    await network(probe)
    # A ring, a neighbour that was never scanned, one that claims to be itself, and two devices of one name.
    await good(probe, "192.168.77.3", name="sw1", mapped=True, ports=[port(1, "up"), port(2, "p2"), port(9, "x")], neighbours=[
        {"port": 1, "protocol": "lldp", "mac": "a4:2b:b0:aa:00:01"}, {"port": 2, "protocol": "cdp", "name": "ap", "ip": "192.168.77.77"},
        {"port": 9, "protocol": "lldp", "mac": MAC(3)}, {"port": 9, "protocol": "lldp", "mac": MAC(1)}, {"port": 9, "protocol": "lldp"},
        {"port": 9, "protocol": "lldp", "name": "sw1"}], learned=[{"port": 2, "mac": MAC(12)}, {"port": 2, "mac": MAC(13)}])
    r = await probe.admin.get(f"/network/probes/{probe.id}/map")
    assert r.status_code == 200
    m = r.json()
    ids = [n["id"] for n in m["nodes"] + m["unplaced"]]
    assert len(ids) == len(set(ids)) and len(m["loops"]) == 1
    ap = next(n for n in m["nodes"] if n["device_id"] is None)
    assert ap["label"] == "ap" and {n["ip"] for n in m["nodes"] if n["parent"] == ap["id"]} == {"192.168.77.12", "192.168.77.13"}
    seen = set()
    for n in m["nodes"]:  # every parent comes before its children
        assert n["parent"] is None or n["parent"] in seen
        seen.add(n["id"])


async def test_a_name_two_devices_share_identifies_neither(probe):  # noqa: F811
    await probe.scan(*[host(n, MAC(n)) for n in (1, 2, 3)])
    for n in (2, 3):
        await good(probe, f"192.168.77.{n}", name="twin", mapped=True, ports=[port(1)])
    await good(probe, RT, name="router", services=4, mapped=True, ports=[port(1)],
               neighbours=[{"port": 1, "protocol": "cdp", "name": "twin"}])
    m = (await probe.admin.get(f"/network/probes/{probe.id}/map")).json()
    assert [n["label"] for n in m["nodes"] if n["parent"]] == ["twin"]
    assert next(n for n in m["nodes"] if n["parent"])["device_id"] is None


async def test_without_snmp_the_map_claims_nothing(probe):  # noqa: F811
    m = (await probe.admin.get(f"/network/probes/{probe.id}/map")).json()
    assert m["nodes"] == [] and len(m["unplaced"]) == 2 and m["managed"] == 0 and m["mapped_at"] is None
    assert (await probe.admin.get("/network/probes/nope/map")).status_code == 404


# --- vulnerabilities -------------------------------------------------------

def test_products():
    from app.models.network import NetworkHealth
    from app.services.network_cve import identify, normalize, readable

    def of(oid, descr, fw=None, product=None):
        from app.services.network_probe import now_utc
        return identify(NetworkHealth(object_id="1.3.6.1.4.1." + oid, descr=descr, firmware=fw, product=product, answered_at=now_utc()))[0]
    tail = ":*" * 7
    for got, want in (
            (of("9.1.1", "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E3, RELEASE"), r"cisco:ios:15.2\(7\)e3"),
            (of("9.1.2", "Cisco IOS Software [Amsterdam], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.03.04, RELEASE"), "cisco:ios_xe:17.3.4"),
            (of("9.12.3", "Cisco NX-OS(tm) nxos.9.3.5.bin, Software (nxos), Version 9.3(5), RELEASE"), r"cisco:nx-os:9.3\(5\)"),
            (of("12356.101.1.1", "", "v7.0.5,build0304,220208 (GA)"), "fortinet:fortios:7.0.5"),
            (of("14988.1", "RouterOS RB4011", "7.14.2 (stable)"), "mikrotik:routeros:7.14.2"),
            (of("25461.2.3", "Palo Alto Networks PA-220", "10.1.3"), "paloaltonetworks:pan-os:10.1.3"),
            (of("30065.1", "Arista Networks EOS version 4.24.2F running on an Arista"), "arista:eos:4.24.2f")):
        assert got == f"cpe:2.3:o:{want}{tail}", got
    assert of("2636.1", "Juniper Networks, Inc. ex2300 kernel JUNOS 20.4R3-S2.6, Build") == "cpe:2.3:o:juniper:junos:20.4:r3-s2" + ":*" * 6
    assert of("2636.1", "Juniper JUNOS 20.4R3.8") == "cpe:2.3:o:juniper:junos:20.4:r3" + ":*" * 6
    for oid, descr, fw in (("8072.3.2.10", "Linux nas 5.10.0", None), ("9.1.1", "Cisco Adaptive Security Appliance Version 9.8(4)", None),
                           ("9.1.1", "Cisco IOS Software, Version ", None), ("6574.1", "Linux", "DSM 7.1-42661"), ("14988.1", "SwOS", "2.16"),
                           ("12356.102.1", "FortiAnalyzer", "v7.0.5"), ("", "", None), ("4413", "EdgeSwitch", "1.9.1")):
        assert of(oid, descr, fw) is None, descr
    assert readable(r"cpe:2.3:o:cisco:ios:15.2\(7\)e3" + tail) == "cisco ios 15.2(7)e3"
    assert normalize("cpe:2.3:o:mikrotik:routeros:7.14.2") == "cpe:2.3:o:mikrotik:routeros:7.14.2" + tail
    assert of("9", "x", None, "cpe:2.3:o:a:b:1" + tail) == "cpe:2.3:o:a:b:1" + tail
    for bad in ("", "routeros", "cpe:2.3:o:mikrotik:routeros", "cpe:2.3:o:mikrotik:routeros:*", "cpe:2.3:o:mikrotik:routeros:-", "cpe:2.3:o:a:b:1&x=y", "cpe:2.3:o:a:b:1 c",
                "cpe:2.3:o:a:b:1" + ":*" * 8, "cpe:2.3:x:a:b:1", "cpe:2.3:o:a:b:" + "1" * 200, "cpe:2.3:o:a:b:1\n"):
        assert normalize(bad) is None or bad.endswith("\n"), bad


IOS = r"cpe:2.3:o:cisco:ios:15.2\(7\)e3:*:*:*:*:*:*:*"


def nvd(i, score=7.5, kev=False, criteria=IOS, operator=None, **match):
    nodes = [{"cpeMatch": [{"vulnerable": True, "criteria": criteria, **match}]}]
    if operator:
        nodes.append({"cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:h:cisco:x:-:*:*:*:*:*:*:*"}]})
    return {"cve": {"id": f"CVE-2024-{i}", "published": "2024-01-02T03:04:05", "descriptions": [{"lang": "en", "value": "a\nb<script>"}],
                    "metrics": {"ssvcV203": [{"ssvcData": {}}], "cvssMetricV31": [{"type": "Secondary", "cvssData": {"baseScore": 1.0}},
                                                                                 {"type": "Primary", "cvssData": {"baseScore": score}}]},
                    **({"cisaExploitAdd": "2024-01-03"} if kev else {}), "configurations": [{"nodes": nodes, **({"operator": operator} if operator else {})}]}}


@pytest.fixture
def nist(monkeypatch):
    from app.services import network_cve
    calls, answer = [], {"all": [], "known": 1, "status": 200}

    def handle(request):
        q = dict(request.url.params)
        calls.append((request, q))
        assert request.url.host == "services.nvd.nist.gov"
        if answer["status"] != 200:
            return httpx.Response(answer["status"])
        if "virtualMatchString" in q:
            return httpx.Response(200, json={"totalResults": answer["known"], "vulnerabilities": []})
        at = int(q["startIndex"])
        return httpx.Response(200, json={"totalResults": len(answer["all"]), "vulnerabilities": answer["all"][at:at + int(q["resultsPerPage"])]})

    async def no_wait(_):
        return None
    # Only for that module: everything else here talks over httpx too.
    monkeypatch.setattr(network_cve, "httpx", SimpleNamespace(
        HTTPError=httpx.HTTPError, AsyncClient=lambda **kw: httpx.AsyncClient(transport=httpx.MockTransport(handle), **kw)))
    monkeypatch.setattr(network_cve, "asyncio", SimpleNamespace(sleep=no_wait))
    network_cve._cache.clear()
    answer["calls"] = calls
    yield answer
    network_cve._cache.clear()


async def work(probe, rounds=1):  # noqa: F811
    from app.services import network_cve
    for _ in range(rounds):
        async with probe.api["Session"]() as db:
            await network_cve.check_next(db)


async def check(probe):  # noqa: F811
    r = await probe.admin.post(f"/network/devices/{await dev(probe)}/cves")
    assert r.status_code == 202, r.text
    await work(probe)
    return (await detail(probe))["health"]["cve"]


async def test_vulnerabilities_of_a_version(probe, nist):  # noqa: F811
    await good(probe)
    nist["all"] = [nvd(1001), nvd(1002, 9.8, kev=True), nvd(1003, 5.0, criteria="cpe:2.3:o:cisco:ios:*:*:*:*:*:*:*:*"),
                   nvd(1004, 8.0, operator="AND"), nvd(1005, 6.0, criteria="cpe:2.3:o:cisco:ios:*:*:*:*:*:*:*:*", versionEndExcluding="15.3"),
                   {"cve": {"id": "javascript:1"}}]
    cve = await check(probe)
    assert (cve["state"], cve["partial"], cve["product_name"], cve["outdated"]) == ("done", False, "cisco ios 15.2(7)e3", False)
    assert [(c["id"][-4:], c["severity"], c["exploited"], c["versioned"], c["conditional"]) for c in cve["items"]] == [
        ("1002", "critical", True, True, False), ("1001", "high", False, True, False), ("1005", "medium", False, True, False),
        ("1004", "high", False, True, True), ("1003", "medium", False, False, False)]
    assert cve["items"][0]["description"] == "ab<script>" and cve["items"][0]["published"] == "2024-01-02"
    [a] = await alerts(probe, "cve")
    assert "CVE-2024-1002" in a.description and a.severity == "high"
    [row] = await probe.devices(show="problems")
    assert row["health"]["cves"] == {"total": 5, "exploited": 1, "critical": 1, "high": 2}
    # Set aside, it stays that way when checked again, and does not alert again.
    path = f"/network/devices/{await dev(probe)}/cves/CVE-2024-1002"
    assert (await probe.admin.patch(path, json={"ignored": True})).json() == {"ignored": True}
    cve = await check(probe)
    assert [c["ignored"] for c in cve["items"]] == [False] * 4 + [True] and len(await alerts(probe, "cve")) == 1
    assert await probe.devices(show="problems") == []
    nist["all"] = [nvd(1001)]
    from app.services import network_cve
    network_cve._cache.clear()
    assert [c["id"] for c in (await check(probe))["items"]] == ["CVE-2024-1001"]


async def test_a_flaw_listed_for_every_version_is_no_reason_to_wake_anybody(probe, nist):  # noqa: F811
    await good(probe)
    nist["all"] = [nvd(1001, kev=True, criteria="cpe:2.3:o:cisco:ios:*:*:*:*:*:*:*:*")]
    cve = await check(probe)
    assert cve["items"][0]["exploited"] and await alerts(probe, "cve") == []


async def test_only_product_and_version_leave_the_server(probe, nist):  # noqa: F811
    await good(probe, name="secret-name", serial="SERIAL1", descr=ok()["descr"])
    nist["all"] = [nvd(1001)]
    await check(probe)
    [(request, q)] = nist["calls"]
    assert q == {"cpeName": IOS, "isVulnerable": "", "noRejected": "", "resultsPerPage": "100", "startIndex": "0"}
    assert request.headers["user-agent"] == "siemless" and not {"authorization", "cookie"} & set(request.headers) and request.method == "GET"


async def test_the_newest_are_kept_when_there_are_too_many(probe, nist):  # noqa: F811
    await good(probe)
    nist["all"] = [nvd(10000 + i) for i in range(950)]
    cve = await check(probe)
    ids = {int(c["id"][-5:]) - 10000 for c in cve["items"]}
    assert cve["partial"] and ids == set(range(100)) | set(range(600, 950))


async def test_nothing_found_is_not_the_same_as_not_known(probe, nist):  # noqa: F811
    await good(probe)
    assert (await check(probe))["state"] == "done"
    from app.services import network_cve
    network_cve._cache.clear()
    nist["known"] = 0
    assert (await check(probe))["state"] == "unknown"
    network_cve._cache.clear()
    nist["status"] = 503
    assert (await check(probe))["state"] == "failed" and not network_cve._cache


async def test_products_nobody_can_match_are_not_looked_up(probe, nist):  # noqa: F811
    await good(probe, descr="Linux nas 5.10", object_id="1.3.6.1.4.1.8072.3.2.10")
    i = await dev(probe)
    r = await probe.admin.post(f"/network/devices/{i}/cves")
    assert r.status_code == 409 and "Linux" in r.json()["detail"] and nist["calls"] == []
    put = lambda v: probe.admin.put(f"/network/devices/{i}/product", json={"product": v})  # noqa: E731
    assert (await put("cpe:2.3:o:a:b:1&x=y")).status_code == 422
    assert (await put("cpe:2.3:o:mikrotik:routeros:7.14.2")).status_code == 200
    nist["all"] = [nvd(1001, criteria="cpe:2.3:o:mikrotik:routeros:7.14.2:*:*:*:*:*:*:*")]
    cve = await check(probe)
    assert cve["given"] and [c["id"] for c in cve["items"]] == ["CVE-2024-1001"]
    await put("")
    cve = (await detail(probe))["health"]["cve"]
    assert cve["items"] == [] and cve["state"] is None and cve["product"] is None


async def test_the_daily_check_is_off_until_switched_on(probe, nist):  # noqa: F811
    from app.models.network import NetworkHealth
    from app.services import network_cve

    async def schedule():
        async with probe.api["Session"]() as db:
            return await network_cve.schedule(db)
    await good(probe)
    assert await schedule() == 0
    assert (await probe.admin.patch(f"/network/probes/{probe.id}", json={"cve_daily": True})).json()["cve_daily"] is True
    assert await schedule() == 1 and await schedule() == 0
    await work(probe)
    assert await schedule() == 0
    await good(probe, descr=ok()["descr"].replace("E3", "E4"))  # updated: look again at once
    assert await schedule() == 1
    await work(probe)
    async with probe.api["Session"]() as db:
        await db.execute(update(NetworkHealth).values(cve_at=NetworkHealth.cve_at - timedelta(days=2)))
        await db.commit()
    assert await schedule() == 1
    async with probe.api["Session"]() as db:  # a replica took it along when it stopped
        await db.execute(update(NetworkHealth).values(cve_state="checking", cve_at=NetworkHealth.cve_at - timedelta(days=2)))
        await db.commit()
    await schedule()
    assert (await detail(probe))["health"]["cve"]["state"] == "queued"
    await work(probe)
    assert (await detail(probe))["health"]["cve"]["state"] == "done"


async def test_who_may_do_what(probe, api):  # noqa: F811
    from app.deps import create_access_token
    await good(probe)
    i = await dev(probe)
    for method, path, body in (("post", f"/network/devices/{i}/ports", {"name": "Gi0/1", "watched": True}),
                               ("put", f"/network/devices/{i}/product", {"product": ""}), ("post", f"/network/devices/{i}/cves", None),
                               ("patch", f"/network/devices/{i}/cves/CVE-2024-1", {"ignored": True})):
        assert (await api["anon"].request(method, path, json=body)).status_code == 401, path
        for token in (create_access_token("viewer-" + api["tag"]), create_access_token("demo", scope="readonly"),
                      create_access_token("agent:x", scope="agent"), probe.h["Authorization"].split()[1]):
            r = await api["anon"].request(method, path, json=body, headers={"Authorization": f"Bearer {token}"})
            assert r.status_code == 403, (path, r.status_code)
    r = await probe.admin.post("/endpoints/self/network/health", json={"ip": SW})  # people cannot report as a probe
    assert r.status_code == 403
    for path in (f"/network/probes/{probe.id}/map", f"/network/devices/{i}/ports/1"):
        assert (await api["anon"].get(path)).status_code == 401 and (await api["anon"].get(path, headers=probe.h)).status_code == 403
    assert (await api["anon"].post("/endpoints/self/network/health", json={"ip": SW})).status_code == 401


async def test_forgetting_a_device_takes_everything_along(probe, nist):  # noqa: F811
    from app.models.network import NetworkCve, NetworkHealth, NetworkMetric
    await good(probe, times=2)
    nist["all"] = [nvd(1001, kev=True)]
    await check(probe)
    i = await dev(probe)
    assert (await probe.admin.delete(f"/network/devices/{i}")).status_code == 204
    async with probe.api["Session"]() as db:
        for m in (NetworkHealth, NetworkMetric, NetworkCve):
            assert (await db.execute(select(m).where(m.device_id == i))).first() is None
        from app.models.alert import Alert
        [a] = (await db.execute(select(Alert).where(Alert.dedup_key.like(f"network-cve:{i}%")))).scalars()
        assert a.status == "resolved"


async def test_another_tenant_sees_and_reaches_nothing(mt, nist):  # noqa: F811
    from sqlalchemy import delete, text

    from app.models.alert import Alert
    from app.models.endpoint import Endpoint
    from app.services import network_cve
    async with mt.client(headers={"X-Tenant": mt.acme}) as admin, mt.client(token="x") as anon:
        enroll = (await admin.post("/admin/tokens", json={"scope": "enroll"})).json()["raw_token"]
        e = (await anon.post("/endpoints/enroll", headers={"Authorization": f"Bearer {enroll}"},
                             json={"hostname": f"lab-{mt.tag}", "os": "linux"})).json()
        p = Probe({"anon": anon, "admin": admin, "tag": mt.tag, "Session": mt.Session}, e["endpoint_id"],
                  {"Authorization": f"Bearer {e['token']}"})
        await p.report()
        await good(p)
        d = await dev(p)
        nist["all"] = [nvd(1001, kev=True)]
        assert (await admin.post(f"/network/devices/{d}/cves")).status_code == 202
        async with mt.Session() as db:
            await network_cve.check_next(db)
        async with mt.client(f"ana-{mt.tag}") as ana, mt.client(f"gus-{mt.tag}") as gus:
            assert len((await ana.get(f"/network/devices/{d}")).json()["health"]["cve"]["items"]) == 1
            assert (await ana.get(f"/network/probes/{p.id}/map")).status_code == 200
            assert any("attackers use" in a["title"] for a in (await ana.get("/alerts")).json()["items"])
            assert not any("attackers use" in a["title"] for a in (await gus.get("/alerts")).json()["items"])
            for method, path, body in (
                    ("get", f"/network/devices/{d}", None), ("get", f"/network/devices/{d}/ports/1", None),
                    ("get", f"/network/probes/{p.id}/map", None), ("post", f"/network/devices/{d}/cves", None),
                    ("post", f"/network/devices/{d}/ports", {"name": "Gi0/1", "watched": True}),
                    ("put", f"/network/devices/{d}/product", {"product": ""}),
                    ("patch", f"/network/devices/{d}/cves/CVE-2024-1001", {"ignored": True})):
                assert (await gus.request(method, path, json=body)).status_code == 404, path
    async with mt.Session() as db:
        for t in ("network_health", "network_metrics", "network_cves"):
            assert (await db.execute(text(f"SELECT DISTINCT tenant_id FROM {t} WHERE device_id = :d"), {"d": d})).all() == [(mt.acme,)], t
        await db.execute(delete(Endpoint).where(Endpoint.tenant_id == mt.acme))
        await db.execute(delete(Alert).where(Alert.tenant_id == mt.acme))
        await db.commit()
