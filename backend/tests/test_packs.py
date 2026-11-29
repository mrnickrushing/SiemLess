"""Content packs: format, signing, archive safety, tests-gate, install/uninstall through the API."""
import io
import json
import os
import tarfile
import uuid
from pathlib import Path

import pytest

from app.services.packs.core import (BUILTIN_DIR, PackError, files_from_archive, files_from_dir, generate_keypair,
                                     load_pack, run_pack_tests, sign, verify)

DB_URL = os.environ.get("SIEMLESS_TEST_DATABASE_URL")
db_only = pytest.mark.skipif(not DB_URL, reason="SIEMLESS_TEST_DATABASE_URL not set")


def _archive(files: dict, top: str = "") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(top + name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _mini_pack(pack_id: str, break_rule: bool = False) -> dict:
    """A tiny third-party pack: one JSON parser, one rule with both test cases."""
    return {
        "pack.yml": f"id: {pack_id}\nname: Acme VPN\nversion: 1.2.3\ndescription: test pack\n",
        "parsers/p.yml": (f"id: {pack_id}-login\nlog_type: acmevpn\nformat: json\n"
                          "match: {equals: {product: acme-vpn}}\n"
                          "fields: {timestamp: time, user: who, source_ip: ip, action: result, "
                          "message: 'VPN {result} for {who} from {ip}'}\ncategory: {value: authentication}\n"),
        "rules/r.yml": (f"id: {pack_id}-vpn-failures\nname: Acme VPN failures\nseverity: medium\ncategory: authentication\n"
                        "mitre: {tactic: Credential Access, techniques: [T1110]}\n"
                        "condition: {operator: AND, group_by: user, filters: ["
                        "{field: log_type, op: equals, value: acmevpn}, "
                        f"{{field: action, op: equals, value: {'nope' if break_rule else 'failed'}}}]}}\n"
                        "threshold: 3\ntime_window: 300\nalert: {title: 'VPN failures for {group}', description: x}\n"),
        "tests/r.yml": (f"rule: {pack_id}-vpn-failures\ncases:\n"
                        "  - {name: fires, expect: alert, events: [{sample: login.json, repeat: 4}]}\n"
                        "  - {name: quiet, expect: no_alert, events: [{sample: login.json, repeat: 4, patch: {result: success}}]}\n"),
        "samples/login.json": json.dumps({"product": "acme-vpn", "time": "2026-01-15T10:00:00Z", "who": "carol",
                                          "ip": "203.0.113.5", "result": "failed"}),
    }


def test_builtin_packs_load_and_pass_their_tests():
    import asyncio

    dirs = [d for d in BUILTIN_DIR.iterdir() if (d / "pack.yml").is_file()]
    assert {"microsoft-365", "paloalto-ngfw", "crowdstrike-falcon"} <= {d.name for d in dirs}
    for d in dirs:
        report = asyncio.run(run_pack_tests(load_pack(files_from_dir(d))))
        assert report.ok, report.as_dict()


def test_signing_round_trip_and_tamper_detection():
    sk, pk = generate_keypair()
    files = _mini_pack("acme-vpn")
    files["pack.sig"] = sign(files, sk)
    assert verify(files, [pk])
    _, other_pk = generate_keypair()
    assert verify(files, [other_pk]) is None                     # untrusted key
    tampered = {**files, "rules/r.yml": files["rules/r.yml"].replace("threshold: 3", "threshold: 300")}
    assert verify(tampered, [pk]) is None                         # content changed after signing


def test_archives_are_validated():
    files = files_from_archive(_archive(_mini_pack("acme-vpn"), top="acme-vpn/"))
    assert "pack.yml" in files                                    # single top folder stripped
    with pytest.raises(PackError, match="unsafe path"):
        files_from_archive(_archive({"../evil.yml": "x"}))
    with pytest.raises(PackError, match="not allowed"):
        files_from_archive(_archive({"pack.yml": "x", "run.py": "import os"}))


def test_ids_must_carry_the_pack_prefix():
    files = _mini_pack("acme-vpn")
    files["rules/r.yml"] = files["rules/r.yml"].replace("id: acme-vpn-vpn-failures", "id: siemless-ssh-brute-force")
    with pytest.raises(PackError, match="must start with 'acme-vpn-'"):
        load_pack(files)


@pytest.fixture
async def api(monkeypatch):
    import httpx
    from sqlalchemy import delete
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    import app.database as database
    from app.config import settings
    from app.deps import create_access_token
    from app.main import app
    from app.models.pack import ContentPack
    from app.models.rule import CorrelationRule
    from app.models.soar import Playbook
    from app.services.packs.parsers import registry

    engine = create_async_engine(DB_URL)
    Session = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(database, "AsyncSessionLocal", Session)
    sk, pk = generate_keypair()
    monkeypatch.setattr(settings, "PACK_TRUSTED_KEYS", pk)
    monkeypatch.setattr(settings, "PACKS_ALLOW_UNSIGNED", False)
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1",
                               headers={"Authorization": f"Bearer {create_access_token(settings.ADMIN_USERNAME)}"})
    tag = uuid.uuid4().hex[:6]
    yield {"client": client, "Session": Session, "sk": sk, "tag": tag}
    await client.aclose()
    async with Session() as db:
        for pid in ("microsoft-365", f"acme-{tag}"):
            await db.execute(delete(CorrelationRule).where(CorrelationRule.pack_id == pid))
            await db.execute(delete(Playbook).where(Playbook.pack_id == pid))
            await db.execute(delete(ContentPack).where(ContentPack.id == pid))
            registry.remove_pack(pid)
        await db.commit()
    await engine.dispose()


@db_only
async def test_install_builtin_pack_parses_its_format_then_uninstall(api):
    from sqlalchemy import select

    from app.models.rule import CorrelationRule
    from app.models.soar import Playbook
    from app.services.parsers import LogParser

    c = api["client"]
    catalog = (await c.get("/packs")).json()
    m365 = next(p for p in catalog if p["id"] == "microsoft-365")
    assert m365["builtin"] and len(m365["rules"]) == 3
    r = await c.post("/packs/microsoft-365/install")
    assert r.status_code == 200, r.text
    assert r.json()["tests"]["ok"] is True
    async with api["Session"]() as db:
        rules = (await db.execute(select(CorrelationRule).where(CorrelationRule.pack_id == "microsoft-365"))).scalars().all()
        pbs = (await db.execute(select(Playbook).where(Playbook.pack_id == "microsoft-365"))).scalars().all()
    assert len(rules) == 3 and all(x.enabled and x.source == "pack" for x in rules)
    assert [p.mode for p in pbs] == ["dry_run"]
    # The pack's parser is live: an O365 record parses as m365.
    rec = json.loads((BUILTIN_DIR / "microsoft-365/samples/new_inbox_rule_forward.json").read_text())
    [parsed] = LogParser().parse_records(rec, log_source="t")
    assert parsed["log_type"] == "m365" and parsed["source_ip"] == "203.0.113.45"

    assert (await c.delete("/packs/microsoft-365")).json()["rules_disabled"] == 3
    [parsed] = LogParser().parse_records(rec, log_source="t")
    assert parsed.get("log_type") != "m365"


@db_only
async def test_upload_requires_a_trusted_signature_and_passing_tests(api):
    c, pid = api["client"], f"acme-{api['tag']}"
    files = _mini_pack(pid)
    unsigned = await c.post("/packs/upload", files={"file": ("p.tar.gz", _archive(files), "application/gzip")})
    assert unsigned.status_code == 422 and "not signed" in unsigned.text

    broken = _mini_pack(pid, break_rule=True)
    broken["pack.sig"] = sign(broken, api["sk"])
    bad = await c.post("/packs/upload", files={"file": ("p.tar.gz", _archive(broken), "application/gzip")})
    assert bad.status_code == 422 and "tests failed" in bad.text

    files["pack.sig"] = sign(files, api["sk"])
    ok = await c.post("/packs/upload", files={"file": ("p.tar.gz", _archive(files), "application/gzip")})
    assert ok.status_code == 200, ok.text
    listed = next(p for p in (await c.get("/packs")).json() if p["id"] == pid)
    assert listed["installed"]["source"] == "upload" and listed["installed"]["signed_by"]


def test_pack_regexes_run_on_re2():
    import time

    from app.services.packs.parsers import _safe_regex

    for bad in [r"(a)\1", r"foo(?=bar)", r"(?<!x)y"]:
        with pytest.raises(ValueError, match="RE2"):
            _safe_regex(bad)
    rx = _safe_regex(r"^(?:a|aa)+$")       # exponential on a backtracking engine
    start = time.perf_counter()
    assert rx.search("a" * 50_000 + "b") is None
    assert time.perf_counter() - start < 1.0
