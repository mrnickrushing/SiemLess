"""Sigma sources (SigmaHQ sync): archive reading, planning, and syncs against PostgreSQL."""
import io
import os
import tarfile
import uuid

import httpx
import pytest

from app.services.sigma.sync import (
    SyncError, _glob_match, archive_url, prepare, read_archive, selected, validate_source,
)

DB_URL = os.environ.get("SIEMLESS_TEST_DATABASE_URL")
db_only = pytest.mark.skipif(not DB_URL, reason="SIEMLESS_TEST_DATABASE_URL not set")


def sigma(title, uid, status="stable", level="high", event="StopLogging", extra=""):
    return f"""title: {title}
id: {uid}
status: {status}
level: {level}
logsource: {{product: aws, service: cloudtrail}}
tags: [attack.defense_evasion, attack.t1562.008]
detection:
  selection:
    eventName: {event}{extra}
  condition: selection
"""


def tarball(files: dict[str, str], prefix="sigma-master", extra=None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for path, body in files.items():
            data = body.encode()
            info = tarfile.TarInfo(f"{prefix}/{path}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for info, data in (extra or []):
            tar.addfile(info, io.BytesIO(data) if data is not None else None)
    return buf.getvalue()


# --------------------------------------------------------------------------- pure


@pytest.mark.parametrize("path,glob,ok", [
    ("rules/cloud/aws/a.yml", "rules/**/*.yml", True),
    ("rules/a.yml", "rules/**/*.yml", True),
    ("rules-dfir/a.yml", "rules/**/*.yml", False),
    ("rules/cloud/aws/a.yaml", "rules/**/*.yml", False),
    ("rules/windows/deprecated/x.yml", "**/deprecated/**", True),
    ("rules/cloud/aws/a.yml", "rules/cloud/*/*.yml", True),
    ("rules/cloud/aws/x/a.yml", "rules/cloud/*/*.yml", False),
])
def test_globs(path, glob, ok):
    assert _glob_match(path, glob) is ok


def test_source_validation_and_archive_url():
    validate_source("https://github.com/SigmaHQ/sigma", "master")
    validate_source("https://example.org/rules.tar.gz", "x")
    for url, ref in [("http://github.com/SigmaHQ/sigma", "master"), ("https://example.org/rules.zip", "x"),
                     ("file:///etc/passwd", "x"), ("https://github.com/SigmaHQ/sigma", "../../etc")]:
        with pytest.raises(SyncError):
            validate_source(url, ref)
    assert archive_url("https://github.com/SigmaHQ/sigma.git", "r2024-01") == \
        "https://codeload.github.com/SigmaHQ/sigma/tar.gz/r2024-01"


def test_archive_reading_is_bounded_and_selective():
    link = tarfile.TarInfo("sigma-master/rules/link.yml")
    link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
    evil = tarfile.TarInfo("sigma-master/rules/../../evil.yml")
    evil.size = 4
    data = tarball({"rules/cloud/a.yml": "title: a", "rules/windows/deprecated/b.yml": "title: b",
                    "docs/c.yml": "title: c", "rules/d.txt": "x"},
                   extra=[(link, None), (evil, b"x: 1")])
    files = read_archive(data, ["rules/**/*.yml"], ["**/deprecated/**"])
    assert files == {"rules/cloud/a.yml": "title: a"}
    with pytest.raises(SyncError, match="gzip"):
        read_archive(b"\x1f\x8bnot really", ["**"], [])
    assert selected("rules/x.yml", ["rules/**/*.yml"], []) and not selected("rules/x.yml", [], [])


def test_archive_bomb_is_stopped_while_decompressing(monkeypatch):
    from app.services.sigma import sync as sync_mod

    monkeypatch.setattr(sync_mod, "MAX_UNPACKED_BYTES", 2 * 1024 * 1024)
    zeros = tarfile.TarInfo("sigma-master/rules/zeros.yml")
    zeros.size = 50 * 1024 * 1024
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        tar.addfile(zeros, io.BytesIO(b"\0" * zeros.size))
    assert len(buf.getvalue()) < 200 * 1024          # tiny on the wire, 50 MB unpacked
    import tracemalloc
    tracemalloc.start()
    try:
        with pytest.raises(SyncError, match="unpacks to more than 2 MB"):
            read_archive(buf.getvalue(), ["**"], [])
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 16 * 1024 * 1024, f"decompression allocated {peak // (1024 * 1024)} MB"   # stopped early


def test_prepare_filters_by_status_and_level_and_reports_failures():
    files = {
        "rules/a.yml": sigma("A", "00000000-0000-4000-8000-00000000000a", "stable", "high"),
        "rules/b.yml": sigma("B", "00000000-0000-4000-8000-00000000000b", "experimental", "high"),
        "rules/c.yml": sigma("C", "00000000-0000-4000-8000-00000000000c", "stable", "low"),
        "rules/d.yml": sigma("D", "00000000-0000-4000-8000-00000000000d", event="x",
                             extra="\n    requestParameters|base64offset: secret"),
        "rules/e.yml": "title: [unclosed",
    }
    prep = prepare(files, min_status="test", min_level="medium", enable_new=False)
    assert [c.title for c in prep.candidates] == ["A"]
    assert prep.filtered == 2 and {"sigma-00000000-0000-4000-8000-00000000000b",
                                   "sigma-00000000-0000-4000-8000-00000000000c"} <= prep.filtered_uids
    reasons = {f["path"]: f["reason"] for f in prep.failed}
    assert "base64offset" in reasons["rules/d.yml"] and "YAML" in reasons["rules/e.yml"]
    assert prep.candidates[0].rule["enabled"] is False          # enable_new=False
    loose = prepare(files, min_status="experimental", min_level="informational", enable_new=True)
    assert sorted(c.title for c in loose.candidates) == ["A", "B", "C"]


# --------------------------------------------------------------------------- DB


class Upstream:
    """A fake GitHub: commit SHA from api.github.com, the tarball from codeload."""

    def __init__(self):
        self.sha, self.files, self.downloads = "a" * 40, {}, 0

    def transport(self):
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "api.github.com":
                assert request.url.path == "/repos/acme/sigma-rules/commits/main"
                return httpx.Response(200, text=self.sha)
            assert request.url.host == "codeload.github.com"
            assert request.url.path == "/acme/sigma-rules/tar.gz/main"
            self.downloads += 1
            return httpx.Response(200, content=tarball(self.files, prefix="sigma-rules-main"))
        return httpx.MockTransport(handler)


@pytest.fixture
async def env(monkeypatch):
    from sqlalchemy import delete
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    import app.database as database
    from app.config import settings
    from app.deps import create_access_token
    from app.main import app
    from app.models.rule import CorrelationRule
    from app.models.sigma_source import SigmaSource
    from app.services.sigma import sync as sync_mod

    engine = create_async_engine(DB_URL)
    Session = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(database, "AsyncSessionLocal", Session)
    up = Upstream()
    real = sync_mod.sync_source

    async def with_fake_github(db, source, **kw):
        kw.setdefault("transport", up.transport())
        return await real(db, source, **kw)

    monkeypatch.setattr(sync_mod, "sync_source", with_fake_github)
    tag = uuid.uuid4().hex[:8]
    ids = {k: str(uuid.UUID(int=int(tag, 16) * 1000 + i)) for i, k in enumerate("ABCDEFGHI")}
    admin = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1",
                              headers={"Authorization": f"Bearer {create_access_token(settings.ADMIN_USERNAME)}"})
    yield {"up": up, "tag": tag, "ids": ids, "c": admin, "Session": Session}
    await admin.aclose()
    async with Session() as db:
        await db.execute(delete(CorrelationRule).where(CorrelationRule.name.like(f"%{tag}%")))
        await db.execute(delete(SigmaSource).where(SigmaSource.name.like(f"%{tag}%")))
        await db.commit()
    await engine.dispose()


@db_only
async def test_sync_lifecycle(env):
    from sqlalchemy import select

    from app.models.rule import CorrelationRule

    up, tag, ids, c = env["up"], env["tag"], env["ids"], env["c"]
    t = lambda k: f"{tag} rule {k}"  # noqa: E731
    up.files = {
        "rules/cloud/a.yml": sigma(t("A"), ids["A"], "stable", "high", "StopLogging"),
        "rules/cloud/b.yml": sigma(t("B"), ids["B"], "test", "medium", "DeleteTrail"),
        "rules/cloud/c.yml": sigma(t("C"), ids["C"], "experimental", "high", "PutEventSelectors"),
        "rules/cloud/d.yml": sigma(t("D"), ids["D"], event="x", extra="\n    requestParameters|base64offset: s"),
        "rules/windows/deprecated/e.yml": sigma(t("E"), ids["E"]),
        "docs/f.yml": sigma(t("F"), ids["F"]),
    }
    r = await c.post("/detections/sigma/sources", json={"name": f"acme {tag}", "url": "https://github.com/acme/sigma-rules",
                                                        "ref": "main"})
    assert r.status_code == 201, r.text
    sid = r.json()["id"]
    assert (await c.post("/detections/sigma/sources", json={"name": f"bad {tag}", "url": "http://x/y"})).status_code == 422

    # Preview: what would happen, nothing written
    run = (await c.post(f"/detections/sigma/sources/{sid}/sync", json={"dry_run": True})).json()
    assert run["status"] == "ok" and run["dry_run"] is True, run
    changes = {(x["change"], x.get("title")) for x in run["changes"]}
    assert {("new", t("A")), ("new", t("B"))} <= changes and any(ch == "failed" for ch, _ in changes)
    assert run["stats"]["filtered"] == 1 and run["stats"]["files"] == 4   # deprecated/ and docs/ never read
    src = (await c.get("/detections/sigma/sources")).json()["items"]
    src = next(s for s in src if s["id"] == sid)
    assert src["rules"]["total"] == 0 and src["last_revision"] is None

    # Apply: new rules arrive disabled (enable_new defaults to false), owned by the source
    run = (await c.post(f"/detections/sigma/sources/{sid}/sync", json={})).json()
    assert run["stats"]["new"] == 2 and run["revision"] == "a" * 40, run
    async with env["Session"]() as db:
        rules = {r.rule_uid: r for r in (await db.execute(select(CorrelationRule).where(
            CorrelationRule.sigma_source_id == sid))).scalars()}
    a, b = rules[f"sigma-{ids['A']}"], rules[f"sigma-{ids['B']}"]
    assert not a.enabled and not b.enabled and a.source == "sigma" and a.source_document.startswith("title:")

    # Same upstream commit: nothing downloaded
    downloads = up.downloads
    run = (await c.post(f"/detections/sigma/sources/{sid}/sync", json={})).json()
    assert run["status"] == "unchanged" and up.downloads == downloads

    # Analyst tunes: enables B, edits A's logic
    assert (await c.patch(f"/rules/{b.id}/toggle", json={"enabled": True})).status_code == 200
    r = await c.put(f"/rules/{a.id}", json={"severity": "critical"})
    assert r.status_code == 200 and r.json()["local_override"] is True

    # Upstream moves: A and B change, a new rule G arrives
    up.sha = "b" * 40
    up.files["rules/cloud/a.yml"] = sigma(t("A"), ids["A"], "stable", "high", "StopLogging2")
    up.files["rules/cloud/b.yml"] = sigma(t("B"), ids["B"], "test", "medium", "DeleteTrail2")
    up.files["rules/cloud/g.yml"] = sigma(t("G"), ids["G"], "stable", "critical", "CreateTrail")
    run = (await c.post(f"/detections/sigma/sources/{sid}/sync", json={})).json()
    by = {x["title"]: x["change"] for x in run["changes"] if x.get("title")}
    assert by[t("A")] == "kept_local" and by[t("B")] == "updated" and by[t("G")] == "new", run
    async with env["Session"]() as db:
        a2, b2 = await db.get(CorrelationRule, a.id), await db.get(CorrelationRule, b.id)
    assert a2.severity == "critical" and "StopLogging2" not in str(a2.condition)   # local edit kept
    assert b2.enabled is True and "DeleteTrail2" in str(b2.condition)              # update; still enabled
    versions = (await c.get(f"/rules/{b.id}/versions")).json()["items"]
    assert any("Sigma sync" in (v["change_reason"] or "") for v in versions)

    # Reset A: the next sync takes upstream's version
    assert (await c.post(f"/detections/sigma/rules/{a.id}/reset")).status_code == 200
    run = (await c.post(f"/detections/sigma/sources/{sid}/sync", json={})).json()   # same commit, no force
    assert {x["title"]: x["change"] for x in run["changes"] if x.get("title")}[t("A")] == "updated"

    # A's file stops parsing upstream: reported, and A is left exactly as it was
    up.sha = "d" * 40
    good_a = up.files["rules/cloud/a.yml"]
    up.files["rules/cloud/a.yml"] = "title: [broken"
    async with env["Session"]() as db:
        enabled_before = (await db.get(CorrelationRule, a.id)).enabled
    run = (await c.post(f"/detections/sigma/sources/{sid}/sync", json={})).json()
    assert any(x["change"] == "failed" and x["path"] == "rules/cloud/a.yml" for x in run["changes"])
    assert not any(x["change"] == "removed" and x.get("rule_uid") == f"sigma-{ids['A']}" for x in run["changes"])
    async with env["Session"]() as db:
        a3 = await db.get(CorrelationRule, a.id)
    assert a3.enabled == enabled_before and "sigma-sync:removed" not in (a3.tags or [])
    up.files["rules/cloud/a.yml"] = good_a

    # B disappears upstream: disabled, not deleted; comes back: restored
    up.sha = "c" * 40
    del up.files["rules/cloud/b.yml"]
    run = (await c.post(f"/detections/sigma/sources/{sid}/sync", json={})).json()
    removed = [x for x in run["changes"] if x["change"] == "removed"]
    assert [x["rule_uid"] for x in removed] == [f"sigma-{ids['B']}"]
    async with env["Session"]() as db:
        b3 = await db.get(CorrelationRule, b.id)
    assert b3 is not None and b3.enabled is False and "sigma-sync:removed" in b3.tags

    # Unsubscribe: rules stay (disabled), detached from the source
    assert (await c.delete(f"/detections/sigma/sources/{sid}")).status_code == 204
    async with env["Session"]() as db:
        left = (await db.execute(select(CorrelationRule).where(CorrelationRule.name.like(f"%{tag}%")))).scalars().all()
    assert left and all(r.sigma_source_id is None and not r.enabled for r in left)


@db_only
async def test_conflicts_name_clashes_and_admin_only(env):
    from app.config import settings
    from app.deps import create_access_token
    from app.main import app
    from app.models.rule import CorrelationRule

    up, tag, ids, c = env["up"], env["tag"], env["ids"], env["c"]
    async with env["Session"]() as db:
        # A manual Sigma import owns H's id; another rule already has G's title.
        db.add(CorrelationRule(id=uuid.uuid4(), name=f"{tag} manual H", rule_uid=f"sigma-{ids['H']}", source="sigma",
                               condition={"field": "x", "operator": "equals", "value": 1}, enabled=False,
                               alert_title_template="t", alert_description_template="d"))
        db.add(CorrelationRule(id=uuid.uuid4(), name=f"{tag} dup", rule_uid=f"custom-{tag}", source="custom",
                               condition={"field": "x", "operator": "equals", "value": 1}, enabled=False,
                               alert_title_template="t", alert_description_template="d"))
        await db.commit()
    up.files = {"rules/h.yml": sigma(f"{tag} upstream H", ids["H"]),
                "rules/g.yml": sigma(f"{tag} dup", ids["G"]),
                "rules/i.yml": sigma(f"{tag} dup", ids["I"])}
    sid = (await c.post("/detections/sigma/sources", json={
        "name": f"clash {tag}", "url": "https://github.com/acme/sigma-rules", "ref": "main",
        "enable_new": True})).json()["id"]
    run = (await c.post(f"/detections/sigma/sources/{sid}/sync", json={})).json()
    assert run["stats"].get("conflict") == 1 and run["stats"].get("new") == 2, run
    names = sorted(x["title"] for x in run["changes"] if x["change"] == "new")
    assert names == [f"{tag} dup", f"{tag} dup"]  # titles as upstream; stored names are made unique
    rules = (await c.get("/rules")).json()["items"]
    mine = sorted(r["name"] for r in rules if r.get("sigma_source_id") == sid)
    assert len(mine) == 2 and len(set(mine)) == 2 and all(r.startswith(f"{tag} dup [") for r in mine)
    assert all(r["enabled"] for r in rules if r.get("sigma_source_id") == sid)   # enable_new=True

    # I disappears upstream (disabled), then returns with different content: restored and enabled
    up.sha = "e" * 40
    body_i = up.files.pop("rules/i.yml")
    run = (await c.post(f"/detections/sigma/sources/{sid}/sync", json={})).json()
    assert run["stats"].get("removed") == 1, run
    up.sha = "f" * 40
    up.files["rules/i.yml"] = body_i.replace("StopLogging", "StopLoggingAgain")
    run = (await c.post(f"/detections/sigma/sources/{sid}/sync", json={})).json()
    assert run["stats"].get("updated") == 1, run
    back = next(r for r in (await c.get("/rules")).json()["items"] if r.get("rule_uid") == f"sigma-{ids['I']}")
    assert back["enabled"] is True and "sigma-sync:removed" not in (back["tags"] or [])

    async with env["Session"]() as db:
        from app.models.rbac import OrgUser
        db.add(OrgUser(id=str(uuid.uuid4()), org_id="default", username=f"analyst-{tag}", role="analyst"))
        await db.commit()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1",
                                 headers={"Authorization": f"Bearer {create_access_token(f'analyst-{tag}')}"}) as an:
        assert (await an.post(f"/detections/sigma/sources/{sid}/sync", json={})).status_code == 403
        assert (await an.get("/detections/sigma/sources")).status_code == 200
    async with env["Session"]() as db:
        from sqlalchemy import delete
        await db.execute(delete(OrgUser).where(OrgUser.username == f"analyst-{tag}"))
        await db.commit()
    assert settings.ADMIN_USERNAME
