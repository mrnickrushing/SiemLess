"""
Sigma rule sources: keep SiemLess in step with SigmaHQ (or any Sigma rule repository).

A source is a GitHub repository or a ``.tar.gz`` URL plus filters: which paths
to read, the lowest Sigma ``status`` and ``level`` to import, and whether new
rules arrive enabled. A sync:

1. finds the upstream revision (the commit SHA for GitHub, else the archive's
   SHA-256) and does nothing more when it has not moved;
2. downloads the archive with size, file-count and path checks, and reads only
   the YAML files the source's include/exclude globs select;
3. converts every file with the same converter as manual Sigma import, in a
   worker thread;
4. compares the result with the rules this source already owns:

   * **new**: imported, enabled only if the source says so;
   * **updated**: the upstream file changed, so the rule's logic is replaced and
     a rule version is recorded. Whether the rule is enabled, and its
     suppressions, are kept;
   * **kept_local**: the upstream file changed but an analyst edited the rule
     here, so the local version stays and the run reports it;
   * **removed**: gone upstream, deprecated, or now outside the filters, so
     the rule is disabled, never deleted, and its alert history stays;
   * **failed**: the file no longer converts, so any existing rule is left as
     it was;
   * **conflict**: the rule id already belongs to another source or to a
     non-Sigma rule, so nothing is overwritten.

A dry run computes the same report without writing anything.
"""
from __future__ import annotations

import asyncio
import fnmatch
import gzip
import hashlib
import io
import logging
import re
import tarfile
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

import httpx
from sqlalchemy import func, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.logsafe import log_safe
from app.models.rule import CorrelationRule
from app.models.sigma_source import SigmaSource, SigmaSyncRun
from app.services.sigma.converter import SigmaConversionError, load_documents, sigma_to_rules

logger = logging.getLogger(__name__)

STATUS_ORDER = {"experimental": 0, "test": 1, "stable": 2}
LEVEL_ORDER = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
DEFAULT_INCLUDE = ["rules/**/*.yml"]
DEFAULT_EXCLUDE = ["**/deprecated/**", "**/unsupported/**"]

MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_UNPACKED_BYTES = 256 * 1024 * 1024
MAX_MEMBERS = 60_000
MAX_FILE_BYTES = 1024 * 1024
MAX_SELECTED_FILES = 20_000
MAX_LISTED_CHANGES = 2_000

_GITHUB = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100}?)(?:\.git)?/?$")
_REF = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
_SHA = re.compile(r"^[0-9a-f]{40}$")


class SyncError(RuntimeError):
    """A sync could not run; the message is safe to show and store."""


# ---------------------------------------------------------------------------
# Upstream: where to download from, which revision it is, and the files in it
# ---------------------------------------------------------------------------

def validate_source(url: str, ref: str) -> None:
    if not (_GITHUB.match(url or "") or (url or "").startswith("https://")):
        raise SyncError("url must be https://github.com/<owner>/<repo> or an https:// .tar.gz archive")
    if not _GITHUB.match(url) and not url.split("?", 1)[0].endswith((".tar.gz", ".tgz")):
        raise SyncError("a non-GitHub url must point to a .tar.gz archive")
    if not _REF.match(ref or "") or ".." in ref:
        raise SyncError("ref must be a branch, tag or commit name")


def archive_url(url: str, ref: str) -> str:
    m = _GITHUB.match(url)
    if m:
        return f"https://codeload.github.com/{m.group(1)}/{m.group(2)}/tar.gz/{ref}"
    return url


async def upstream_revision(client: httpx.AsyncClient, url: str, ref: str) -> Optional[str]:
    """The commit SHA of ``ref`` for a GitHub source (None if unknown; the archive hash is used then)."""
    m = _GITHUB.match(url)
    if not m:
        return None
    try:
        resp = await client.get(f"https://api.github.com/repos/{m.group(1)}/{m.group(2)}/commits/{ref}",
                                headers={"Accept": "application/vnd.github.sha"})
    except httpx.HTTPError:
        return None
    sha = resp.text.strip() if resp.status_code == 200 else ""
    return sha if _SHA.match(sha) else None


async def download(client: httpx.AsyncClient, url: str) -> bytes:
    buf = bytearray()
    async with client.stream("GET", url) as resp:
        if resp.status_code != 200:
            raise SyncError(f"download failed: HTTP {resp.status_code} from {url[:200]}")
        async for chunk in resp.aiter_bytes():
            buf.extend(chunk)
            if len(buf) > MAX_ARCHIVE_BYTES:
                raise SyncError(f"archive is larger than {MAX_ARCHIVE_BYTES // (1024 * 1024)} MB")
    if not str(resp.url).startswith("https://"):
        raise SyncError("download was redirected away from https")
    return bytes(buf)


def _glob_match(path: str, pattern: str) -> bool:
    """fnmatch with ``**`` matching any number of directories (``*`` stays within one)."""
    p_parts, g_parts = path.split("/"), pattern.split("/")

    def match(i: int, j: int) -> bool:
        while j < len(g_parts):
            if g_parts[j] == "**":
                return any(match(k, j + 1) for k in range(i, len(p_parts) + 1))
            if i >= len(p_parts) or not fnmatch.fnmatchcase(p_parts[i], g_parts[j]):
                return False
            i, j = i + 1, j + 1
        return i == len(p_parts)

    return match(0, 0)


def selected(path: str, include: list[str], exclude: list[str]) -> bool:
    return any(_glob_match(path, g) for g in include) and not any(_glob_match(path, g) for g in exclude)


class _Bounded(io.RawIOBase):
    """Reads a (possibly gzipped) stream and fails once more than ``limit`` bytes come out of it,
    so a small archive cannot expand into gigabytes in memory (a decompression bomb)."""

    def __init__(self, inner, limit: int):
        self.inner, self.limit, self.count = inner, limit, 0

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:
        chunk = self.inner.read(min(len(b), 1024 * 1024))
        self.count += len(chunk)
        if self.count > self.limit:
            raise SyncError(f"archive unpacks to more than {self.limit // (1024 * 1024)} MB")
        b[:len(chunk)] = chunk
        return len(chunk)


def read_archive(data: bytes, include: list[str], exclude: list[str]) -> dict[str, str]:
    """Selected YAML files of a .tar.gz, keyed by repository-relative path.

    GitHub archives put everything under one ``<repo>-<ref>/`` directory; that
    first component is dropped. Links, devices and paths escaping the archive
    are skipped, and the unpacked size and member count are bounded.
    """
    inner = gzip.GzipFile(fileobj=io.BytesIO(data)) if data[:2] == b"\x1f\x8b" else io.BytesIO(data)
    stream = io.BufferedReader(_Bounded(inner, MAX_UNPACKED_BYTES))
    files: dict[str, str] = {}
    try:
        # Stream mode ("r|"): members are read in order, never seeking, and every byte counted.
        with tarfile.open(fileobj=stream, mode="r|") as tar:
            for n, member in enumerate(tar):
                if n >= MAX_MEMBERS:
                    raise SyncError(f"archive has more than {MAX_MEMBERS} entries")
                if not member.isfile():
                    continue
                parts = member.name.replace("\\", "/").split("/")
                parts = parts[1:] if len(parts) > 1 else parts
                if not parts or any(p in ("", ".", "..") for p in parts):
                    continue
                path = "/".join(parts)
                if not path.endswith((".yml", ".yaml")) or not selected(path, include, exclude):
                    continue
                if member.size > MAX_FILE_BYTES:
                    continue
                fh = tar.extractfile(member)
                if fh is None:
                    continue
                try:
                    files[path] = fh.read().decode("utf-8")
                except UnicodeDecodeError:
                    continue
                if len(files) > MAX_SELECTED_FILES:
                    raise SyncError(f"more than {MAX_SELECTED_FILES} rule files selected; narrow 'include'")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise SyncError(f"unreadable archive (not a gzip'd tar?): {exc}") from None
    return files


# ---------------------------------------------------------------------------
# Planning: what each upstream file becomes (pure; runs in a worker thread)
# ---------------------------------------------------------------------------

@dataclass
class Candidate:
    path: str
    file_hash: str
    rule: dict
    title: str
    warnings: list[str]
    level: str
    status: str
    body: str = ""
    rules_in_file: int = 1


@dataclass
class Prepared:
    candidates: list[Candidate] = field(default_factory=list)
    failed: list[dict] = field(default_factory=list)       # {path, title, rule_uid?, reason}
    filtered_uids: set[str] = field(default_factory=set)   # rule ids the filters now exclude
    filtered: int = 0
    files: int = 0


def _uid_for(doc: dict) -> Optional[str]:
    custom = doc.get("siemless") if isinstance(doc.get("siemless"), dict) else {}
    if custom.get("rule_uid"):
        return str(custom["rule_uid"])[:100]
    return f"sigma-{doc['id']}"[:100] if doc.get("id") else None


def prepare(files: dict[str, str], *, min_status: str, min_level: str, enable_new: bool) -> Prepared:
    out = Prepared(files=len(files))
    min_s, min_l = STATUS_ORDER.get(min_status, 1), LEVEL_ORDER.get(min_level, 2)
    for path in sorted(files):
        body = files[path]
        file_hash = hashlib.sha256(body.encode()).hexdigest()
        try:
            docs = load_documents(body)
        except SigmaConversionError as exc:
            out.failed.append({"path": path, "title": path.rsplit("/", 1)[-1], "reason": str(exc)[:300]})
            continue
        rules = [d for d in docs if "correlation" not in d]
        head = rules[0] if rules else (docs[0] if docs else {})
        status = str(head.get("status") or "experimental").lower()
        level = str(head.get("level") or "medium").lower()
        if (status not in STATUS_ORDER or STATUS_ORDER[status] < min_s
                or LEVEL_ORDER.get(level, 2) < min_l):
            out.filtered += 1
            out.filtered_uids.update(u for u in (_uid_for(d) for d in docs) if u)
            continue
        try:
            converted = sigma_to_rules(body, enable=enable_new)
        except SigmaConversionError as exc:
            out.failed.append({"path": path, "title": str(head.get("title") or path)[:255],
                               "rule_uid": _uid_for(head), "reason": str(exc)[:300]})
            continue
        for conv in converted:
            out.candidates.append(Candidate(path=path, file_hash=file_hash, rule=dict(conv.rule),
                                            title=conv.rule["name"], warnings=conv.warnings[:5],
                                            level=level, status=status, body=body,
                                            rules_in_file=len(converted)))
    return out


# ---------------------------------------------------------------------------
# Comparing with the database, and applying
# ---------------------------------------------------------------------------

@dataclass
class Report:
    changes: list[dict] = field(default_factory=list)
    stats: dict[str, int] = field(default_factory=dict)

    def add(self, change: str, **entry: Any) -> None:
        self.stats[change] = self.stats.get(change, 0) + 1
        if change != "unchanged" and len(self.changes) < MAX_LISTED_CHANGES:
            self.changes.append({"change": change, **entry})


_LOGIC_FIELDS = ("description", "severity", "category", "condition", "threshold", "time_window",
                 "mitre_tactic", "mitre_technique", "mitre_techniques", "alert_title_template",
                 "alert_description_template", "tags")


def _unique_name(wanted: str, uid: str, taken: set[str]) -> str:
    """Rule names are unique; SigmaHQ titles are not always, so a clash gets the rule id appended."""
    name = wanted[:255]
    if name in taken:
        name = f"{wanted[:200]} [{uid[-12:]}]"
    taken.add(name)
    return name


async def reconcile(db: AsyncSession, source: SigmaSource, prep: Prepared, *, apply: bool,
                    actor: str) -> Report:
    from app.routers.rules import _record_rule_version

    report = Report()
    report.stats.update(files=prep.files, filtered=prep.filtered)
    now = datetime.now(timezone.utc)
    owned = {r.rule_uid: r for r in (await db.execute(
        select(CorrelationRule).where(CorrelationRule.sigma_source_id == source.id))).scalars()}
    wanted_uids = [c.rule["rule_uid"] for c in prep.candidates]
    others: dict[str, CorrelationRule] = {}
    for i in range(0, len(wanted_uids), 1000):
        for r in (await db.execute(select(CorrelationRule).where(
                CorrelationRule.rule_uid.in_(wanted_uids[i:i + 1000]),
                or_(CorrelationRule.sigma_source_id.is_(None),
                    CorrelationRule.sigma_source_id != source.id)))).scalars():
            others[r.rule_uid] = r

    seen: set[str] = set()
    names_taken: set[str] = set((await db.execute(select(CorrelationRule.name))).scalars()) if apply else set()
    for c in prep.candidates:
        uid = c.rule["rule_uid"]
        if uid in seen:
            continue
        seen.add(uid)
        entry = {"rule_uid": uid, "title": c.title, "path": c.path, "level": c.level, "status": c.status}
        rule = owned.get(uid)
        if rule is None and uid in others:
            report.add("conflict", **entry, reason="a rule with this id exists outside this source")
            continue
        if rule is None:
            report.add("new", **entry, enabled=bool(c.rule.get("enabled")), warnings=c.warnings)
            if apply:
                data = dict(c.rule)
                data["name"] = _unique_name(data["name"], uid, names_taken)
                data.update(source="sigma", sigma_source_id=source.id, upstream_hash=c.file_hash,
                            upstream_path=c.path, local_override=False,
                            source_document=c.body if c.rules_in_file == 1 else None)
                db.add(CorrelationRule(id=uuid.uuid4(), **data))
            continue
        if rule.upstream_hash == c.file_hash:
            if not rule.enabled and rule.upstream_hash and _removed_by_sync(rule):
                # Came back upstream after a removal: enable again only if the source enables new rules.
                report.add("restored", **entry)
                if apply:
                    rule.enabled = bool(c.rule.get("enabled"))
                    rule.tags = [t for t in (rule.tags or []) if t != "sigma-sync:removed"]
            else:
                report.add("unchanged", **entry)
            if apply and rule.upstream_path != c.path:
                rule.upstream_path = c.path
            continue
        if rule.local_override:
            report.add("kept_local", **entry, id=str(rule.id),
                       reason="edited in SiemLess; upstream changed (reset the rule to take the update)")
            continue
        report.add("updated", **entry, id=str(rule.id))
        if apply:
            was_removed = _removed_by_sync(rule)  # before the upstream tags replace the marker
            for k in _LOGIC_FIELDS:
                if k in c.rule:
                    setattr(rule, k, c.rule[k])
            rule.upstream_hash, rule.updated_at, rule.source = c.file_hash, now, "sigma"
            if c.rules_in_file == 1:
                rule.source_document = c.body
            rule.upstream_path = c.path
            if was_removed:
                rule.tags = [t for t in (rule.tags or []) if t != "sigma-sync:removed"]
                rule.enabled = bool(c.rule.get("enabled"))
            await _record_rule_version(db, rule, actor, "Sigma sync: upstream rule changed")

    failed_uids, failed_paths = set(), set()
    for f in prep.failed:
        if f.get("rule_uid"):
            failed_uids.add(f["rule_uid"])
        failed_paths.add(f["path"])
        report.add("failed", **f)
    for uid, rule in owned.items():
        if uid in seen or uid in failed_uids or (rule.upstream_path and rule.upstream_path in failed_paths):
            continue          # a file that no longer converts leaves its rule as it was
        if _removed_by_sync(rule) and not rule.enabled:
            continue
        reason = ("outside the source's status/level filters" if uid in prep.filtered_uids
                  else "no longer in the upstream repository")
        report.add("removed", rule_uid=uid, title=rule.name, id=str(rule.id), reason=reason)
        if apply:
            rule.enabled = False
            rule.tags = list(dict.fromkeys([*(rule.tags or []), "sigma-sync:removed"]))
            rule.updated_at = now
            await _record_rule_version(db, rule, actor, f"Sigma sync: disabled ({reason})")
    return report


def _removed_by_sync(rule: CorrelationRule) -> bool:
    return "sigma-sync:removed" in (rule.tags or [])


# ---------------------------------------------------------------------------
# A whole sync
# ---------------------------------------------------------------------------

async def sync_source(db: AsyncSession, source: SigmaSource, *, dry_run: bool = False, actor: str = "system",
                      force: bool = False, transport: Optional[httpx.AsyncBaseTransport] = None,
                      files: Optional[dict[str, str]] = None, revision: Optional[str] = None) -> SigmaSyncRun:
    """Run one sync (``files``/``revision`` bypass the download: tests and local checkouts)."""
    source_id = source.id  # attributes expire on rollback; never touch them after one
    run = SigmaSyncRun(id=str(uuid.uuid4()), source_id=source_id, dry_run=dry_run, status="running",
                       triggered_by=actor[:255], started_at=datetime.now(timezone.utc))
    try:
        if not dry_run and db.bind is not None and db.bind.dialect.name == "postgresql":
            got = (await db.execute(text("SELECT pg_try_advisory_xact_lock(hashtext(:k))"),
                                    {"k": f"sigma-sync:{source.id}"})).scalar()
            if not got:
                raise SyncError("another sync of this source is running")
        if files is None:
            validate_source(source.url, source.ref)
            async with httpx.AsyncClient(timeout=120.0, transport=transport, follow_redirects=True,
                                         headers={"User-Agent": "siemless-sigma-sync"}) as client:
                revision = await upstream_revision(client, source.url, source.ref)
                if revision and revision == source.last_revision and not force and not dry_run:
                    run.status, run.revision, run.stats = "unchanged", revision, {}
                    return await _finish(db, source_id, run, dry_run)
                data = await download(client, archive_url(source.url, source.ref))
            revision = revision or "sha256:" + hashlib.sha256(data).hexdigest()
            files = await asyncio.to_thread(read_archive, data, list(source.include or DEFAULT_INCLUDE),
                                            list(source.exclude or []))
        if not files:
            raise SyncError("no rule files matched the source's include/exclude globs")
        prep = await asyncio.to_thread(prepare, files, min_status=source.min_status,
                                       min_level=source.min_level, enable_new=source.enable_new)
        report = await reconcile(db, source, prep, apply=not dry_run, actor=f"sigma-sync:{actor}"[:255])
        run.status, run.revision = "ok", revision
        run.stats, run.changes = report.stats, report.changes
    except SyncError as exc:
        await db.rollback()
        run.status, run.error = "failed", str(exc)[:1000]
    except Exception as exc:  # unexpected: keep the message short and out of the response body
        await db.rollback()
        logger.exception("Sigma sync of source %s failed", log_safe(source_id, 40))
        run.status, run.error = "failed", f"internal error ({type(exc).__name__})"
    return await _finish(db, source_id, run, dry_run)


async def _finish(db: AsyncSession, source_id: str, run: SigmaSyncRun, dry_run: bool) -> SigmaSyncRun:
    run.finished_at = datetime.now(timezone.utc)
    source = await db.get(SigmaSource, source_id)
    if not dry_run and source is not None:
        source.last_synced_at = run.finished_at
        if run.status in ("ok", "unchanged"):
            source.last_revision, source.last_error = run.revision, None
        else:
            source.last_error = run.error
    db.add(run)
    await db.commit()
    if not dry_run and run.status == "ok":
        try:
            from app.services.correlation import correlation_engine
            await correlation_engine.load_rules(db)
        except Exception as exc:  # the periodic reload picks the rules up
            logger.warning("Rule reload after Sigma sync failed: %s", log_safe(exc, 200))
    logger.info("Sigma sync %s (%s): %s %s", log_safe(source_id, 40), "dry run" if dry_run else "applied",
                run.status, log_safe(run.stats or {}, 300))
    return run


async def due_sources(db: AsyncSession, now: Optional[datetime] = None) -> list[str]:
    now = now or datetime.now(timezone.utc)
    rows = (await db.execute(select(SigmaSource).where(SigmaSource.enabled.is_(True)))).scalars().all()
    return [s.id for s in rows
            if s.last_synced_at is None or now - s.last_synced_at >= timedelta(hours=max(1, s.interval_hours))]


async def sync_loop(interval_seconds: int = 900) -> None:
    """Sync every enabled source whose interval has passed (checked every 15 minutes)."""
    from app.database import AsyncSessionLocal

    while True:
        await asyncio.sleep(interval_seconds)
        try:
            async with AsyncSessionLocal() as db:
                ids = await due_sources(db)
            for sid in ids:
                async with AsyncSessionLocal() as db:
                    source = await db.get(SigmaSource, sid)
                    if source is not None:
                        await sync_source(db, source, actor="scheduler")
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Sigma sync loop failed: %s", log_safe(exc, 300))


def count_rules_query(source_id: str):
    return select(func.count()).select_from(CorrelationRule).where(CorrelationRule.sigma_source_id == source_id)
