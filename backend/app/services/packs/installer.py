"""
Install, upgrade and uninstall content packs.

* A pack installs only if its own tests pass (every rule fires on its
  should-fire samples and stays quiet on the rest; every playbook passes).
* Uploaded packs must carry a valid Ed25519 signature from a key in
  ``PACK_TRUSTED_KEYS`` unless ``PACKS_ALLOW_UNSIGNED`` is set. Built-in packs
  ship inside the image and are trusted.
* Rules arrive enabled (analysts expect a detection pack to detect); playbooks
  arrive in dry-run, like every new playbook.
* Uninstalling removes the parsers and disables (does not delete) the pack's
  rules and playbooks, so alerts and runs they produced keep their history.
* The installed set lives in the database; every replica reloads its parser
  registry from it (``sync_registry``), so an install on one replica reaches all.
"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.pack import ContentPack
from app.models.rule import CorrelationRule
from app.models.soar import Playbook
from app.services.packs.core import Pack, PackError, builtin_packs, load_pack, run_pack_tests, verify
from app.services.packs.parsers import registry

from app.logsafe import log_safe

logger = logging.getLogger(__name__)


def trusted_keys() -> list[str]:
    return [k.strip() for k in (settings.PACK_TRUSTED_KEYS or "").split(",") if k.strip()]


def builtin_by_id() -> dict[str, Pack]:
    return {p.id: p for p in builtin_packs()}


def check_signature(pack: Pack) -> Optional[str]:
    signer = verify(pack.files, trusted_keys())
    if signer is None and not settings.PACKS_ALLOW_UNSIGNED:
        raise PackError("pack is not signed by a trusted key (PACK_TRUSTED_KEYS); "
                        "sign it with `python -m app.cli.packs sign` or set PACKS_ALLOW_UNSIGNED=true")
    return signer


async def install(db: AsyncSession, pack: Pack, *, source: str, actor: str,
                  signed_by: Optional[str] = None) -> dict:
    report = await run_pack_tests(pack)
    if not report.ok:
        failed = [f"{r.rule}: {r.name}" for r in report.results if not r.passed]
        failed += [f"{r.playbook}: {r.name}" for r in report.playbook_results if not r.passed]
        raise PackError("pack tests failed; not installed: " + "; ".join(report.problems + failed)[:1500])

    now = datetime.now(timezone.utc)
    # Ids must not collide with another pack's or with built-in content.
    for spec in pack.rules:
        other = (await db.execute(select(CorrelationRule).where(CorrelationRule.rule_uid == spec.id))).scalars().first()
        if other is not None and other.pack_id != pack.id:
            raise PackError(f"rule id {spec.id!r} already exists outside this pack")
    for spec in pack.playbooks:
        other = (await db.execute(select(Playbook).where(Playbook.playbook_uid == spec.id))).scalars().first()
        if other is not None and other.pack_id != pack.id:
            raise PackError(f"playbook id {spec.id!r} already exists outside this pack")

    row = await db.get(ContentPack, pack.id)
    previous_version = row.version if row else None
    if row is None:
        row = ContentPack(id=pack.id, installed_at=now)
        db.add(row)
    row.name, row.version, row.source = pack.manifest.name, pack.manifest.version, source
    row.files, row.digest, row.signed_by = pack.files, pack.digest(), signed_by
    row.test_report, row.installed_by, row.updated_at, row.enabled = report.as_dict(), actor, now, True

    rule_ids = set()
    for spec in pack.rules:
        rule_ids.add(spec.id)
        kwargs = {**spec.to_rule_kwargs(), "source": "pack", "pack_id": pack.id}
        rule = (await db.execute(select(CorrelationRule).where(CorrelationRule.rule_uid == spec.id))).scalars().first()
        if rule is None:
            db.add(CorrelationRule(id=uuid.uuid4(), **kwargs))
        else:
            for k, v in kwargs.items():
                setattr(rule, k, v)
            rule.enabled = True
    for rule in (await db.execute(select(CorrelationRule).where(CorrelationRule.pack_id == pack.id))).scalars():
        if rule.rule_uid not in rule_ids:
            rule.enabled = False  # removed from the pack in this version

    pb_ids = set()
    for spec in pack.playbooks:
        pb_ids.add(spec.id)
        kwargs = {**spec.to_model_kwargs(), "source": "pack", "pack_id": pack.id}
        pb = (await db.execute(select(Playbook).where(Playbook.playbook_uid == spec.id))).scalars().first()
        if pb is None:
            db.add(Playbook(id=str(uuid.uuid4()), enabled=True, mode="dry_run", **kwargs))
        else:
            for k in ("name", "description", "trigger_type", "trigger_config", "steps", "meta", "source", "pack_id"):
                if k in kwargs:
                    setattr(pb, k, kwargs[k])
            pb.enabled = True
            pb.updated_at, pb.updated_by = now, f"pack:{pack.id}"
    for pb in (await db.execute(select(Playbook).where(Playbook.pack_id == pack.id))).scalars():
        if pb.playbook_uid not in pb_ids:
            pb.enabled = False

    await db.commit()
    registry.set_pack(pack.id, pack.parsers)
    await _reload_rules(db)
    logger.info("Content pack %s %s installed by %s (%s)", log_safe(pack.id, 80), log_safe(pack.manifest.version, 40),
                log_safe(actor, 120), f"upgraded from {log_safe(previous_version, 40)}" if previous_version else "new")
    return {"installed": pack.id, "version": pack.manifest.version, "previous_version": previous_version,
            "rules": sorted(rule_ids), "playbooks": sorted(pb_ids), "parsers": [p.id for p in pack.parsers],
            "tests": report.as_dict()}


async def uninstall(db: AsyncSession, pack_id: str) -> dict:
    row = await db.get(ContentPack, pack_id)
    if row is None:
        raise PackError(f"pack {pack_id!r} is not installed")
    disabled_rules = disabled_pbs = 0
    for rule in (await db.execute(select(CorrelationRule).where(CorrelationRule.pack_id == pack_id))).scalars():
        rule.enabled = False
        disabled_rules += 1
    for pb in (await db.execute(select(Playbook).where(Playbook.pack_id == pack_id))).scalars():
        pb.enabled = False
        disabled_pbs += 1
    await db.delete(row)
    await db.commit()
    registry.remove_pack(pack_id)
    await _reload_rules(db)
    return {"uninstalled": pack_id, "rules_disabled": disabled_rules, "playbooks_disabled": disabled_pbs}


async def sync_registry(db: AsyncSession) -> list[str]:
    """Load every installed pack's parsers into this process (startup, and periodically)."""
    rows = (await db.execute(select(ContentPack).where(ContentPack.enabled == True))).scalars().all()  # noqa: E712
    packs = {}
    for row in rows:
        try:
            packs[row.id] = load_pack(row.files).parsers
        except PackError as exc:
            logger.error("Installed pack %s no longer loads: %s", log_safe(row.id, 80), log_safe(exc, 300))
    registry.replace_all(packs)
    return sorted(packs)


async def auto_install(db: AsyncSession, ids: list[str]) -> None:
    """Install (or upgrade) the named built-in packs at start-up (PACKS_AUTO_INSTALL)."""
    catalog = builtin_by_id()
    for pid in ids:
        pack = catalog.get(pid)
        if pack is None:
            logger.warning("PACKS_AUTO_INSTALL: no built-in pack %s", log_safe(pid, 80))
            continue
        row = await db.get(ContentPack, pid)
        if row is not None and row.digest == pack.digest():
            continue
        try:
            await install(db, pack, source="builtin", actor="system:auto-install")
        except PackError as exc:
            logger.error("Auto-install of %s failed: %s", log_safe(pid, 80), log_safe(exc, 300))


async def _reload_rules(db: AsyncSession) -> None:
    try:
        from app.services.correlation import correlation_engine
        await correlation_engine.load_rules(db)
    except Exception as exc:  # the periodic reload will pick them up
        logger.warning("Rule reload after pack change failed: %s", exc)
