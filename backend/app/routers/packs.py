"""Content packs: browse the catalog, install / upgrade / uninstall, upload signed packs."""
from __future__ import annotations

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.deps import get_current_user
from app.models.pack import ContentPack
from app.services.packs import installer
from app.services.packs.core import MAX_ARCHIVE_BYTES, PackError, files_from_archive, load_pack, run_pack_tests
from app.services.rbac import rbac_service

router = APIRouter(prefix="/packs", tags=["content-packs"], dependencies=[Depends(get_current_user)])


async def _require_admin(db: AsyncSession = Depends(get_db), username: str = Depends(get_current_user)) -> str:
    if not await rbac_service.has_role(db, username, "admin"):
        raise HTTPException(status_code=403, detail="Admin role required")
    return username


def _installed_dict(row: ContentPack) -> dict:
    return {"version": row.version, "source": row.source, "signed_by": row.signed_by,
            "installed_by": row.installed_by,
            "installed_at": row.installed_at.isoformat() if row.installed_at else None,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None,
            "tests": row.test_report, "digest": row.digest}


@router.get("", summary="Catalog: built-in packs and everything installed")
async def list_packs(db: AsyncSession = Depends(get_db)) -> list:
    installed = {r.id: r for r in (await db.execute(select(ContentPack))).scalars()}
    out = []
    for pack in installer.builtin_by_id().values():
        row = installed.pop(pack.id, None)
        out.append({**pack.summary(), "builtin": True, "installed": _installed_dict(row) if row else None,
                    "update_available": bool(row and row.digest != pack.digest())})
    for row in installed.values():   # uploaded packs
        try:
            summary = load_pack(row.files).summary()
        except PackError:
            summary = {"id": row.id, "name": row.name, "version": row.version}
        out.append({**summary, "builtin": False, "installed": _installed_dict(row), "update_available": False})
    return sorted(out, key=lambda p: p["name"].lower())


@router.post("/{pack_id}/install", summary="Install or upgrade a built-in pack (runs its tests first)")
async def install_builtin(pack_id: str, db: AsyncSession = Depends(get_db),
                          admin: str = Depends(_require_admin)) -> dict:
    pack = installer.builtin_by_id().get(pack_id)
    if pack is None:
        raise HTTPException(status_code=404, detail="No built-in pack with that id")
    try:
        return await installer.install(db, pack, source="builtin", actor=admin)
    except PackError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


@router.post("/{pack_id}/test", summary="Run a built-in pack's tests without installing it")
async def test_builtin(pack_id: str, _admin: str = Depends(_require_admin)) -> dict:
    pack = installer.builtin_by_id().get(pack_id)
    if pack is None:
        raise HTTPException(status_code=404, detail="No built-in pack with that id")
    return (await run_pack_tests(pack)).as_dict()


@router.post("/upload", summary="Upload a signed pack (.tar.gz or .zip), test it and install it")
async def upload(file: UploadFile = File(...), db: AsyncSession = Depends(get_db),
                 admin: str = Depends(_require_admin)) -> dict:
    data = await file.read(MAX_ARCHIVE_BYTES + 1)
    try:
        pack = load_pack(files_from_archive(data))
        if pack.id in installer.builtin_by_id():
            raise PackError(f"{pack.id!r} is a built-in pack id; upgrade built-in packs with the image")
        signer = installer.check_signature(pack)
        return await installer.install(db, pack, source="upload", actor=admin, signed_by=signer)
    except PackError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


@router.delete("/{pack_id}", summary="Uninstall (parsers removed; rules and playbooks disabled, history kept)")
async def uninstall(pack_id: str, db: AsyncSession = Depends(get_db), _admin: str = Depends(_require_admin)) -> dict:
    try:
        return await installer.uninstall(db, pack_id)
    except PackError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None
