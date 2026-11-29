"""Tenants (organizations) for managed security providers. See app/services/tenancy.py."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.deps import get_current_user
from app.models.rbac import Organization, OrgUser
from app.services.rbac import rbac_service

router = APIRouter(prefix="/tenants", tags=["tenants"])


class TenantIn(BaseModel):
    id: str = Field(..., pattern=r"^[a-z0-9][a-z0-9_-]{0,62}$")
    name: str = Field(..., min_length=1, max_length=255)


def _dict(o: Organization, users: int = 0) -> dict:
    return {"id": o.id, "name": o.name, "slug": o.slug, "users": users,
            "created_at": o.created_at.isoformat() if o.created_at else None}


@router.get("", summary="Tenants this account can see")
async def list_tenants(request: Request, db: AsyncSession = Depends(get_db),
                       _username: str = Depends(get_current_user)) -> dict:
    q = select(Organization).order_by(Organization.name)
    if not getattr(request.state, "provider", True):
        q = q.where(Organization.id == request.state.tenant)
    counts = dict((await db.execute(select(OrgUser.org_id, func.count()).group_by(OrgUser.org_id))).all())
    return {"multi_tenant": settings.MULTI_TENANT, "provider_tenant": settings.PROVIDER_TENANT,
            "current": getattr(request.state, "tenant", None),
            "provider": getattr(request.state, "provider", True),
            "tenants": [_dict(o, counts.get(o.id, 0)) for o in (await db.execute(q)).scalars()]}


@router.post("", status_code=201, summary="Create a tenant (provider admins)")
async def create_tenant(body: TenantIn, request: Request, db: AsyncSession = Depends(get_db),
                        username: str = Depends(get_current_user)) -> dict:
    if not getattr(request.state, "provider", True) or not await rbac_service.has_role(db, username, "admin"):
        raise HTTPException(status_code=403, detail="only provider admins create tenants")
    if body.id in ("*",) or await db.get(Organization, body.id) is not None:
        raise HTTPException(status_code=409, detail="tenant already exists")
    if (await db.execute(select(Organization).where(Organization.name == body.name))).scalars().first():
        raise HTTPException(status_code=409, detail="a tenant with that name exists")
    org = Organization(id=body.id, name=body.name, slug=re.sub(r"[^a-z0-9-]", "-", body.id),
                       created_at=datetime.now(timezone.utc))
    db.add(org)
    await db.commit()
    return _dict(org)
