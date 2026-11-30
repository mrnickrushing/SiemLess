"""
SCIM 2.0 user provisioning (RFC 7643/7644) for Okta, Microsoft Entra ID, OneLogin, JumpCloud.

Base URL: ``https://<siemless>/api/v1/scim/v2``. Authenticate with an API token
of scope ``scim`` (it can reach nothing but these endpoints). Users are
``org_users`` rows. Deactivating a user (``active: false``) blocks sign-in and,
within 30 seconds, any session or API token they already hold. Provisioned
users sign in through SSO; their role is ``RBAC_DEFAULT_ROLE`` unless the IdP
sends a ``roles`` value of ``admin``, ``analyst`` or ``readonly``.
"""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.deps import get_principal
from app.models.rbac import OrgUser
from app.services.rbac import _ROLE_LEVELS

USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"
PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
SCIM_JSON = "application/scim+json"
MAX_COUNT = 200


async def require_scim(principal=Depends(get_principal), db: AsyncSession = Depends(get_db)):
    if principal.scope not in ("scim", "full"):
        raise _ScimError(403, "token scope does not allow SCIM")
    if principal.scope == "full":
        from app.services.rbac import rbac_service
        if not await rbac_service.has_role(db, principal.username, "admin"):
            raise _ScimError(403, "SCIM needs a scim-scoped token or an admin")
    return principal


router = APIRouter(prefix="/scim/v2", tags=["scim"], dependencies=[Depends(require_scim)])


class _ScimError(Exception):
    def __init__(self, status: int, detail: str, scim_type: Optional[str] = None):
        self.status, self.detail, self.scim_type = status, detail, scim_type


def scim_error_response(exc: _ScimError) -> JSONResponse:
    body = {"schemas": [ERROR_SCHEMA], "status": str(exc.status), "detail": exc.detail}
    if exc.scim_type:
        body["scimType"] = exc.scim_type
    return JSONResponse(status_code=exc.status, content=body, media_type=SCIM_JSON)


def _resp(body: Any, status: int = 200) -> JSONResponse:
    return JSONResponse(status_code=status, content=body, media_type=SCIM_JSON)


def _location(request: Request, uid: str) -> str:
    return str(request.base_url).rstrip("/") + f"/api/v1/scim/v2/Users/{uid}"


def to_scim(u: OrgUser, request: Request) -> dict:
    given, _, family = (u.display_name or "").partition(" ")
    return {
        "schemas": [USER_SCHEMA],
        "id": u.id,
        "externalId": u.external_id,
        "userName": u.username,
        "displayName": u.display_name or u.username,
        "name": {"givenName": given or None, "familyName": family or None, "formatted": u.display_name},
        "emails": [{"value": u.email, "primary": True, "type": "work"}] if u.email else [],
        "active": bool(u.active),
        "roles": [{"value": u.role, "primary": True}],
        "meta": {
            "resourceType": "User",
            "created": u.created_at.isoformat() if u.created_at else None,
            "lastModified": (u.updated_at or u.created_at).isoformat() if (u.updated_at or u.created_at) else None,
            "location": _location(request, u.id),
        },
    }


def _apply(u: OrgUser, data: dict, replace: bool) -> None:
    """Apply SCIM user attributes (full replace for PUT, partial for PATCH value objects)."""
    def has(k): return k in data
    if has("userName") and data["userName"]:
        u.username = str(data["userName"])[:255]
    if has("externalId") or replace:
        u.external_id = (str(data["externalId"])[:255] if data.get("externalId") else None)
    name = data.get("name") or {}
    display = data.get("displayName") or name.get("formatted") or \
        " ".join(p for p in (name.get("givenName"), name.get("familyName")) if p) or None
    if display or replace:
        u.display_name = display[:255] if display else None
    if has("emails") or replace:
        emails = data.get("emails") or []
        primary = next((e for e in emails if e.get("primary")), emails[0] if emails else None)
        u.email = primary.get("value")[:500] if primary and primary.get("value") else None
    if has("active"):
        u.active = _bool(data["active"])
    elif replace:
        u.active = True
    roles = [r.get("value") if isinstance(r, dict) else r for r in data.get("roles") or []]
    role = next((r for r in roles if r in _ROLE_LEVELS), None)
    if role:
        u.role = role
    u.updated_at = datetime.now(timezone.utc)


def _bool(v: Any) -> bool:
    return v if isinstance(v, bool) else str(v).strip().lower() in ("true", "1", "yes")


_FILTER = re.compile(r'^\s*(userName|externalId|emails(?:\.value)?|id)\s+eq\s+"([^"]{1,500})"\s*$', re.I)


@router.get("/ServiceProviderConfig")
async def service_provider_config() -> JSONResponse:
    return _resp({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": {"supported": True}, "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": True, "maxResults": MAX_COUNT}, "changePassword": {"supported": False},
        "sort": {"supported": False}, "etag": {"supported": False},
        "authenticationSchemes": [{"type": "oauthbearertoken", "name": "Bearer token",
                                   "description": "SiemLess API token with scope 'scim'", "primary": True}],
    })


@router.get("/ResourceTypes")
async def resource_types() -> JSONResponse:
    return _resp({"schemas": [LIST_SCHEMA], "totalResults": 1, "Resources": [{
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": "User", "name": "User",
        "endpoint": "/Users", "schema": USER_SCHEMA}]})


def _org_scope(q):
    """A customer's SCIM client only provisions its own organization."""
    from app.services import tenancy
    t = tenancy.current()
    return q if t in (None, tenancy.ALL) else q.where(OrgUser.org_id == t)


@router.get("/Users")
async def list_users(
    request: Request,
    filter: Optional[str] = Query(None, max_length=600),
    startIndex: int = Query(1, ge=1),
    count: int = Query(100, ge=0),
    db: AsyncSession = Depends(get_db),
) -> JSONResponse:
    q = _org_scope(select(OrgUser).where(OrgUser.deleted_at.is_(None)))
    if filter:
        m = _FILTER.match(filter)
        if not m:
            raise _ScimError(400, 'only "<attr> eq \\"value\\"" filters on userName, externalId, emails, id',
                             "invalidFilter")
        attr, value = m.group(1).lower(), m.group(2)
        col = {"username": OrgUser.username, "externalid": OrgUser.external_id, "id": OrgUser.id}.get(attr, OrgUser.email)
        q = q.where(func.lower(col) == value.lower()) if col is not OrgUser.id else q.where(col == value)
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar() or 0
    count = min(count, MAX_COUNT)
    rows = (await db.execute(q.order_by(OrgUser.created_at, OrgUser.id).offset(startIndex - 1).limit(count))).scalars()
    resources = [to_scim(u, request) for u in rows]
    return _resp({"schemas": [LIST_SCHEMA], "totalResults": total, "startIndex": startIndex,
                  "itemsPerPage": len(resources), "Resources": resources})


async def _get(db: AsyncSession, uid: str) -> OrgUser:
    u = (await db.execute(_org_scope(select(OrgUser).where(OrgUser.id == uid, OrgUser.deleted_at.is_(None))))
         ).scalar_one_or_none()
    if u is None:
        raise _ScimError(404, f"User {uid} not found")
    return u


@router.get("/Users/{uid}")
async def get_user(uid: str, request: Request, db: AsyncSession = Depends(get_db)) -> JSONResponse:
    return _resp(to_scim(await _get(db, uid), request))


@router.post("/Users")
async def create_user(request: Request, db: AsyncSession = Depends(get_db)) -> JSONResponse:
    data = await request.json()
    if not isinstance(data, dict) or not data.get("userName"):
        raise _ScimError(400, "userName is required", "invalidValue")
    exists = (await db.execute(select(OrgUser).where(func.lower(OrgUser.username) == str(data["userName"]).lower())
                               .limit(1))).scalars().first()
    from app.models.tenant_mixin import write_tenant
    org = write_tenant()
    if exists is not None and (exists.deleted_at is None or exists.org_id != org):
        raise _ScimError(409, f"User {data['userName']} already exists", "uniqueness")
    if exists is not None:                       # re-provisioned after a delete: revive the row
        u = exists
        u.deleted_at = None
        u.role = settings.RBAC_DEFAULT_ROLE
    else:
        u = OrgUser(id=str(uuid.uuid4()), org_id=org, username="", role=settings.RBAC_DEFAULT_ROLE,
                    active=True)
        db.add(u)
    _apply(u, data, replace=True)
    await db.commit()
    await db.refresh(u)
    _invalidate()
    return JSONResponse(status_code=201, content=to_scim(u, request), media_type=SCIM_JSON,
                        headers={"Location": _location(request, u.id)})


async def _rename_guard(db: AsyncSession, u: OrgUser, old_username: str) -> None:
    """Sessions (JWT ``sub``) and API tokens name a user by username. When the IdP renames a user,
    keep the old name revocable: tokens move to the new name (so they follow the account's
    status), and a deleted placeholder row keeps the old name in the deny set, so anything still
    carrying it is refused."""
    from app.models.rbac import APIToken
    from sqlalchemy import update as _update

    if u.username == old_username:
        return
    taken = (await db.execute(select(OrgUser).where(func.lower(OrgUser.username) == u.username.lower(),
                                                    OrgUser.id != u.id).limit(1))).scalars().first()
    if taken is not None:
        raise _ScimError(409, f"User {u.username} already exists", "uniqueness")
    await db.execute(_update(APIToken).where(APIToken.username == old_username).values(username=u.username))
    now = datetime.now(timezone.utc)
    db.add(OrgUser(id=str(uuid.uuid4()), org_id=u.org_id, username=old_username, role="readonly",
                   active=False, deleted_at=now, display_name=f"renamed to {u.username}"[:255]))


@router.put("/Users/{uid}")
async def replace_user(uid: str, request: Request, db: AsyncSession = Depends(get_db)) -> JSONResponse:
    u = await _get(db, uid)
    data = await request.json()
    old = u.username
    _apply(u, data, replace=True)
    await _rename_guard(db, u, old)
    await db.commit()
    await db.refresh(u)
    _invalidate()
    return _resp(to_scim(u, request))


@router.patch("/Users/{uid}")
async def patch_user(uid: str, request: Request, db: AsyncSession = Depends(get_db)) -> JSONResponse:
    u = await _get(db, uid)
    body = await request.json()
    old = u.username
    for op in body.get("Operations") or []:
        kind = str(op.get("op", "")).lower()
        path = op.get("path")
        value = op.get("value")
        if kind not in ("replace", "add", "remove"):
            raise _ScimError(400, f"unsupported op {kind!r}", "invalidSyntax")
        if path:
            key = path.split("[")[0]
            if kind == "remove":
                value = None if key != "active" else False
            # "name.givenName" style paths
            if "." in key:
                head, sub = key.split(".", 1)
                _apply(u, {head: {sub: value}} if head == "name" else {key: value}, replace=False)
            else:
                _apply(u, {key: value}, replace=False)
        elif isinstance(value, dict):          # Entra/Okta: {"op": "replace", "value": {"active": false}}
            _apply(u, value, replace=False)
    await _rename_guard(db, u, old)
    await db.commit()
    await db.refresh(u)
    _invalidate()
    return _resp(to_scim(u, request))


@router.delete("/Users/{uid}", status_code=204)
async def delete_user(uid: str, db: AsyncSession = Depends(get_db)) -> Response:
    u = await _get(db, uid)
    # Soft delete: the row stays so the user's existing sessions and tokens keep being refused.
    u.deleted_at = datetime.now(timezone.utc)
    u.active = False
    await db.commit()
    _invalidate()
    return Response(status_code=204)


def _invalidate() -> None:
    from app.services.accounts import invalidate_deactivated_cache
    from app.services import tenancy
    invalidate_deactivated_cache()
    tenancy.forget()
