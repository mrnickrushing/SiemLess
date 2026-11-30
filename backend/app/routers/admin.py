"""Admin router — user/role management and API tokens."""
import hashlib
import logging
import secrets
import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.deps import get_current_user
from app.models.rbac import APIToken, OrgUser
from app.services.rbac import _ROLE_LEVELS, rbac_service

VALID_ROLES = frozenset(_ROLE_LEVELS)

router = APIRouter(prefix="/admin", tags=["admin"])
logger = logging.getLogger(__name__)


def _tenant() -> Optional[str]:
    """The tenant an admin manages: one org, or None for provider staff over every tenant."""
    from app.services import tenancy
    t = tenancy.current()
    return None if t in (None, tenancy.ALL) else t


def _users_q(username: Optional[str] = None):
    q = select(OrgUser)
    if username is not None:
        q = q.where(OrgUser.username == username)
    t = _tenant()
    return q.where(OrgUser.org_id == t) if t else q


async def _check_org(db: AsyncSession, org_id: str) -> str:
    from app.config import settings
    from app.models.rbac import Organization
    if settings.MULTI_TENANT and await db.get(Organization, org_id) is None:
        raise HTTPException(status_code=422, detail=f"unknown organization {org_id!r}")
    return org_id


async def _require_admin(
    db: AsyncSession = Depends(get_db),
    username: str = Depends(get_current_user),
) -> str:
    """Reject non-admin authenticated users from admin endpoints.

    Returns:
        username (str): The authenticated admin's username.

    Raises:
        HTTPException: 403 if the user does not have the admin role.
    """
    if not await rbac_service.has_role(db, username, "admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin role required",
        )
    return username


@router.get("/users", summary="List org users")
async def list_users(
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(_require_admin),
) -> list:
    """
    List all organization users.
    
    Returns:
        A list of dictionaries for each user with keys `id`, `org_id`, `username`, `email`, `role`, and `created_at` (ISO-8601 string).
    """
    result = await db.execute(_users_q())
    return [_user_to_dict(u) for u in result.scalars()]


@router.post("/users", status_code=status.HTTP_201_CREATED, summary="Create org user")
async def create_user(
    payload: dict,
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(_require_admin),
) -> dict:
    """
    Create a new OrgUser from the given payload and persist it to the database.
    
    Parameters:
        payload (dict): Payload containing user data. Required key: `"username"`.
            Optional keys:
            - `"org_id"` (str): Organization id; defaults to `"default"`.
            - `"email"` (str | None): User email.
            - `"role"` (str): User role; defaults to `"analyst"`.
    
    Returns:
        dict: Serialized user object containing `id`, `org_id`, `username`, `email`, `role`, and `created_at` (ISO-8601 string).
    """
    from app.services.accounts import hash_password_async

    role = payload.get("role", "analyst")
    if role not in VALID_ROLES:
        raise HTTPException(status_code=422, detail=f"role must be one of {sorted(VALID_ROLES)}")
    try:
        password_hash = await hash_password_async(payload["password"]) if payload.get("password") else None
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    org_id = _tenant() or await _check_org(db, payload.get("org_id", "default"))
    if (await db.execute(select(OrgUser.id).where(
        OrgUser.username == payload["username"], OrgUser.org_id == org_id,
        OrgUser.deleted_at.is_(None),
    ))).first():
        raise HTTPException(status_code=409, detail="username already exists in this organization")
    user = OrgUser(
        id=str(uuid.uuid4()),
        org_id=org_id,
        username=payload["username"],
        email=payload.get("email"),
        role=role,
        display_name=payload.get("display_name"),
        password_hash=password_hash,
        active=bool(payload.get("active", True)),
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    from app.services import tenancy
    tenancy.forget(user.username)
    return _user_to_dict(user)


@router.patch("/users/{username}", summary="Update user role")
async def update_user(
    username: str,
    payload: dict,
    db: AsyncSession = Depends(get_db),
    _req_username: str = Depends(_require_admin),
) -> dict:
    """
    Update an existing OrgUser's role and/or email.
    
    Parameters:
        username (str): Username of the OrgUser to update.
        payload (dict): Keys to update. Recognized keys:
            - "role": new role for the user.
            - "email": new email address for the user.
    
    Returns:
        dict: Serialized user containing `id`, `org_id`, `username`, `email`, `role`, and `created_at` (ISO-8601 string).
    
    Raises:
        HTTPException: 404 if no user exists with the given username.
    """
    result = await db.execute(_users_q(username))
    user = result.scalars().first()
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    from app.services.accounts import hash_password_async, invalidate_deactivated_cache
    if "org_id" in payload and payload["org_id"] != user.org_id:
        if _tenant():
            raise HTTPException(status_code=403, detail="only the provider can move users between tenants")
        user.org_id = await _check_org(db, payload["org_id"])
        from sqlalchemy import update as _update
        from app.services import tenancy
        # Tokens follow the user into the new organization.
        await db.execute(_update(APIToken).where(APIToken.username.in_([user.username, f"agent:{user.username}"]))
                         .values(tenant_id=user.org_id))
        tenancy.forget(user.username)
        tenancy.forget(f"agent:{user.username}")

    if "role" in payload:
        if payload["role"] not in VALID_ROLES:
            raise HTTPException(status_code=422, detail=f"role must be one of {sorted(VALID_ROLES)}")
        user.role = payload["role"]
    if "email" in payload:
        user.email = payload["email"]
    if "display_name" in payload:
        user.display_name = payload["display_name"]
    if "password" in payload:
        try:
            user.password_hash = await hash_password_async(payload["password"]) if payload["password"] else None
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        from app.services.accounts import revoke_mobile_sessions
        await revoke_mobile_sessions(db, user.username, user.org_id)
    if "active" in payload:
        user.active = bool(payload["active"])
        invalidate_deactivated_cache()
    user.updated_at = datetime.now(timezone.utc)
    await db.commit()
    await db.refresh(user)
    return _user_to_dict(user)


@router.delete("/users/{username}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_user(
    username: str,
    db: AsyncSession = Depends(get_db),
    _req_username: str = Depends(_require_admin),
) -> None:
    """
    Delete the OrgUser with the given username from the database.
    
    Raises:
        HTTPException: 404 with detail "User not found" if no user exists with the provided username.
    """
    result = await db.execute(_users_q(username))
    user = result.scalars().first()
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    from sqlalchemy import delete as _delete
    from app.services import tenancy
    # A deleted account's tokens go with it (agent tokens issued for it too).
    await db.execute(_delete(APIToken).where(APIToken.username.in_([user.username, f"agent:{user.username}"])))
    tenancy.forget(user.username)
    from app.services.accounts import revoke_mobile_sessions
    await revoke_mobile_sessions(db, user.username, user.org_id)
    await db.delete(user)
    await db.commit()


def _invite_dict(row) -> dict:
    return {"id": row.id, "org_id": row.org_id, "role": row.role, "note": row.note, "created_by": row.created_by,
            "created_at": row.created_at.isoformat(), "expires_at": row.expires_at.isoformat(),
            "used_at": row.used_at.isoformat() if row.used_at else None, "used_by": row.used_by}


@router.post("/invites", status_code=status.HTTP_201_CREATED, summary="Issue a one-time registration code")
async def create_invite(
    payload: dict,
    db: AsyncSession = Depends(get_db),
    req_username: str = Depends(_require_admin),
) -> dict:
    """The code is returned once. Optional keys: role (analyst or readonly), expires_in_days (1-30), org_id, note."""
    from app.services.registration import RegistrationError, create_invite as _create

    org_id = _tenant() or await _check_org(db, payload.get("org_id") or "default")
    try:
        days = int(payload.get("expires_in_days", 7))
        invite, code = await _create(db, org_id, payload.get("role", "analyst"), req_username, days,
                                     payload.get("note"))
    except RegistrationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except (TypeError, ValueError):
        raise HTTPException(status_code=422, detail="expires_in_days must be a number") from None
    return {**_invite_dict(invite), "code": code}


@router.get("/invites", summary="List registration codes")
async def list_invites(db: AsyncSession = Depends(get_db), _req_username: str = Depends(_require_admin)) -> list:
    from app.models.registration_invite import RegistrationInvite

    q = select(RegistrationInvite).order_by(RegistrationInvite.created_at.desc()).limit(200)
    if _tenant():
        q = q.where(RegistrationInvite.org_id == _tenant())
    return [_invite_dict(r) for r in (await db.execute(q)).scalars()]


@router.delete("/invites/{invite_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Withdraw a registration code")
async def delete_invite(invite_id: str, db: AsyncSession = Depends(get_db),
                        _req_username: str = Depends(_require_admin)) -> None:
    from app.models.registration_invite import RegistrationInvite

    row = await db.get(RegistrationInvite, invite_id)
    if row is None or (_tenant() and row.org_id != _tenant()):
        raise HTTPException(status_code=404, detail="Invite not found")
    await db.delete(row)
    await db.commit()


@router.post("/tokens", status_code=status.HTTP_201_CREATED, summary="Issue API token")
async def create_token(
    payload: dict,
    db: AsyncSession = Depends(get_db),
    req_username: str = Depends(_require_admin),
) -> dict:
    """
    Create a new API token for a user and return its metadata along with the raw token (shown once).
    
    Parameters:
        payload (dict): Optional keys:
            - "username" (str): Username to associate the token with; defaults to the requesting admin's username.
            - "description" (str): Human-readable description for the token.
            - "scope" (str): "full" (default), "agent" (AI triage agent: read + propose only)
              or "ingest" (POST /ingest/* only). See app/services/scopes.py.
            - "expires_in_days" (int): Optional lifetime.
        db (AsyncSession): Database session (dependency-injected).
        req_username (str): Requesting admin's username (dependency-injected).
    
    Returns:
        dict: A mapping containing the token record fields (`id`, `username`, `description`, `expires_at`, `created_at`) plus
        `raw_token` — the plain token value returned only on creation.
    """
    from datetime import datetime, timedelta, timezone

    from app.services.scopes import SCOPES

    scope = payload.get("scope", "full")
    if scope not in SCOPES:
        raise HTTPException(status_code=400, detail=f"scope must be one of {SCOPES}")
    username = payload.get("username", req_username)
    tenant = _tenant()
    if tenant:
        other = (await db.execute(select(OrgUser.org_id).where(OrgUser.username == username))).scalars().first()
        if other is not None and other != tenant:
            raise HTTPException(status_code=404, detail="User not found")
    elif payload.get("tenant_id"):
        tenant = await _check_org(db, payload["tenant_id"])
    if tenant is None:
        from app.config import settings
        if settings.MULTI_TENANT:
            # Every token minted under multi-tenancy records its tenant, so deleting or moving
            # the user later can never widen what the token reaches.
            owner = username.split(":", 1)[1] if username.startswith("agent:") else username
            tenant = (await db.execute(select(OrgUser.org_id).where(OrgUser.username == owner))).scalars().first() \
                or settings.PROVIDER_TENANT
    if scope == "agent" and not username.startswith("agent:"):
        # Agent identities are always distinguishable from humans in audit
        # logs and are refused by require_human() even if mis-scoped later.
        username = f"agent:{username}"
    expires_at = None
    if payload.get("expires_in_days"):
        expires_at = datetime.now(timezone.utc) + timedelta(days=int(payload["expires_in_days"]))
    raw_token = secrets.token_urlsafe(48)
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    token = APIToken(
        id=str(uuid.uuid4()),
        username=username,
        token_hash=token_hash,
        description=payload.get("description"),
        scope=scope,
        expires_at=expires_at,
        tenant_id=tenant,
    )
    db.add(token)
    await db.commit()
    await db.refresh(token)
    # Return raw token only once
    return {
        **_token_to_dict(token),
        "raw_token": raw_token,  # Only shown once
    }


@router.get("/tokens", summary="List API tokens")
async def list_tokens(
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(_require_admin),
) -> list:
    """
    List all stored API tokens.
    
    Returns:
        list: A list of token dictionaries with keys `id`, `username`, `description`, `expires_at` (ISO-8601 string or `None`), and `created_at` (ISO-8601 string).
    """
    result = await db.execute(_tokens_q())
    return [_token_to_dict(t) for t in result.scalars()]


@router.delete("/tokens/{token_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_token(
    token_id: str,
    db: AsyncSession = Depends(get_db),
    _username: str = Depends(_require_admin),
) -> None:
    """
    Revoke (delete) an API token identified by its ID.
    
    Parameters:
        token_id (str): The `APIToken.id` value of the token to remove.
    
    Raises:
        HTTPException: 404 error with detail "Token not found" if no token exists with the given ID.
    """
    result = await db.execute(_tokens_q().where(APIToken.id == token_id))
    token = result.scalars().first()
    if token is None:
        raise HTTPException(status_code=404, detail="Token not found")
    await db.delete(token)
    await db.commit()


def _tokens_q():
    from sqlalchemy import or_
    t = _tenant()
    if not t:
        return select(APIToken)
    members = select(OrgUser.username).where(OrgUser.org_id == t)
    return select(APIToken).where(or_(APIToken.tenant_id == t,
                                      (APIToken.tenant_id.is_(None)) & APIToken.username.in_(members)))


def _user_to_dict(u: OrgUser) -> dict:
    """
    Serialize an OrgUser into a JSON-serializable dictionary.
    
    Parameters:
        u (OrgUser): The OrgUser instance to serialize.
    
    Returns:
        dict: Dictionary containing the user's `id`, `org_id`, `username`, `email`, `role`, and `created_at` as an ISO-8601 string.
    """
    return {
        "id": u.id,
        "org_id": u.org_id,
        "display_name": u.display_name,
        "active": u.active,
        "local_login": u.password_hash is not None,
        "mfa_enabled": u.mfa_enabled,
        "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
        "username": u.username,
        "email": u.email,
        "role": u.role,
        "created_at": u.created_at.isoformat(),
    }


def _token_to_dict(t: APIToken) -> dict:
    """
    Serialize an APIToken model into a JSON-serializable dictionary.
    
    Parameters:
        t (APIToken): The API token model instance to serialize.
    
    Returns:
        dict: Dictionary with keys:
            - `id` (str): Token UUID.
            - `username` (str): Associated username.
            - `description` (str | None): Optional description.
            - `expires_at` (str | None): ISO-8601 timestamp if set, otherwise `None`.
            - `created_at` (str): ISO-8601 creation timestamp.
    """
    return {
        "id": t.id,
        "username": t.username,
        "description": t.description,
        "scope": getattr(t, "scope", "full"),
        "expires_at": t.expires_at.isoformat() if t.expires_at else None,
        "created_at": t.created_at.isoformat(),
    }


@router.post("/users/{username}/mfa/reset", summary="Turn off a user's MFA (lost device)")
async def reset_user_mfa(
    username: str,
    db: AsyncSession = Depends(get_db),
    _req_username: str = Depends(_require_admin),
) -> dict:
    from app.services.accounts import disable_mfa, revoke_mobile_sessions

    user = (await db.execute(_users_q(username))).scalars().first()
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    # A reset usually means a lost device: its app sessions must not outlive it.
    await revoke_mobile_sessions(db, user.username, user.org_id)
    await db.commit()
    await disable_mfa(db, username, None, admin_reset=True)
    return {"username": username, "mfa_enabled": False}


# ---------------------------------------------------------------------------
# Audit log: every state-changing API request (see the middleware in app/main.py)
# ---------------------------------------------------------------------------

def _audit_query(actor, since, until):
    from app.models.audit import AuditLog

    q = select(AuditLog)
    if actor:
        q = q.where(AuditLog.actor == actor)
    if since:
        q = q.where(AuditLog.at >= since)
    if until:
        q = q.where(AuditLog.at <= until)
    return q


def _audit_dict(r) -> dict:
    return {"id": r.id, "at": r.at.isoformat() if r.at else None, "actor": r.actor, "scope": r.scope,
            "token_id": r.token_id, "method": r.method, "path": r.path, "status": r.status, "ip": r.ip,
            "user_agent": r.user_agent, "duration_ms": r.duration_ms}


@router.get("/audit", summary="Audit log (newest first)")
async def list_audit(
    actor: Optional[str] = None,
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
    limit: int = Query(100, ge=1, le=1000),
    db: AsyncSession = Depends(get_db),
    _req_username: str = Depends(_require_admin),
) -> list:
    from app.models.audit import AuditLog

    rows = (await db.execute(_audit_query(actor, since, until)
                             .order_by(AuditLog.at.desc(), AuditLog.id.desc()).limit(limit))).scalars()
    return [_audit_dict(r) for r in rows]


@router.get("/audit/export", summary="Export the audit log as NDJSON (oldest first) for a SIEM or archive")
async def export_audit(
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
    db: AsyncSession = Depends(get_db),
    _req_username: str = Depends(_require_admin),
):
    import json as _json

    from fastapi.responses import StreamingResponse

    from app.models.audit import AuditLog

    async def lines():
        last_id = 0
        while True:
            rows = list((await db.execute(_audit_query(None, since, until).where(AuditLog.id > last_id)
                                          .order_by(AuditLog.id).limit(1000))).scalars())
            if not rows:
                return
            yield "".join(_json.dumps(_audit_dict(r)) + "\n" for r in rows).encode()
            last_id = rows[-1].id

    return StreamingResponse(lines(), media_type="application/x-ndjson",
                             headers={"Content-Disposition": 'attachment; filename="siemless-audit.ndjson"'})


@router.get("/outbox/failed", summary="Inspect failed notification and playbook jobs")
async def list_failed_outbox(
    limit: int = Query(100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    _req_username: str = Depends(_require_admin),
) -> list[dict]:
    from app.models.outbox import OutboxMessage

    rows = (await db.execute(select(OutboxMessage).where(OutboxMessage.status == "failed")
                             .order_by(OutboxMessage.created_at.desc()).limit(limit))).scalars().all()
    return [{"id": row.id, "kind": row.kind, "payload": row.payload, "attempts": row.attempts,
             "last_error": row.last_error, "created_at": row.created_at.isoformat(),
             "available_at": row.available_at.isoformat()} for row in rows]


@router.post("/outbox/{message_id}/retry", summary="Retry a failed notification or playbook job")
async def retry_failed_outbox(
    message_id: str,
    db: AsyncSession = Depends(get_db),
    _req_username: str = Depends(_require_admin),
) -> dict:
    from app.models.outbox import OutboxMessage

    row = (await db.execute(select(OutboxMessage).where(OutboxMessage.id == message_id)
                            .with_for_update())).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Outbox job not found")
    if row.status != "failed":
        raise HTTPException(status_code=409, detail="Only failed outbox jobs can be retried")
    row.status = "pending"
    row.attempts = 0
    row.available_at = datetime.now(timezone.utc)
    row.locked_until = None
    row.completed_at = None
    row.last_error = None
    await db.commit()
    return {"id": row.id, "status": row.status}
