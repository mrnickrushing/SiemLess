import hashlib
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from jwt import ExpiredSignatureError, PyJWTError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.services.scopes import SCOPES, Principal, scope_allows

_bearer = HTTPBearer(auto_error=False)


def create_access_token(subject: str, scope: str = "full", expires_minutes: Optional[int] = None,
                        tenant_id: Optional[str] = None, session_id: Optional[str] = None) -> str:
    """
    Issue a session JWT. ``scope`` is carried as a claim and enforced exactly
    like an API token's scope, so a ``readonly`` demo session stays read-only
    whether the JWT arrives as the cookie or as a Bearer header.
    """
    expire = datetime.now(timezone.utc) + timedelta(
        minutes=expires_minutes or settings.ACCESS_TOKEN_EXPIRE_MINUTES
    )
    claims = {"sub": subject, "exp": expire}
    if tenant_id:
        claims["tenant_id"] = tenant_id
    if session_id:
        claims["sid"] = session_id  # the native app session it belongs to
    if scope != "full":
        claims["scope"] = scope
    return jwt.encode(claims, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def _try_decode_jwt(token: str) -> Optional[str]:
    """Return username from a valid JWT, or None if it is not a JWT."""
    claims = _decode_jwt_claims(token)
    return (claims or {}).get("sub") or None


def _decode_jwt_claims(token: str) -> Optional[dict]:
    """Return the claims of a valid JWT, or None if it is not a JWT.

    Raises HTTPException 401 immediately for expired JWTs so the caller
    does not fall through to the API token lookup path.
    """
    try:
        return jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
    except ExpiredSignatureError:
        # Token is a valid JWT but has expired — reject immediately; do NOT
        # fall through to the API token path with the same raw token value.
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except PyJWTError:
        # Not a JWT (e.g. a raw API token) — let the caller try the API token path.
        return None


async def _lookup_api_token(token: str):
    """Return the APIToken row for a raw API token, or None."""
    from app.database import AsyncSessionLocal
    from app.models.rbac import APIToken

    token_hash = hashlib.sha256(token.encode()).hexdigest()
    try:
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(APIToken).where(APIToken.token_hash == token_hash)
            )
            row = result.scalar_one_or_none()
            if row is None:
                return None
            if row.expires_at and row.expires_at < datetime.now(timezone.utc):
                return None
            return row
    except Exception:
        return None


async def get_current_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer),
) -> str:
    """Authenticate via JWT (cookie or Bearer header) or a hashed API token."""
    raw_token: Optional[str] = None

    if credentials:
        raw_token = credentials.credentials
    else:
        raw_token = request.cookies.get("access_token")

    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Try JWT first (fast path — no DB hit).
    # _try_decode_jwt raises 401 immediately for expired JWTs.
    principal: Optional[Principal] = None
    token_tenant: Optional[str] = None
    claims = _decode_jwt_claims(raw_token)
    if claims and claims.get("sub"):
        scope = claims.get("scope", "full")
        if scope not in SCOPES:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token scope",
                headers={"WWW-Authenticate": "Bearer"},
            )
        principal = Principal(username=claims["sub"], scope=scope)
        token_tenant = claims.get("tenant_id")
        request.state.session_id = claims.get("sid")
    else:
        # Fall back to API token lookup (DB hit, only when JWT decode fails)
        row = await _lookup_api_token(raw_token)
        if row is not None:
            principal = Principal(
                username=row.username, scope=getattr(row, "scope", None) or "full", token_id=row.id
            )
            token_tenant = getattr(row, "tenant_id", None)

    if principal is not None:
        from app.services.accounts import is_deactivated
        if await is_deactivated(principal.username, token_tenant):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Account is deactivated",
                headers={"WWW-Authenticate": "Bearer"},
            )
        request.state.principal = principal
        if not scope_allows(principal.scope, request.method, request.url.path):
            request.state.scope_denied = True
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Token scope '{principal.scope}' does not allow {request.method} {request.url.path}",
            )
        from app.services import tenancy
        try:
            tenant, provider = await tenancy.resolve(principal.username, request.headers.get("X-Tenant"),
                                                     token_tenant)
        except tenancy.TenantError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
        path = request.url.path
        path = path[len("/api/v1"):] if path.startswith("/api/v1/") else path
        if not provider and not tenancy.customer_may(request.method, path):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                                detail="This is shared configuration; only the provider can change it")
        # Keep the principal's home tenant separate from a provider's selected
        # customer tenant so RBAC is always evaluated against the identity.
        identity_tenant = token_tenant
        if settings.MULTI_TENANT and identity_tenant is None:
            if principal.username in (settings.ADMIN_USERNAME, settings.DEMO_USERNAME):
                identity_tenant = settings.PROVIDER_TENANT
            else:
                identity_tenant = await tenancy._org_of(principal.username)
        tenancy.IDENTITY_TENANT.set(identity_tenant)
        # Every database transaction from here on in this request runs as this tenant.
        tenancy.CURRENT.set(tenant)
        request.state.tenant = tenant
        request.state.provider = provider
        return principal.username

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired token",
        headers={"WWW-Authenticate": "Bearer"},
    )


async def get_principal(
    request: Request,
    username: str = Depends(get_current_user),
) -> Principal:
    """The authenticated principal (username + token scope)."""
    return getattr(request.state, "principal", None) or Principal(username=username)


async def require_human(principal: Principal = Depends(get_principal)) -> str:
    """
    Reject machine principals. Used on approval endpoints so that an AI agent
    can never approve its own containment proposal, even with a mis-scoped token.
    """
    if not principal.is_human:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This action requires a human analyst session",
        )
    return principal.username


async def require_analyst(
    username: str = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> str:
    """Only analysts and admins may change alerts and cases or decide proposals; everyone else may look."""
    from app.services.rbac import rbac_service

    if not await rbac_service.has_role(db, username, "analyst"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your account is read-only",
        )
    return username


async def require_human_viewer(principal: Principal = Depends(get_principal)) -> str:
    """
    Human sessions only, but read-only demo sessions may look. Used for views
    that must stay hidden from agents (the agent audit log) yet are fine to
    show a read-only human.
    """
    if not (principal.is_human or principal.scope == "readonly"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This view requires a human analyst session",
        )
    return principal.username
