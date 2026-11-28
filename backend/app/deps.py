import hashlib
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import ExpiredSignatureError, JWTError, jwt
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.services.scopes import Principal, scope_allows

_bearer = HTTPBearer(auto_error=False)


def create_access_token(subject: str) -> str:
    expire = datetime.now(timezone.utc) + timedelta(
        minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES
    )
    return jwt.encode(
        {"sub": subject, "exp": expire},
        settings.SECRET_KEY,
        algorithm=settings.ALGORITHM,
    )


def _try_decode_jwt(token: str) -> Optional[str]:
    """Return username from a valid JWT, or None if it is not a JWT.

    Raises HTTPException 401 immediately for expired JWTs so the caller
    does not fall through to the API token lookup path.
    """
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        return payload.get("sub") or None
    except ExpiredSignatureError:
        # Token is a valid JWT but has expired — reject immediately; do NOT
        # fall through to the API token path with the same raw token value.
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except JWTError:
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
    username = _try_decode_jwt(raw_token)
    if username:
        principal = Principal(username=username, scope="full")
    else:
        # Fall back to API token lookup (DB hit, only when JWT decode fails)
        row = await _lookup_api_token(raw_token)
        if row is not None:
            principal = Principal(
                username=row.username, scope=getattr(row, "scope", None) or "full", token_id=row.id
            )

    if principal is not None:
        request.state.principal = principal
        if not scope_allows(principal.scope, request.method, request.url.path):
            request.state.scope_denied = True
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Token scope '{principal.scope}' does not allow {request.method} {request.url.path}",
            )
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
