import logging
import time
from collections import defaultdict
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel

from app.config import settings
from app.deps import create_access_token, get_current_user, require_human

router = APIRouter(prefix="/auth", tags=["auth"])
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Brute-force protection
# In-memory store: tracks failed login attempts per username.
# State resets on process restart — acceptable for single-process deployments.
# For multi-process/multi-node setups, replace with a Redis-backed counter.
# ---------------------------------------------------------------------------
_LOGIN_FAILURE_WINDOW = 300   # seconds to look back when counting failures
_LOGIN_MAX_FAILURES = 5       # max failures before lockout (reduced from 10)
_LOGIN_LOCKOUT_DURATION = 900 # seconds to lock out after exceeding threshold
_failed_attempts: dict[str, list[float]] = defaultdict(list)
_lockout_until: dict[str, float] = {}  # username -> monotonic unlock time


def _check_rate_limit(username: str, client_ip: str) -> None:
    """
    Raise 429 if:
      - The username is currently locked out, OR
      - The username has hit _LOGIN_MAX_FAILURES within _LOGIN_FAILURE_WINDOW
    On lockout threshold breach, set a hard lockout for _LOGIN_LOCKOUT_DURATION.
    """
    now = time.monotonic()

    # Hard lockout check
    unlock_at = _lockout_until.get(username, 0)
    if now < unlock_at:
        retry_after = int(unlock_at - now)
        logger.warning(
            "Login blocked (lockout active) for user '%s' from %s — %ds remaining",
            username,
            client_ip,
            retry_after,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Account temporarily locked. Try again in {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )

    # Sliding window check
    cutoff = now - _LOGIN_FAILURE_WINDOW
    recent = [t for t in _failed_attempts[username] if t >= cutoff]
    if len(recent) >= _LOGIN_MAX_FAILURES:
        _lockout_until[username] = now + _LOGIN_LOCKOUT_DURATION
        _failed_attempts[username] = []  # reset window after lockout
        logger.warning(
            "Login lockout triggered for user '%s' from %s — locked for %ds",
            username,
            client_ip,
            _LOGIN_LOCKOUT_DURATION,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed attempts. Account locked for {_LOGIN_LOCKOUT_DURATION // 60} minutes.",
            headers={"Retry-After": str(_LOGIN_LOCKOUT_DURATION)},
        )


def _record_failure(username: str) -> None:
    """Record a failed attempt timestamp for the sliding window."""
    now = time.monotonic()
    cutoff = now - _LOGIN_FAILURE_WINDOW
    recent = [t for t in _failed_attempts[username] if t >= cutoff]
    recent.append(now)
    _failed_attempts[username] = recent


def _clear_rate_limit(username: str) -> None:
    """Clear all failure state on successful login."""
    _failed_attempts.pop(username, None)
    _lockout_until.pop(username, None)


class LoginRequest(BaseModel):
    username: str
    password: str
    otp: Optional[str] = None  # TOTP or recovery code, when the account has MFA enabled


class LoginResponse(BaseModel):
    username: str


@router.post("/login", response_model=LoginResponse, summary="Obtain session cookie")
async def login(body: LoginRequest, request: Request, response: Response) -> LoginResponse:
    if settings.ADMIN_PASSWORD is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server misconfiguration: ADMIN_PASSWORD not set",
        )

    client_ip = request.client.host if request.client else "unknown"

    # Rate-limit check BEFORE credential evaluation to prevent timing oracle
    _check_rate_limit(body.username, client_ip)

    request.state.login_username = body.username[:255]  # for the audit log
    from app.database import AsyncSessionLocal
    from app.services.accounts import authenticate

    async with AsyncSessionLocal() as db:
        result = await authenticate(db, body.username, body.password, body.otp)
    if result.reason == "mfa_required":
        # Password was right: ask for the second factor without counting a failure.
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="MFA code required",
                            headers={"X-MFA-Required": "1"})
    if not result.ok:
        _record_failure(body.username)
        logger.warning("Failed login for user %s from %s (%s)", _safe(body.username), client_ip, result.reason)
        detail = "Invalid MFA code" if result.reason == "mfa_invalid" else "Invalid credentials"
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail,
                            headers={"X-MFA-Required": "1"} if result.reason == "mfa_invalid" else None)

    _clear_rate_limit(body.username)
    token = create_access_token(body.username)
    response.set_cookie(
        key="access_token",
        value=token,
        httponly=True,
        secure=not settings.DEBUG,
        samesite="lax",
        max_age=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        path="/",
    )
    logger.info("Successful login for user %s from %s", _safe(body.username), client_ip)
    return LoginResponse(username=body.username)


@router.post("/demo-login", response_model=LoginResponse, summary="Read-only demo session")
async def demo_login(request: Request, response: Response) -> LoginResponse:
    """
    Only when DEMO_MODE is on: issues a session whose JWT carries
    ``scope=readonly``. The scope is enforced server-side on every request
    (app/services/scopes.py), whether the token arrives as cookie or Bearer.
    """
    if not settings.DEMO_MODE:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
    token = create_access_token(
        settings.DEMO_USERNAME, scope="readonly", expires_minutes=settings.DEMO_SESSION_MINUTES
    )
    response.set_cookie(
        key="access_token",
        value=token,
        httponly=True,
        secure=not settings.DEBUG,
        samesite="lax",
        max_age=settings.DEMO_SESSION_MINUTES * 60,
        path="/",
    )
    logger.info("Demo session issued to %s", request.client.host if request.client else "unknown")
    return LoginResponse(username=settings.DEMO_USERNAME)


@router.post("/logout", summary="Clear session cookie")
async def logout(response: Response) -> dict:
    response.delete_cookie(key="access_token", path="/", samesite="lax")
    return {"detail": "Logged out"}


@router.get("/me", summary="Current user info")
async def me(request: Request, username: str = Depends(get_current_user)) -> dict:
    principal = getattr(request.state, "principal", None)
    return {
        "username": username,
        "scope": principal.scope if principal else "full",
        "demo": settings.DEMO_MODE,
        "multi_tenant": settings.MULTI_TENANT,
        "tenant": getattr(request.state, "tenant", None),
        "provider": getattr(request.state, "provider", True),
    }


def _safe(value: str) -> str:
    text = str(value)[:200].replace("\r", "\\r").replace("\n", "\\n")
    return "".join(ch if ch.isprintable() else f"\\x{ord(ch):02x}" for ch in text)


# ---------------------------------------------------------------------------
# TOTP MFA (self-service). Admins reset a user's MFA at /admin/users/{u}/mfa/reset.
# ---------------------------------------------------------------------------

class MfaCode(BaseModel):
    code: str


@router.get("/mfa", summary="Is MFA enabled for me?")
async def mfa_status(username: str = Depends(require_human)) -> dict:
    from sqlalchemy import select as _select

    from app.database import AsyncSessionLocal
    from app.models.rbac import OrgUser

    async with AsyncSessionLocal() as db:
        user = (await db.execute(_select(OrgUser).where(OrgUser.username == username).limit(1))).scalars().first()
    return {"enabled": bool(user and user.mfa_enabled),
            "recovery_codes_left": len(user.mfa_recovery_hashes or []) if user and user.mfa_enabled else 0}


@router.post("/mfa/setup", summary="Start TOTP enrolment: returns the secret and otpauth:// URI")
async def mfa_setup(username: str = Depends(require_human)) -> dict:
    from app.database import AsyncSessionLocal
    from app.services.accounts import begin_mfa_enrolment

    async with AsyncSessionLocal() as db:
        try:
            return await begin_mfa_enrolment(db, username)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None


@router.post("/mfa/enable", summary="Confirm enrolment with a code; returns one-time recovery codes")
async def mfa_enable(body: MfaCode, username: str = Depends(require_human)) -> dict:
    from app.database import AsyncSessionLocal
    from app.services.accounts import confirm_mfa_enrolment

    async with AsyncSessionLocal() as db:
        try:
            codes = await confirm_mfa_enrolment(db, username, body.code)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
    return {"enabled": True, "recovery_codes": codes}


@router.post("/mfa/disable", summary="Turn MFA off (needs a current code or a recovery code)")
async def mfa_disable(body: MfaCode, username: str = Depends(require_human)) -> dict:
    from app.database import AsyncSessionLocal
    from app.services.accounts import disable_mfa

    async with AsyncSessionLocal() as db:
        try:
            await disable_mfa(db, username, body.code)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
    return {"enabled": False}
