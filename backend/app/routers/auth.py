import logging
import hashlib
import secrets
import time
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel
from sqlalchemy import select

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


def _limit_key(kind: str, value: str) -> str:
    digest = hashlib.sha256(value.strip().lower().encode()).hexdigest()
    return f"siemless:auth:{kind}:{digest}"


async def _check_shared_rate_limit(username: str, client_ip: str) -> bool:
    """Use shared Redis counters when available; return False to use local fallback."""
    from app.services.redis_client import redis_client
    if not await redis_client.available():
        return False
    lock = await redis_client.get(_limit_key("lock", username))
    if lock:
        retry_after = max(1, int(float(lock) - time.time()))
        raise HTTPException(status_code=429, detail=f"Account temporarily locked. Try again in {retry_after} seconds.",
                            headers={"Retry-After": str(retry_after)})
    account_count = int(await redis_client.get(_limit_key("fail-user", username)) or 0)
    ip_count = int(await redis_client.get(_limit_key("fail-ip", client_ip)) or 0)
    if account_count >= _LOGIN_MAX_FAILURES:
        await redis_client.setex(_limit_key("lock", username), _LOGIN_LOCKOUT_DURATION,
                                 str(time.time() + _LOGIN_LOCKOUT_DURATION))
        raise HTTPException(status_code=429, detail="Too many failed attempts. Try again in 15 minutes.",
                            headers={"Retry-After": str(_LOGIN_LOCKOUT_DURATION)})
    if ip_count >= 50:
        raise HTTPException(status_code=429, detail="Too many login attempts from this address. Try again later.",
                            headers={"Retry-After": str(_LOGIN_FAILURE_WINDOW)})
    return True


async def _record_shared_failure(username: str, client_ip: str) -> bool:
    from app.services.redis_client import redis_client
    if not await redis_client.available():
        return False
    script = "local n=redis.call('INCR',KEYS[1]); if n==1 then redis.call('EXPIRE',KEYS[1],ARGV[1]); end; return n"
    account = await redis_client.eval(script, 1, _limit_key("fail-user", username), _LOGIN_FAILURE_WINDOW)
    source = await redis_client.eval(script, 1, _limit_key("fail-ip", client_ip), _LOGIN_FAILURE_WINDOW)
    return account is not None and source is not None


async def _clear_shared_rate_limit(username: str) -> bool:
    from app.services.redis_client import redis_client
    if not await redis_client.available():
        return False
    await redis_client.delete(_limit_key("fail-user", username), _limit_key("lock", username))
    return True


class LoginRequest(BaseModel):
    username: str
    password: str
    otp: Optional[str] = None  # TOTP or recovery code, when the account has MFA enabled
    organization: Optional[str] = None  # organization slug or ID when usernames are not globally unique


class LoginResponse(BaseModel):
    username: str


class MobileLoginRequest(LoginRequest):
    device_name: Optional[str] = None


class MobileRefreshRequest(BaseModel):
    refresh_token: str


def _mobile_token_pair(username: str, tenant_id: Optional[str], refresh_token: str, session_id: str) -> dict:
    return {"access_token": create_access_token(username, tenant_id=tenant_id, expires_minutes=15,
                                                session_id=session_id),
            "refresh_token": refresh_token, "token_type": "bearer", "expires_in": 900,
            "username": username}


@router.post("/mobile/login", summary="Create a native app session")
async def mobile_login(body: MobileLoginRequest, request: Request) -> dict:
    if settings.ADMIN_PASSWORD is None:
        raise HTTPException(status_code=500, detail="Server misconfiguration: ADMIN_PASSWORD not set")
    client_ip = request.client.host if request.client else "unknown"
    shared_limits = await _check_shared_rate_limit(body.username, client_ip)
    if not shared_limits:
        _check_rate_limit(body.username, client_ip)
    request.state.login_username = body.username[:255]
    from app.database import AsyncSessionLocal
    from app.models.mobile_session import MobileSession
    from app.services.accounts import authenticate
    async with AsyncSessionLocal() as db:
        result = await authenticate(db, body.username, body.password, body.otp, body.organization)
        if result.reason == "mfa_required":
            raise HTTPException(status_code=401, detail="MFA code required", headers={"X-MFA-Required": "1"})
        if not result.ok:
            if not shared_limits or not await _record_shared_failure(body.username, client_ip):
                _record_failure(body.username)
            logger.warning("Failed mobile login for user %s from %s (%s)", _safe(body.username), client_ip,
                           result.reason)
            detail = ("This username belongs to multiple organizations. Enter your organization slug and try again."
                      if result.reason == "tenant_required" else
                      "Invalid MFA code" if result.reason == "mfa_invalid" else "Invalid credentials")
            raise HTTPException(status_code=401, detail=detail,
                                headers={"X-MFA-Required": "1"} if result.reason == "mfa_invalid" else None)
        if not shared_limits or not await _clear_shared_rate_limit(body.username):
            _clear_rate_limit(body.username)
        refresh = secrets.token_urlsafe(48)
        session_id = str(uuid.uuid4())
        db.add(MobileSession(id=session_id, username=body.username, tenant_id=result.tenant_id,
                             refresh_hash=hashlib.sha256(refresh.encode()).hexdigest(),
                             device_name=(body.device_name or "iOS")[:255],
                             expires_at=datetime.now(timezone.utc) + timedelta(days=30)))
        await db.commit()
    return _mobile_token_pair(body.username, result.tenant_id, refresh, session_id)


class RegisterRequest(BaseModel):
    code: str
    username: str
    password: str
    device_name: Optional[str] = None


async def _limit_registration(client_ip: str) -> bool:
    """Bound guesses at invite codes per address, with the same counters as sign-in."""
    shared = await _check_shared_rate_limit(f"register:{client_ip}", client_ip)
    if not shared:
        _check_rate_limit(f"register:{client_ip}", client_ip)
    return shared


@router.post("/register", status_code=status.HTTP_201_CREATED, summary="Create an account with an invite code")
async def register(body: RegisterRequest, request: Request) -> dict:
    from app.database import AsyncSessionLocal
    from app.models.mobile_session import MobileSession
    from app.services.registration import RegistrationError, register as _register

    client_ip = request.client.host if request.client else "unknown"
    shared = await _limit_registration(client_ip)
    request.state.login_username = body.username[:255]  # for the audit log
    async with AsyncSessionLocal() as db:
        try:
            user = await _register(db, body.code, body.username, body.password)
        except RegistrationError as exc:
            if not shared or not await _record_shared_failure(f"register:{client_ip}", client_ip):
                _record_failure(f"register:{client_ip}")
            raise HTTPException(status_code=422, detail=str(exc)) from None
        except ValueError as exc:  # password rules
            raise HTTPException(status_code=422, detail=str(exc).capitalize() + ".") from None
        refresh = secrets.token_urlsafe(48)
        session_id = str(uuid.uuid4())
        db.add(MobileSession(id=session_id, username=user.username, tenant_id=user.org_id,
                             refresh_hash=hashlib.sha256(refresh.encode()).hexdigest(),
                             device_name=(body.device_name or "iOS")[:255],
                             expires_at=datetime.now(timezone.utc) + timedelta(days=30)))
        await db.commit()
    logger.info("Account %s registered from %s", _safe(user.username), client_ip)
    return _mobile_token_pair(user.username, user.org_id, refresh, session_id)


class DeleteAccountRequest(BaseModel):
    password: str


@router.post("/account/delete", summary="Delete my own account")
async def delete_account(body: DeleteAccountRequest, request: Request,
                         username: str = Depends(require_human)) -> dict:
    """Needs the password again. The bootstrap admin is configured on the server and cannot be deleted here."""
    from sqlalchemy import delete as _delete

    from app.database import AsyncSessionLocal
    from app.models.mobile_session import MobileSession
    from app.models.rbac import APIToken, OrgUser
    from app.services import tenancy
    from app.services.accounts import verify_password_async

    if username == settings.ADMIN_USERNAME:
        raise HTTPException(status_code=409, detail="This account is configured on the server and can only be removed there.")
    principal = getattr(request.state, "principal", None)
    if principal is not None and principal.token_id:
        raise HTTPException(status_code=403, detail="Sign in with your password to delete your account.")
    client_ip = request.client.host if request.client else "unknown"
    key = f"delete:{username}"
    shared = await _check_shared_rate_limit(key, client_ip)
    if not shared:
        _check_rate_limit(key, client_ip)
    identity = tenancy.identity_tenant()
    with tenancy.scope(None):
        async with AsyncSessionLocal() as db:
            query = select(OrgUser).where(OrgUser.username == username, OrgUser.deleted_at.is_(None))
            if identity:
                query = query.where(OrgUser.org_id == identity)
            users = (await db.execute(query.limit(2))).scalars().all()
            user = users[0] if len(users) == 1 else None
            if not await verify_password_async(body.password, user.password_hash if user else None):
                if not shared or not await _record_shared_failure(key, client_ip):
                    _record_failure(key)
                raise HTTPException(status_code=403, detail="That password is not correct.")
            names = [username, f"agent:{username}"]
            tokens = _delete(APIToken).where(APIToken.username.in_(names))
            sessions = _delete(MobileSession).where(MobileSession.username == username)
            if identity:
                tokens = tokens.where((APIToken.tenant_id == identity) | APIToken.tenant_id.is_(None))
                sessions = sessions.where((MobileSession.tenant_id == identity) | MobileSession.tenant_id.is_(None))
            await db.execute(tokens)
            await db.execute(sessions)
            await db.delete(user)
            await db.commit()
    tenancy.forget(username)
    logger.info("Account %s deleted by its owner", _safe(username))
    return {"detail": "Account deleted"}


@router.post("/mobile/refresh", summary="Rotate a native app refresh token")
async def mobile_refresh(body: MobileRefreshRequest) -> dict:
    from app.database import AsyncSessionLocal
    from app.models.mobile_session import MobileSession
    from app.services.accounts import is_deactivated, session_still_valid
    now = datetime.now(timezone.utc)
    old_hash = hashlib.sha256(body.refresh_token.encode()).hexdigest()
    new_refresh = secrets.token_urlsafe(48)
    async with AsyncSessionLocal() as db:
        session = (await db.execute(select(MobileSession).where(
            MobileSession.refresh_hash == old_hash, MobileSession.revoked_at.is_(None),
            MobileSession.expires_at > now).with_for_update())).scalar_one_or_none()
        # The account may have been deleted, moved or deactivated since sign-in.
        if (session is None or await is_deactivated(session.username, session.tenant_id)
                or not await session_still_valid(db, session.username, session.tenant_id)):
            raise HTTPException(status_code=401, detail="Refresh token is invalid or expired")
        username, tenant_id, session_id = session.username, session.tenant_id, session.id
        session.refresh_hash = hashlib.sha256(new_refresh.encode()).hexdigest()
        await db.commit()
    return _mobile_token_pair(username, tenant_id, new_refresh, session_id)


@router.post("/mobile/logout", summary="Revoke a native app session")
async def mobile_logout(body: MobileRefreshRequest) -> dict:
    from sqlalchemy import delete
    from app.database import AsyncSessionLocal
    from app.models.mobile_session import MobileSession
    from app.models.push_device import PushDevice
    from app.services import tenancy
    token_hash = hashlib.sha256(body.refresh_token.encode()).hexdigest()
    with tenancy.scope(None):
        async with AsyncSessionLocal() as db:
            session = (await db.execute(select(MobileSession).where(MobileSession.refresh_hash == token_hash)
                                        .with_for_update())).scalar_one_or_none()
            if session and session.revoked_at is None:
                session.revoked_at = datetime.now(timezone.utc)
                await db.execute(delete(PushDevice).where(PushDevice.session_id == session.id))
                await db.commit()
    return {"detail": "Logged out"}


@router.post("/login", response_model=LoginResponse, summary="Obtain session cookie")
async def login(body: LoginRequest, request: Request, response: Response) -> LoginResponse:
    if settings.ADMIN_PASSWORD is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server misconfiguration: ADMIN_PASSWORD not set",
        )

    client_ip = request.client.host if request.client else "unknown"

    # Rate-limit check BEFORE credential evaluation to prevent timing oracle
    shared_limits = await _check_shared_rate_limit(body.username, client_ip)
    if not shared_limits:
        _check_rate_limit(body.username, client_ip)

    request.state.login_username = body.username[:255]  # for the audit log
    from app.database import AsyncSessionLocal
    from app.services.accounts import authenticate

    async with AsyncSessionLocal() as db:
        result = await authenticate(db, body.username, body.password, body.otp, body.organization)
    if result.reason == "mfa_required":
        # Password was right: ask for the second factor without counting a failure.
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="MFA code required",
                            headers={"X-MFA-Required": "1"})
    if not result.ok:
        if not shared_limits or not await _record_shared_failure(body.username, client_ip):
            _record_failure(body.username)
        logger.warning("Failed login for user %s from %s (%s)", _safe(body.username), client_ip, result.reason)
        detail = ("This username belongs to multiple organizations. Enter your organization slug and try again."
                  if result.reason == "tenant_required" else
                  "Invalid MFA code" if result.reason == "mfa_invalid" else "Invalid credentials")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail,
                            headers={"X-MFA-Required": "1"} if result.reason == "mfa_invalid" else None)

    if not shared_limits or not await _clear_shared_rate_limit(body.username):
        _clear_rate_limit(body.username)
    token = create_access_token(body.username, tenant_id=result.tenant_id)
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
    from app.database import AsyncSessionLocal
    from app.services.rbac import rbac_service

    principal = getattr(request.state, "principal", None)
    async with AsyncSessionLocal() as db:
        role = await rbac_service.get_role(db, username)
    return {
        "username": username,
        "role": role,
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
