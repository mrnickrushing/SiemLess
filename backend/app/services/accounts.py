"""
Local accounts: password hashing, sign-in, TOTP MFA, deactivation.

* The bootstrap admin (``ADMIN_USERNAME`` / ``ADMIN_PASSWORD``) is checked with a
  constant-time comparison. It can enrol MFA like any user; its MFA state
  lives in an ``org_users`` row with the same username.
* Other users sign in with a bcrypt password (cost 12) if one was set, or
  through OIDC SSO if not.
* With MFA enabled, a valid TOTP code (or an unused recovery code) is required
  after the password. Codes cannot be replayed (``mfa_last_step``); recovery
  codes are stored as SHA-256 hashes and each works once.
* Deactivated users (``active = false``, e.g. via SCIM) are refused at sign-in
  and, within ``_INACTIVE_TTL`` seconds, on every request with an existing
  session or API token.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

import bcrypt
from sqlalchemy import or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.rbac import OrgUser, Organization
from app.services import totp

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_BYTES = 72  # bcrypt's input limit
_BCRYPT_ROUNDS = 12
# A real hash to compare against when the user does not exist, so timing does not reveal it.
_DUMMY_HASH = bcrypt.hashpw(b"siemless-timing-equaliser", bcrypt.gensalt(rounds=_BCRYPT_ROUNDS)).decode()


def hash_password(password: str) -> str:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")
    if len(password.encode()) > MAX_PASSWORD_BYTES:
        # bcrypt reads at most 72 bytes; refuse rather than silently ignore the rest.
        raise ValueError(f"password must be at most {MAX_PASSWORD_BYTES} bytes")
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=_BCRYPT_ROUNDS)).decode()


# bcrypt is deliberately slow (~250 ms at cost 12): never run it on the event loop, and bound how
# many run at once so a burst of logins cannot starve ingest and search of threads.
_BCRYPT_SLOTS = asyncio.Semaphore(4)


async def verify_password_async(password: str, password_hash: Optional[str]) -> bool:
    async with _BCRYPT_SLOTS:
        return await asyncio.to_thread(verify_password, password, password_hash)


async def hash_password_async(password: str) -> str:
    async with _BCRYPT_SLOTS:
        return await asyncio.to_thread(hash_password, password)


def verify_password(password: str, password_hash: Optional[str]) -> bool:
    candidate = password.encode()[:MAX_PASSWORD_BYTES]  # never longer than any stored password
    try:
        return bcrypt.checkpw(candidate, (password_hash or _DUMMY_HASH).encode()) and password_hash is not None
    except ValueError:
        return False


def _hash_recovery(code: str) -> str:
    return hashlib.sha256(code.strip().lower().encode()).hexdigest()


@dataclass
class SignIn:
    ok: bool
    username: str
    reason: str = ""           # "invalid" | "mfa_required" | "mfa_invalid" | "inactive"
    user: Optional[OrgUser] = None
    tenant_id: Optional[str] = None


async def _user(db: AsyncSession, username: str, tenant_id: Optional[str] = None) -> Optional[OrgUser]:
    query = select(OrgUser).where(OrgUser.username == username, OrgUser.deleted_at.is_(None))
    if tenant_id:
        query = query.where(OrgUser.org_id == tenant_id)
    users = (await db.execute(query.limit(2))).scalars().all()
    return users[0] if len(users) == 1 else None


async def _lock(db: AsyncSession, user: OrgUser) -> OrgUser:
    """Re-read the row FOR UPDATE (fresh values; released at commit/rollback)."""
    return (await db.execute(select(OrgUser).where(OrgUser.id == user.id).with_for_update()
                             .execution_options(populate_existing=True))).scalar_one()


async def _bootstrap_admin_row(db: AsyncSession) -> Optional[OrgUser]:
    """The row holding the bootstrap admin's MFA state, if any.

    With multi-tenancy only the provider's row counts: a customer organization
    may have an unrelated user with the same name.
    """
    query = select(OrgUser).where(OrgUser.username == settings.ADMIN_USERNAME, OrgUser.deleted_at.is_(None))
    if settings.MULTI_TENANT:
        query = query.where(OrgUser.org_id.in_({settings.PROVIDER_TENANT, "default"}))
    rows = (await db.execute(query)).scalars().all()
    # Prefer the row that demands more: never drop a second factor because of a duplicate row.
    return max(rows, key=lambda u: (bool(u.mfa_enabled), u.org_id == settings.PROVIDER_TENANT), default=None)


async def revoke_mobile_sessions(db: AsyncSession, username: str, org_id: Optional[str]) -> None:
    """Revoke a user's native-app sessions (the caller commits)."""
    from app.models.mobile_session import MobileSession
    await db.execute(update(MobileSession).where(
        MobileSession.username == username, MobileSession.revoked_at.is_(None),
        or_(MobileSession.tenant_id == org_id, MobileSession.tenant_id.is_(None)),
    ).values(revoked_at=datetime.now(timezone.utc)))


async def session_still_valid(db: AsyncSession, username: str, tenant_id: Optional[str]) -> bool:
    """Whether a long-lived session's account still exists, is active and is in the same organization."""
    if username == settings.ADMIN_USERNAME and settings.ADMIN_PASSWORD:
        row = await _bootstrap_admin_row(db)
        return row is None or bool(row.active)
    query = select(OrgUser.id).where(OrgUser.username == username, OrgUser.deleted_at.is_(None),
                                     OrgUser.active == True)  # noqa: E712
    if tenant_id:
        query = query.where(OrgUser.org_id == tenant_id)
    return (await db.execute(query.limit(1))).first() is not None


async def authenticate(db: AsyncSession, username: str, password: str, otp: Optional[str],
                       organization: Optional[str] = None) -> SignIn:
    tenant_id = None
    if organization:
        org = (await db.execute(select(Organization).where(
            (Organization.id == organization) | (Organization.slug == organization.lower())
        ))).scalars().first()
        if org is None:
            await verify_password_async(password, None)
            return SignIn(False, username, "invalid")
        tenant_id = org.id
    if username == settings.ADMIN_USERNAME and settings.ADMIN_PASSWORD:
        user = await _bootstrap_admin_row(db)
    else:
        query = select(OrgUser).where(OrgUser.username == username, OrgUser.deleted_at.is_(None))
        if tenant_id:
            query = query.where(OrgUser.org_id == tenant_id)
        matches = (await db.execute(query.limit(2))).scalars().all()
        if not organization and len(matches) > 1:
            await verify_password_async(password, None)
            return SignIn(False, username, "tenant_required")
        user = matches[0] if matches else None
    if username == settings.ADMIN_USERNAME and settings.ADMIN_PASSWORD:
        await verify_password_async(password, None)  # equal work on every path
        ok = hmac.compare_digest(password.encode(), settings.ADMIN_PASSWORD.encode())
    else:
        ok = await verify_password_async(password, user.password_hash if user else None)
    if not ok:
        return SignIn(False, username, "invalid")
    if user is not None and (not user.active or user.deleted_at is not None):
        return SignIn(False, username, "inactive")
    if user is not None and user.mfa_enabled:
        if not otp:
            return SignIn(False, username, "mfa_required", user, user.org_id)
        # Lock the row before checking and consuming the code, so two concurrent logins cannot
        # both spend the same TOTP step or recovery code.
        user = await _lock(db, user)
        if not _check_second_factor(user, otp):
            await db.commit()
            return SignIn(False, username, "mfa_invalid", user, user.org_id)
    if user is not None:
        user.last_login_at = datetime.now(timezone.utc)
        await db.commit()
    if username == settings.ADMIN_USERNAME and settings.ADMIN_PASSWORD:
        tenant_id = settings.PROVIDER_TENANT if settings.MULTI_TENANT else None
    elif user is not None:
        tenant_id = user.org_id
    return SignIn(True, username, user=user, tenant_id=tenant_id)


def _check_second_factor(user: OrgUser, otp: str) -> bool:
    step = totp.verify(user.mfa_secret or "", otp, last_step=user.mfa_last_step)
    if step is not None:
        user.mfa_last_step = step
        return True
    hashes = list(user.mfa_recovery_hashes or [])
    h = _hash_recovery(otp)
    for i, stored in enumerate(hashes):
        if hmac.compare_digest(stored, h):
            hashes.pop(i)
            user.mfa_recovery_hashes = hashes
            return True
    return False


async def ensure_user_row(db: AsyncSession, username: str) -> OrgUser:
    """The org_users row for a username, created for the bootstrap admin (or an SSO user) on demand."""
    user = await _user(db, username)
    if user is None:
        role = "admin" if username == settings.ADMIN_USERNAME else settings.RBAC_DEFAULT_ROLE
        user = OrgUser(org_id="default", username=username, role=role, active=True)
        db.add(user)
        await db.flush()
    return user


async def begin_mfa_enrolment(db: AsyncSession, username: str) -> dict:
    user = await ensure_user_row(db, username)
    if user.mfa_enabled:
        raise ValueError("MFA is already enabled; disable it first to enrol a new device")
    secret = totp.new_secret()
    user.mfa_secret = secret
    user.mfa_last_step = None
    await db.commit()
    return {"secret": secret, "otpauth_uri": totp.provisioning_uri(secret, username)}


async def confirm_mfa_enrolment(db: AsyncSession, username: str, code: str) -> list[str]:
    user = await _user(db, username)
    if user is None or not user.mfa_secret or user.mfa_enabled:
        raise ValueError("start enrolment first")
    step = totp.verify(user.mfa_secret, code)
    if step is None:
        raise ValueError("that code is not valid; check the device clock and try again")
    codes = totp.new_recovery_codes()
    user.mfa_enabled = True
    user.mfa_last_step = step
    user.mfa_recovery_hashes = [_hash_recovery(c) for c in codes]
    user.updated_at = datetime.now(timezone.utc)
    await db.commit()
    return codes


async def disable_mfa(db: AsyncSession, username: str, code: Optional[str], admin_reset: bool = False) -> None:
    user = await _user(db, username)
    if user is None or not user.mfa_enabled:
        return
    user = await _lock(db, user)
    if not admin_reset and not (code and _check_second_factor(user, code)):
        await db.commit()
        raise ValueError("a current MFA code or recovery code is required")
    user.mfa_enabled = False
    user.mfa_secret = None
    user.mfa_last_step = None
    user.mfa_recovery_hashes = None
    user.updated_at = datetime.now(timezone.utc)
    await db.commit()


# --- deactivated users, checked on every authenticated request -------------------------------

_INACTIVE_TTL = 30.0
_inactive: frozenset[tuple[str, str]] = frozenset()
_inactive_loaded_at = 0.0
_inactive_lock = asyncio.Lock()


async def is_deactivated(username: str, tenant_id: Optional[str] = None) -> bool:
    global _inactive, _inactive_loaded_at
    if time.monotonic() - _inactive_loaded_at > _INACTIVE_TTL:
        async with _inactive_lock:
            if time.monotonic() - _inactive_loaded_at > _INACTIVE_TTL:
                try:
                    from app.database import AsyncSessionLocal
                    async with AsyncSessionLocal() as db:
                        rows = await db.execute(select(OrgUser.org_id, OrgUser.username).where(
                            (OrgUser.active == False) | (OrgUser.deleted_at.is_not(None))))  # noqa: E712
                        _inactive = frozenset((row[0], row[1]) for row in rows)
                except Exception:
                    pass  # keep the previous set if the database is briefly unavailable
                _inactive_loaded_at = time.monotonic()
    return (tenant_id, username) in _inactive if tenant_id else any(name == username for _, name in _inactive)


def invalidate_deactivated_cache() -> None:
    global _inactive_loaded_at
    _inactive_loaded_at = 0.0
