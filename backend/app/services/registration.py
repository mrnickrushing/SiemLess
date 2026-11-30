"""
Invite-only registration.

Every account can read security data, so nobody can simply sign up: an admin
issues a one-time code that fixes the organization and role, and whoever holds
it picks a username and password. Codes are stored as SHA-256 hashes, expire,
and work once. Admin accounts cannot be created this way.
"""
from __future__ import annotations

import hashlib
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.rbac import APIToken, OrgUser
from app.models.registration_invite import RegistrationInvite
from app.services.accounts import hash_password_async

INVITE_ROLES = ("analyst", "readonly")
# No "@": an SSO identity is often an email address, and must not be claimable before its first sign-in.
USERNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{2,63}$")
_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I/L


class RegistrationError(ValueError):
    pass


def new_code() -> str:
    return "-".join("".join(secrets.choice(_ALPHABET) for _ in range(4)) for _ in range(4))


def hash_code(code: str) -> str:
    plain = re.sub(r"[^A-Z0-9]", "", code.upper())
    return hashlib.sha256(plain.encode()).hexdigest()


async def create_invite(db: AsyncSession, org_id: str, role: str, created_by: str, days: int = 7,
                        note: Optional[str] = None) -> tuple[RegistrationInvite, str]:
    if role not in INVITE_ROLES:
        raise RegistrationError(f"role must be one of {list(INVITE_ROLES)}")
    if not 1 <= days <= 30:
        raise RegistrationError("expires_in_days must be between 1 and 30")
    code, now = new_code(), datetime.now(timezone.utc)
    invite = RegistrationInvite(id=str(uuid.uuid4()), code_hash=hash_code(code), org_id=org_id, role=role,
                                note=(note or None) and note[:255], created_by=created_by, created_at=now,
                                expires_at=now + timedelta(days=days))
    db.add(invite)
    await db.commit()
    return invite, code


async def register(db: AsyncSession, code: str, username: str, password: str) -> OrgUser:
    """Create the account and consume the code in one transaction."""
    username = username.strip()
    if not USERNAME.match(username):
        raise RegistrationError("Usernames are 3 to 64 letters, digits or . _ + - and start with a letter or digit.")
    now = datetime.now(timezone.utc)
    open_invite = (RegistrationInvite.code_hash == hash_code(code), RegistrationInvite.used_at.is_(None),
                   RegistrationInvite.expires_at > now)
    if (await db.execute(select(RegistrationInvite.id).where(*open_invite))).first() is None:
        raise RegistrationError("That invite code is not valid or has expired.")
    password_hash = await hash_password_async(password)
    # Two codes used at once for the same name: the second waits here and then sees the first.
    await db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": "register:" + username.lower()})
    reserved = {n.lower() for n in (settings.ADMIN_USERNAME, settings.DEMO_USERNAME) if n}
    # Unique across organizations: a second account with the same name would make sign-in ambiguous for both.
    taken = (await db.execute(select(OrgUser.id).where(
        func.lower(OrgUser.username) == username.lower()).limit(1))).first()
    # SSO users may exist only through their API tokens.
    taken = taken or (await db.execute(select(APIToken.id).where(
        func.lower(APIToken.username).in_([username.lower(), f"agent:{username.lower()}"])).limit(1))).first()
    if username.lower() in reserved or taken:
        await db.rollback()
        raise RegistrationError("That username is taken.")
    invite = (await db.execute(update(RegistrationInvite).where(*open_invite)
                               .values(used_at=now, used_by=username)
                               .returning(RegistrationInvite.org_id, RegistrationInvite.role))).first()
    if invite is None:  # used by someone else meanwhile
        await db.rollback()
        raise RegistrationError("That invite code is not valid or has expired.")
    user = OrgUser(id=str(uuid.uuid4()), org_id=invite.org_id, username=username, role=invite.role,
                   password_hash=password_hash, active=True)
    db.add(user)
    await db.commit()
    from app.services import tenancy
    tenancy.forget(username)
    return user
