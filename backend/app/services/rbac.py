"""RBAC service — role hierarchy checks."""
import logging

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.rbac import OrgUser

logger = logging.getLogger(__name__)

_ROLE_LEVELS = {"admin": 3, "analyst": 2, "readonly": 1}


class RBACService:

    async def get_role(self, db: AsyncSession, username: str) -> str | None:
        """
        Resolve a user's role. Fails closed:

        * the configured break-glass admin (ADMIN_USERNAME) is always ``admin``;
        * agent identities (``agent:*``) have no role;
        * users listed in org_users get their stored role;
        * anyone else (e.g. an SSO user who was never provisioned) gets
          ``RBAC_DEFAULT_ROLE`` (``readonly`` unless configured otherwise);
        * a lookup error denies (returns None) instead of granting access.
        """
        from app.config import settings

        if username.startswith("agent:"):
            return None
        if username == settings.ADMIN_USERNAME:
            return "admin"
        try:
            result = await db.execute(select(OrgUser).where(OrgUser.username == username))
            user = result.scalars().first()
        except Exception as exc:
            safe_user = str(username)[:255].replace("\r", "\\r").replace("\n", "\\n")
            logger.warning("RBAC lookup failed for %s, denying: %s", safe_user, type(exc).__name__)
            return None
        if user is not None:
            return user.role
        default = getattr(settings, "RBAC_DEFAULT_ROLE", "readonly")
        return default if default in _ROLE_LEVELS else None

    async def has_role(self, db: AsyncSession, username: str, required_role: str) -> bool:
        """True if the user's role level is at least ``required_role``'s (fail closed)."""
        role = await self.get_role(db, username)
        if role is None:
            return False
        required_level = _ROLE_LEVELS.get(required_role, _ROLE_LEVELS["admin"])
        return _ROLE_LEVELS.get(role, 0) >= required_level


rbac_service = RBACService()
