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
        if settings.MULTI_TENANT:
            from app.services import tenancy
            identity_tenant = tenancy.identity_tenant()
            if identity_tenant and identity_tenant != tenancy.current():
                # Provider staff may select a customer tenant. Check the role
                # from their home tenant in a separate RLS-scoped session.
                from app.database import AsyncSessionLocal
                try:
                    with tenancy.scope(identity_tenant):
                        async with AsyncSessionLocal() as identity_db:
                            return await self._role_from_db(identity_db, username)
                except Exception as exc:
                    logger.warning("RBAC identity lookup failed; denying: %s", type(exc).__name__)
                    return None
        return await self._role_from_db(db, username)

    async def _role_from_db(self, db: AsyncSession, username: str) -> str | None:
        from app.config import settings
        try:
            result = await db.execute(select(OrgUser).where(
                OrgUser.username == username, OrgUser.deleted_at.is_(None)
            ).limit(2))
            scalars = result.scalars()
            # Keep minimal async-session test doubles and adapters compatible;
            # real SQLAlchemy results expose all() so duplicate identities are
            # still detected and rejected.
            if hasattr(scalars, "all"):
                users = scalars.all()
            else:
                first = scalars.first()
                users = [first] if first else []
            # Unscoped legacy credentials can resolve across organizations.
            # Never inherit privileges from whichever same-name account sorts first.
            if len(users) > 1:
                logger.warning("Ambiguous RBAC identity %s; denying role lookup", str(username)[:255])
                return None
            user = users[0] if users else None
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
