"""
Multi-tenancy for managed security providers (MSSP).

A tenant is an organization (``organizations.id``). Customer data rows carry
``tenant_id``, and PostgreSQL row-level security (migration 0028) decides
what each transaction can see.

Which tenant a request acts as:
* **Customer users** (org other than the provider org) always act as their
  own organization. Asking for another one with ``X-Tenant`` is refused.
* **Provider staff** (the ``PROVIDER_TENANT`` org, ``default``) see every
  tenant. With ``X-Tenant: <id>`` they act inside that tenant, and what they
  create lands there.
* **Endpoint agents** act as the tenant their endpoint was enrolled into.
* **Background jobs** have no tenant and see everything. Ingest, correlation
  and playbooks started from a request inherit that request's tenant.

With ``MULTI_TENANT=false`` (the default), none of this applies.
"""
from __future__ import annotations

import logging
import re
import time
from contextlib import contextmanager
from typing import Optional

from sqlalchemy import event, select, text
from sqlalchemy.orm import Session

from app.config import settings
from app.models.tenant_mixin import ALL, CURRENT, DEFAULT, IDENTITY_TENANT, TenantMixin, write_tenant  # noqa: F401

logger = logging.getLogger(__name__)

TENANT_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
_cache: dict[str, tuple[float, Optional[str]]] = {}
_CACHE_SECONDS = 30.0
_role_ok: Optional[bool] = None


class TenantError(PermissionError):
    pass


def current() -> Optional[str]:
    return CURRENT.get()


def identity_tenant() -> Optional[str]:
    return IDENTITY_TENANT.get()


@contextmanager
def scope(tenant: Optional[str]):
    token = CURRENT.set(tenant)
    try:
        yield
    finally:
        CURRENT.reset(token)


async def _org_of(username: str) -> Optional[str]:
    hit = _cache.get(username)
    if hit and hit[0] > time.monotonic():
        return hit[1]
    from app.database import AsyncSessionLocal

    org: Optional[str] = None
    with scope(None):
        async with AsyncSessionLocal() as db:
            if username.startswith("endpoint:"):
                from app.models.endpoint import Endpoint
                org = (await db.execute(select(Endpoint.tenant_id).where(
                    Endpoint.id == username.split(":", 1)[1]))).scalar_one_or_none()
            else:
                from app.models.rbac import OrgUser
                matches = (await db.execute(select(OrgUser.org_id).where(
                    OrgUser.username == username, OrgUser.deleted_at.is_(None)).limit(2))).scalars().all()
                # Legacy JWTs contain only a username. Fail closed when it is
                # ambiguous across organizations instead of assigning the first one.
                org = matches[0] if len(set(matches)) == 1 else None
    if org is not None:
        _cache[username] = (time.monotonic() + _CACHE_SECONDS, org)
    return org


async def tenant_exists(tenant: str) -> bool:
    from app.database import AsyncSessionLocal
    from app.models.rbac import Organization

    with scope(None):
        async with AsyncSessionLocal() as db:
            return (await db.get(Organization, tenant)) is not None


async def resolve(username: str, requested: Optional[str],
                  token_tenant: Optional[str] = None) -> tuple[Optional[str], bool]:
    """
    (tenant the principal acts as, whether it is provider staff).
    The tenant is None when multi-tenancy is off.
    """
    if not settings.MULTI_TENANT:
        return None, True
    requested = (requested or "").strip().lower() or None
    if requested and requested != ALL and not TENANT_ID.match(requested):
        raise TenantError("invalid X-Tenant")
    provider = settings.PROVIDER_TENANT
    if username.startswith("endpoint:"):
        # An agent only ever acts inside the tenant its endpoint belongs to.
        if requested and requested != ALL:
            raise TenantError("endpoint agents cannot choose a tenant")
        return token_tenant or await _org_of(username) or DEFAULT, False
    if token_tenant:
        org = token_tenant
    else:
        org = await _org_of(username)
        if org is None and username.startswith("agent:"):
            org = await _org_of(username.split(":", 1)[1])  # an AI agent acts for the user it was issued to
        if org is None:
            bootstrap = username == settings.ADMIN_USERNAME or (
                settings.DEMO_MODE and username == settings.DEMO_USERNAME)  # read-only demo viewer
            if not bootstrap:
                # Fail closed: a deleted account, or a pre-multi-tenancy token for an identity
                # with no organization, must never fall through to provider access.
                raise TenantError("this identity belongs to no organization; ask an admin to reissue it")
            org = provider  # the bootstrap admin (and demo viewer) is provider staff
    if org == provider:
        if requested and requested != ALL:
            if not await tenant_exists(requested):
                raise TenantError(f"unknown tenant {requested!r}")
            return requested, True
        return ALL, True
    if requested and requested != org:
        raise TenantError("this account can only act in its own tenant")
    return org, False


# Customers cannot touch configuration shared by every tenant.
_PROVIDER_ONLY = re.compile(r"^/(admin/(?!users|tokens|me|invites)|integrations|connectors|threat-feeds|retention|network-scanner|"
                            r"auth/oidc/configs|packs|demo)")
_SHARED_CONTENT = re.compile(r"^/(rules|detections|playbooks|watchlists?|threat-intel|sigma|ai/settings)")
# Response actions use the provider's integrations, so customers can dry-run a
# playbook and answer approvals for their own runs, but not start live runs.
_CUSTOMER_WRITES_OK = re.compile(r"^/threat-intel/(check|retro-hunt)$|^/playbooks/validate$|"
                                 r"^/playbooks/[^/]+/simulate$|^/playbooks/approvals/")


def customer_may(method: str, path: str) -> bool:
    """Whether a customer-tenant principal may call this API path (without the /api/v1 prefix)."""
    if _PROVIDER_ONLY.match(path):
        return False
    if method in ("GET", "HEAD", "OPTIONS"):
        return True
    if _SHARED_CONTENT.match(path) and not _CUSTOMER_WRITES_OK.match(path):
        return False
    return True


def forget(username: Optional[str] = None) -> None:
    """Drop cached memberships (after a user changes organization)."""
    if username is None:
        _cache.clear()
    else:
        _cache.pop(username, None)


@event.listens_for(Session, "after_begin")
def _apply_tenant(session, transaction, connection) -> None:
    """Every transaction of a tenant-bound request runs as that tenant (see migration 0028)."""
    global _role_ok
    tenant = CURRENT.get()
    if tenant is None or tenant == ALL or connection.dialect.name != "postgresql":
        return
    if _role_ok is None:
        _role_ok = bool(connection.execute(text(
            "SELECT 1 FROM pg_roles WHERE rolname = 'siemless_tenant' "
            "AND pg_has_role(current_user, 'siemless_tenant', 'MEMBER')")).scalar())
        if not _role_ok:
            logger.warning("Role siemless_tenant is missing: tenant isolation relies on FORCE ROW LEVEL SECURITY, "
                           "which does not apply if the database user is a superuser")
    if _role_ok:
        connection.execute(text("SET LOCAL ROLE siemless_tenant"))
    connection.execute(text("SELECT set_config('siemless.tenant', :t, true)"), {"t": tenant})
