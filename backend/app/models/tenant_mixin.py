"""The tenant column on customer data, and the request's tenant (see app/services/tenancy.py)."""
from __future__ import annotations

from contextvars import ContextVar
from typing import Optional

from sqlalchemy import String
from sqlalchemy.orm import Mapped, mapped_column

ALL = "*"
DEFAULT = "default"
CURRENT: ContextVar[Optional[str]] = ContextVar("siemless_tenant", default=None)
IDENTITY_TENANT: ContextVar[Optional[str]] = ContextVar("siemless_identity_tenant", default=None)


def write_tenant() -> str:
    """The tenant new rows belong to."""
    t = CURRENT.get()
    return t if t and t != ALL else DEFAULT


class TenantMixin:
    tenant_id: Mapped[str] = mapped_column(String(64), nullable=False, default=lambda: write_tenant(),
                                           server_default=DEFAULT)
