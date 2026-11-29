"""RBAC and Multi-tenancy models."""
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import JSON, BigInteger, Boolean, DateTime, String, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.types import EncryptedText


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    slug: Mapped[str] = mapped_column(String(100), nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    def __repr__(self) -> str:
        """
        Provide an unambiguous string representation of the Organization for debugging.
        
        Returns:
            repr_str (str): String of the form "<Organization name='...'>".
        """
        return f"<Organization name={self.name!r}>"


class OrgUser(Base):
    __tablename__ = "org_users"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    org_id: Mapped[str] = mapped_column(
        String(36), nullable=False, index=True
    )
    username: Mapped[str] = mapped_column(String(255), nullable=False)
    email: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    role: Mapped[str] = mapped_column(
        String(30), nullable=False, default="analyst"
    )  # admin/analyst/readonly
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    # Local sign-in (bcrypt). NULL = SSO-only account.
    password_hash: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="true")
    display_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    external_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)  # SCIM externalId
    # TOTP MFA: seed encrypted at rest, recovery codes stored as SHA-256 hashes.
    mfa_secret: Mapped[Optional[str]] = mapped_column(EncryptedText, nullable=True)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    mfa_last_step: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    mfa_recovery_hashes: Mapped[Optional[list]] = mapped_column(JSON, nullable=True)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    deleted_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)  # SCIM delete

    __table_args__ = (
        UniqueConstraint("org_id", "username", name="uq_org_users_org_username"),
    )

    def __repr__(self) -> str:
        """
        Return a concise machine-friendly representation of the OrgUser instance.
        
        The string includes the model name and the `username` and `role` fields (e.g. "<OrgUser username='alice' role=admin>").
        
        Returns:
            str: Representation in the format "<OrgUser username='... ' role=...>".
        """
        return f"<OrgUser username={self.username!r} role={self.role}>"


class APIToken(Base):
    __tablename__ = "api_tokens"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    username: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    token_hash: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    description: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    # full = same rights as the user; agent = read + propose (see app/services/scopes.py);
    # ingest = POST /ingest/* only
    scope: Mapped[str] = mapped_column(String(20), nullable=False, default="full", server_default="full")
    tenant_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)  # MULTI_TENANT: token's tenant
    expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    def __repr__(self) -> str:
        """
        Developer-facing string representation of the APIToken that includes the token owner's username.
        
        Returns:
            A string in the format "<APIToken username='...'>" suitable for debugging and logging.
        """
        return f"<APIToken username={self.username!r}>"
