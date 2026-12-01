"""Endpoint agents (agent/ in the repository) and the commands queued for them."""
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.tenant_mixin import TenantMixin


class Endpoint(TenantMixin, Base):
    __tablename__ = "endpoints"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    os: Mapped[str] = mapped_column(String(40), nullable=False)
    os_version: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    arch: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    agent_version: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    ip_addresses: Mapped[Optional[list]] = mapped_column(JSON, nullable=True)
    token_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)     # its endpoint-scoped API token
    enrolled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    isolated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    atomic_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    capabilities: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)       # what the agent reports it can do
    status_detail: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)      # last heartbeat payload (bounded)
    tags: Mapped[Optional[list]] = mapped_column(JSON, nullable=True)
    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")


class EndpointCommand(TenantMixin, Base):
    __tablename__ = "endpoint_commands"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    endpoint_id: Mapped[str] = mapped_column(String(36), ForeignKey("endpoints.id", ondelete="CASCADE"),
                                             nullable=False, index=True)
    kind: Mapped[str] = mapped_column(String(30), nullable=False)        # isolate | unisolate | inventory | atomic | net_scan | net_tool | net_config | remote_action | remote_open
    params: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")  # pending|sent|done|failed|expired
    requested_by: Mapped[str] = mapped_column(String(255), nullable=False)
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    sent_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    result: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
