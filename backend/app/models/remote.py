"""What was done to and through computers with an agent from afar, by whom and why."""
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, ForeignKey, Integer, JSON, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.tenant_mixin import TenantMixin


class RemoteUse(TenantMixin, Base):
    __tablename__ = "remote_uses"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    endpoint_id: Mapped[str] = mapped_column(String(36), ForeignKey("endpoints.id", ondelete="CASCADE"), nullable=False, index=True)
    command_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True, index=True)
    batch_id: Mapped[str] = mapped_column(String(36), nullable=False)               # asked for together
    kind: Mapped[str] = mapped_column(String(10), nullable=False)                    # restart | reboot | run | session
    target: Mapped[str] = mapped_column(String(100), nullable=False, default="", server_default="")
    approver: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)       # as the agent knows them
    # waiting (for the computer to join) | sent | running | done | failed | refused | expired | stopped
    status: Mapped[str] = mapped_column(String(10), nullable=False)
    requested_by: Mapped[str] = mapped_column(String(255), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)
    began_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    ended_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    stopped_by: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    transferred: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")  # kilobytes, encrypted
    result: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
