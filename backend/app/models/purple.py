"""Purple-team validation runs: an atomic test on a lab endpoint and whether detection caught it."""
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import JSON, DateTime, ForeignKey, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.tenant_mixin import TenantMixin


class PurpleRun(TenantMixin, Base):
    __tablename__ = "purple_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    endpoint_id: Mapped[str] = mapped_column(String(36), ForeignKey("endpoints.id", ondelete="CASCADE"),
                                             nullable=False, index=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    test_id: Mapped[str] = mapped_column(String(80), nullable=False)
    technique: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    expected_rules: Mapped[list] = mapped_column(JSON, nullable=False)
    command_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="queued")  # queued|executed|detected|missed|failed
    requested_by: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    executed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    alert_ids: Mapped[Optional[list]] = mapped_column(JSON, nullable=True)
    details: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
