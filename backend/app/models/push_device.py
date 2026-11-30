"""An iPhone or iPad that asked for push notifications. Tied to the native app session it signed in with."""
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class PushDevice(Base):
    __tablename__ = "push_devices"

    # One device per app session: signing out, a password change or account removal ends both.
    session_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("mobile_sessions.id", ondelete="CASCADE"), primary_key=True)
    token: Mapped[str] = mapped_column(String(200), nullable=False, unique=True)
    sandbox: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    min_severity: Mapped[str] = mapped_column(String(20), nullable=False, default="critical", server_default="critical")
    approvals: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="true")
    show_details: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now(),
                                                 onupdate=func.now())
