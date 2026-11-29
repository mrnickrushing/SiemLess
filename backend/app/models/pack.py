"""Installed content packs (app/services/packs)."""
from datetime import datetime
from typing import Optional

from sqlalchemy import JSON, Boolean, DateTime, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class ContentPack(Base):
    __tablename__ = "content_packs"

    id: Mapped[str] = mapped_column(String(60), primary_key=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    version: Mapped[str] = mapped_column(String(20), nullable=False)
    source: Mapped[str] = mapped_column(String(20), nullable=False)          # builtin | upload
    files: Mapped[dict] = mapped_column(JSON, nullable=False)                # path -> text
    digest: Mapped[str] = mapped_column(String(64), nullable=False)
    signed_by: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    test_report: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    installed_by: Mapped[str] = mapped_column(String(255), nullable=False)
    installed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="true")
