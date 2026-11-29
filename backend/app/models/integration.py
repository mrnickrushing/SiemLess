"""Integration configuration model (Jira, ServiceNow, generic)."""
import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.types import EncryptedJSON


class IntegrationConfig(Base):
    __tablename__ = "integration_configs"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    integration_type: Mapped[str] = mapped_column(
        String(30), nullable=False
    )  # jira/servicenow/generic
    config: Mapped[dict] = mapped_column(EncryptedJSON, nullable=False, default=dict)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    def __repr__(self) -> str:
        """
        Return a concise developer-facing representation of the IntegrationConfig.
        
        Returns:
            str: A string in the form "<IntegrationConfig name='...'' type=...>" showing the instance's `name` and `integration_type`.
        """
        return f"<IntegrationConfig name={self.name!r} type={self.integration_type}>"
