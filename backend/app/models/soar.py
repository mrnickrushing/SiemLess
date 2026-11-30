"""SOAR Playbook models."""
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, Integer, JSON, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.tenant_mixin import TenantMixin


class Playbook(Base):
    __tablename__ = "playbooks"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    trigger_type: Mapped[str] = mapped_column(
        String(50), nullable=False
    )  # detection/alert_severity/alert_rule/manual
    trigger_config: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    steps: Mapped[Optional[list]] = mapped_column(JSON, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_triggered_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    run_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    # Playbook-as-code provenance and safety mode
    playbook_uid: Mapped[Optional[str]] = mapped_column(String(100), nullable=True, unique=True)
    source: Mapped[str] = mapped_column(String(20), nullable=False, default="custom", server_default="custom")
    pack_id: Mapped[Optional[str]] = mapped_column(String(60), nullable=True, index=True)  # content pack
    # dry_run: every step is rendered and recorded, external systems are never called.
    # live: actions execute (approval gates still apply). Only admins can switch.
    mode: Mapped[str] = mapped_column(String(10), nullable=False, default="dry_run", server_default="dry_run")
    meta: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)  # attack, owner, severity, version, refs
    updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_by: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    def __repr__(self) -> str:
        return f"<Playbook name={self.name!r} enabled={self.enabled} mode={self.mode}>"


class PlaybookRun(TenantMixin, Base):
    __tablename__ = "playbook_runs"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    playbook_id: Mapped[str] = mapped_column(
        String(36), nullable=False, index=True
    )
    alert_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True, index=True)
    triggered_by: Mapped[str] = mapped_column(String(255), nullable=False, default="system")
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    finished_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    status: Mapped[str] = mapped_column(
        String(30), nullable=False, default="running"
    )  # queued/running/waiting_approval/completed/failed/aborted
    step_results: Mapped[Optional[list]] = mapped_column(JSON, nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    mode: Mapped[str] = mapped_column(String(10), nullable=False, default="live", server_default="live")
    playbook_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    # Steps as they were when the run started: a resumed run never picks up edits.
    playbook_snapshot: Mapped[Optional[list]] = mapped_column(JSON, nullable=True)
    state: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)  # executor RunState (resumable)
    updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    lease_owner: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    lease_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    def __repr__(self) -> str:
        return f"<PlaybookRun id={self.id} status={self.status}>"


class PlaybookApproval(TenantMixin, Base):
    """A paused playbook run waiting for a human decision."""

    __tablename__ = "playbook_approvals"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    run_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    playbook_id: Mapped[str] = mapped_column(String(36), nullable=False)
    playbook_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    step_id: Mapped[str] = mapped_column(String(64), nullable=False)
    alert_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    mode: Mapped[str] = mapped_column(String(10), nullable=False, default="live")
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    plan: Mapped[Optional[list]] = mapped_column(JSON, nullable=True)   # rendered next steps
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="pending", index=True
    )  # pending/approved/rejected/expired
    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    decided_by: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    decided_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    decision_note: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
