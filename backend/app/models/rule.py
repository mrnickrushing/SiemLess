import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, JSON, String, Text, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class CorrelationRule(Base):
    __tablename__ = "correlation_rules"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )

    # Identity
    name: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    # Classification
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="medium")
    category: Mapped[str] = mapped_column(String(50), nullable=False, default="system")

    # Rule logic
    condition: Mapped[dict] = mapped_column(JSON, nullable=False)
    threshold: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    time_window: Mapped[int] = mapped_column(Integer, nullable=False, default=300)  # seconds

    # MITRE ATT&CK mapping. ``mitre_technique`` is the primary technique (kept
    # for backwards compatibility and copied onto alerts); ``mitre_techniques``
    # holds the full list used by the coverage view.
    mitre_tactic: Mapped[str | None] = mapped_column(String(100), nullable=True)
    mitre_technique: Mapped[str | None] = mapped_column(String(100), nullable=True)
    mitre_techniques: Mapped[list | None] = mapped_column(JSON, nullable=True)

    # Detection-as-code provenance
    rule_uid: Mapped[str | None] = mapped_column(String(100), nullable=True, unique=True)
    source: Mapped[str] = mapped_column(
        String(20), nullable=False, default="custom", server_default="custom"
    )  # builtin | sigma | custom
    source_document: Mapped[str | None] = mapped_column(Text, nullable=True)  # original Sigma YAML
    pack_id: Mapped[str | None] = mapped_column(String(60), nullable=True, index=True)  # content pack
    # Sigma sync: which subscribed source owns this rule, the hash of the upstream file it was
    # built from, and whether an analyst edited it (sync then leaves the logic alone).
    sigma_source_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    upstream_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    upstream_path: Mapped[str | None] = mapped_column(String(500), nullable=True)  # file it came from
    local_override: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")

    # Timestamps
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )
    last_triggered: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Statistics
    trigger_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    suppressed_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )

    # Alert templates
    alert_title_template: Mapped[str] = mapped_column(
        String(500), nullable=False, default="{rule_name} triggered"
    )
    alert_description_template: Mapped[str] = mapped_column(
        Text, nullable=False, default="Rule {rule_name} triggered {count} times in {window} seconds."
    )

    # Tags
    tags: Mapped[list | None] = mapped_column(JSON, nullable=True)

    @property
    def techniques(self) -> list[str]:
        out = [t for t in (self.mitre_techniques or []) if t]
        if self.mitre_technique and self.mitre_technique not in out:
            out.insert(0, self.mitre_technique)
        return out

    def __repr__(self) -> str:
        return f"<CorrelationRule id={self.id} name={self.name!r} enabled={self.enabled}>"


class RuleSuppression(Base):
    """
    Tuning without touching rule logic: events matching a suppression are
    dropped before they count towards a rule's threshold.

    ``rule_id`` NULL means the suppression applies to every rule (global
    allowlist, e.g. a vulnerability scanner's IP).
    """

    __tablename__ = "rule_suppressions"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    rule_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("correlation_rules.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    field: Mapped[str | None] = mapped_column(String(255), nullable=True)
    op: Mapped[str] = mapped_column(String(20), nullable=False, default="equals", server_default="equals")
    value: Mapped[object | None] = mapped_column(JSON, nullable=True)
    condition: Mapped[dict | None] = mapped_column(JSON, nullable=True)  # full condition group
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="true")
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    last_hit_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    def __repr__(self) -> str:
        return f"<RuleSuppression id={self.id} rule_id={self.rule_id} name={self.name!r}>"
