"""Add immutable correlation-rule version history.

Revision ID: 0030
Revises: 0029
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

revision = "0030"
down_revision = "0029"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "correlation_rule_versions",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("rule_id", UUID(as_uuid=True), sa.ForeignKey("correlation_rules.id", ondelete="CASCADE"), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("snapshot", sa.JSON(), nullable=False),
        sa.Column("actor", sa.String(255), nullable=True),
        sa.Column("change_reason", sa.String(1000), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("rule_id", "version", name="uq_rule_version_number"),
    )
    op.create_index("ix_correlation_rule_versions_rule_id", "correlation_rule_versions", ["rule_id"])


def downgrade() -> None:
    op.drop_index("ix_correlation_rule_versions_rule_id", table_name="correlation_rule_versions")
    op.drop_table("correlation_rule_versions")
