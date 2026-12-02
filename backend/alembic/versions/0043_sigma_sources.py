"""Sigma rule sources (SigmaHQ sync) and sync runs.

Revision ID: 0043
Revises: 0042
Create Date: 2026-12-02
"""
import sqlalchemy as sa
from alembic import op

revision = "0043"
down_revision = "0042"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "sigma_sources",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(120), nullable=False, unique=True),
        sa.Column("url", sa.Text(), nullable=False),
        sa.Column("ref", sa.String(200), nullable=False, server_default="master"),
        sa.Column("include", sa.JSON(), nullable=False),
        sa.Column("exclude", sa.JSON(), nullable=False),
        sa.Column("min_status", sa.String(20), nullable=False, server_default="test"),
        sa.Column("min_level", sa.String(20), nullable=False, server_default="medium"),
        sa.Column("enable_new", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("interval_hours", sa.Integer(), nullable=False, server_default="24"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_revision", sa.String(200), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_by", sa.String(255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_table(
        "sigma_sync_runs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("source_id", sa.String(36), sa.ForeignKey("sigma_sources.id", ondelete="CASCADE"),
                  nullable=False, index=True),
        sa.Column("dry_run", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("revision", sa.String(200), nullable=True),
        sa.Column("stats", sa.JSON(), nullable=True),
        sa.Column("changes", sa.JSON(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("triggered_by", sa.String(255), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column("correlation_rules", sa.Column("sigma_source_id", sa.String(36), nullable=True))
    op.add_column("correlation_rules", sa.Column("upstream_hash", sa.String(64), nullable=True))
    op.add_column("correlation_rules", sa.Column("upstream_path", sa.String(500), nullable=True))
    op.add_column("correlation_rules", sa.Column("local_override", sa.Boolean(), nullable=False,
                                                 server_default=sa.false()))
    op.create_index("ix_correlation_rules_sigma_source_id", "correlation_rules", ["sigma_source_id"])


def downgrade() -> None:
    op.drop_index("ix_correlation_rules_sigma_source_id", "correlation_rules")
    op.drop_column("correlation_rules", "local_override")
    op.drop_column("correlation_rules", "upstream_path")
    op.drop_column("correlation_rules", "upstream_hash")
    op.drop_column("correlation_rules", "sigma_source_id")
    op.drop_table("sigma_sync_runs")
    op.drop_table("sigma_sources")
