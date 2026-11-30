"""Add revocable mobile refresh sessions and playbook worker leases.

Revision ID: 0033
Revises: 0032
"""
from alembic import op
import sqlalchemy as sa

revision = "0033"
down_revision = "0032"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("playbook_runs", sa.Column("lease_owner", sa.String(64), nullable=True))
    op.add_column("playbook_runs", sa.Column("lease_until", sa.DateTime(timezone=True), nullable=True))
    op.create_table(
        "mobile_sessions",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("username", sa.String(255), nullable=False),
        sa.Column("tenant_id", sa.String(64), nullable=True),
        sa.Column("refresh_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("device_name", sa.String(255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_mobile_sessions_username", "mobile_sessions", ["username"])


def downgrade() -> None:
    op.drop_index("ix_mobile_sessions_username", table_name="mobile_sessions")
    op.drop_table("mobile_sessions")
    op.drop_column("playbook_runs", "lease_until")
    op.drop_column("playbook_runs", "lease_owner")
