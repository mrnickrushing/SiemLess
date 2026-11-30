"""Add push notification devices.

Revision ID: 0035
Revises: 0034
"""
from alembic import op
import sqlalchemy as sa

revision = "0035"
down_revision = "0034"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "push_devices",
        sa.Column("session_id", sa.String(36), sa.ForeignKey("mobile_sessions.id", ondelete="CASCADE"),
                  primary_key=True),
        sa.Column("token", sa.String(200), nullable=False, unique=True),
        sa.Column("sandbox", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("min_severity", sa.String(20), nullable=False, server_default="critical"),
        sa.Column("approvals", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("show_details", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    # Only the push service and /push read it, outside tenant scope.
    if op.get_bind().dialect.name == "postgresql":
        op.execute("""
        DO $do$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'siemless_tenant') THEN
                REVOKE ALL ON push_devices FROM siemless_tenant;
            END IF;
        END
        $do$
        """)


def downgrade() -> None:
    op.drop_table("push_devices")
