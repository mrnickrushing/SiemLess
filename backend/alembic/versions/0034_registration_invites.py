"""Add one-time registration invites.

Revision ID: 0034
Revises: 0033
"""
from alembic import op
import sqlalchemy as sa

revision = "0034"
down_revision = "0033"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "registration_invites",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("code_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("org_id", sa.String(36), nullable=False),
        sa.Column("role", sa.String(30), nullable=False),
        sa.Column("note", sa.String(255), nullable=True),
        sa.Column("created_by", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("used_by", sa.String(255), nullable=True),
    )
    op.create_index("ix_registration_invites_org_id", "registration_invites", ["org_id"])
    if op.get_bind().dialect.name == "postgresql":
        op.execute("""
        DO $do$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'siemless_tenant') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON registration_invites TO siemless_tenant;
            END IF;
        END
        $do$
        """)


def downgrade() -> None:
    op.drop_index("ix_registration_invites_org_id", table_name="registration_invites")
    op.drop_table("registration_invites")
