"""AI triage of single events.

Revision ID: 0036
Revises: 0035
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

revision = "0036"
down_revision = "0035"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ai_event_triage",
        # No foreign key: security_events is partitioned, so its id alone is not unique to PostgreSQL.
        sa.Column("event_id", UUID(as_uuid=True), primary_key=True),
        sa.Column("tenant_id", sa.String(64), nullable=False, server_default="default"),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("run_id", sa.String(36), nullable=False),
        sa.Column("requested_by", sa.String(255), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("model", sa.String(100), nullable=True),
        sa.Column("result", sa.JSON(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
    )
    op.create_index("ix_ai_event_triage_finished_at", "ai_event_triage", ["finished_at"])
    if op.get_bind().dialect.name == "postgresql":
        op.execute("""
        DO $do$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'siemless_tenant') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON ai_event_triage TO siemless_tenant;
            END IF;
        END
        $do$
        """)
        op.execute("ALTER TABLE ai_event_triage ENABLE ROW LEVEL SECURITY")
        op.execute("ALTER TABLE ai_event_triage FORCE ROW LEVEL SECURITY")
        op.execute("CREATE POLICY siemless_tenant_isolation ON ai_event_triage USING "
                   "(coalesce(current_setting('siemless.tenant', true), '') IN ('', '*') "
                   "OR tenant_id = current_setting('siemless.tenant', true)) WITH CHECK "
                   "(coalesce(current_setting('siemless.tenant', true), '') IN ('', '*') "
                   "OR tenant_id = current_setting('siemless.tenant', true))")


def downgrade() -> None:
    op.drop_table("ai_event_triage")
