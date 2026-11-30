"""Add case response checklists and documented closure reasons.

Revision ID: 0032
Revises: 0031
"""
from alembic import op
import sqlalchemy as sa

revision = "0032"
down_revision = "0031"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    op.add_column("cases", sa.Column("resolution_reason", sa.Text(), nullable=True))
    op.create_table(
        "case_tasks",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("case_id", sa.String(36), sa.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False),
        sa.Column("tenant_id", sa.String(64), nullable=False, server_default="default"),
        sa.Column("title", sa.String(500), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("assigned_to", sa.String(255), nullable=True),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_by", sa.String(255), nullable=True),
        sa.Column("created_by", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_case_tasks_case_id", "case_tasks", ["case_id"])
    op.create_index("ix_case_tasks_tenant_case_due", "case_tasks", ["tenant_id", "case_id", "due_at"])
    if bind.dialect.name == "postgresql":
        op.execute("CREATE TRIGGER siemless_tenant_inherit BEFORE INSERT OR UPDATE OF case_id ON case_tasks "
                   "FOR EACH ROW EXECUTE FUNCTION siemless_inherit_tenant('cases', 'case_id', 'strict')")
        op.execute("""
        DO $do$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'siemless_tenant') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON case_tasks TO siemless_tenant;
            END IF;
        END
        $do$
        """)
        op.execute("ALTER TABLE case_tasks ENABLE ROW LEVEL SECURITY")
        op.execute("ALTER TABLE case_tasks FORCE ROW LEVEL SECURITY")
        op.execute("CREATE POLICY siemless_tenant_isolation ON case_tasks USING "
                   "(coalesce(current_setting('siemless.tenant', true), '') IN ('', '*') "
                   "OR tenant_id = current_setting('siemless.tenant', true)) WITH CHECK "
                   "(coalesce(current_setting('siemless.tenant', true), '') IN ('', '*') "
                   "OR tenant_id = current_setting('siemless.tenant', true))")


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute("DROP POLICY IF EXISTS siemless_tenant_isolation ON case_tasks")
        op.execute("ALTER TABLE case_tasks NO FORCE ROW LEVEL SECURITY")
        op.execute("ALTER TABLE case_tasks DISABLE ROW LEVEL SECURITY")
        op.execute("DROP TRIGGER IF EXISTS siemless_tenant_inherit ON case_tasks")
    op.drop_index("ix_case_tasks_tenant_case_due", table_name="case_tasks")
    op.drop_index("ix_case_tasks_case_id", table_name="case_tasks")
    op.drop_table("case_tasks")
    op.drop_column("cases", "resolution_reason")
