"""Remote control: what was done, by whom and why.

Revision ID: 0041
Revises: 0040
"""
import sqlalchemy as sa
from alembic import op

revision = "0041"
down_revision = "0040"
branch_labels = None
depends_on = None

SETTING = "current_setting('siemless.tenant', true)"
VISIBLE = f"(coalesce({SETTING}, '') IN ('', '*') OR tenant_id = {SETTING})"
T = "remote_uses"


def upgrade() -> None:
    op.create_table(
        T, sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(64), nullable=False, server_default="default"),
        sa.Column("endpoint_id", sa.String(36), sa.ForeignKey("endpoints.id", ondelete="CASCADE"), nullable=False),
        sa.Column("command_id", sa.String(36)), sa.Column("batch_id", sa.String(36), nullable=False),
        sa.Column("kind", sa.String(10), nullable=False), sa.Column("target", sa.String(100), nullable=False, server_default=""),
        sa.Column("approver", sa.String(32)), sa.Column("status", sa.String(10), nullable=False),
        sa.Column("requested_by", sa.String(255), nullable=False), sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("began_at", sa.DateTime(timezone=True)), sa.Column("ended_at", sa.DateTime(timezone=True)),
        sa.Column("stopped_by", sa.String(255)), sa.Column("transferred", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("result", sa.JSON()))
    for c in ("endpoint_id", "command_id", "created_at", "tenant_id"):
        op.create_index(f"ix_{T}_{c}", T, [c])
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute(f"CREATE TRIGGER siemless_tenant_inherit BEFORE INSERT OR UPDATE OF endpoint_id ON {T} "
               "FOR EACH ROW EXECUTE FUNCTION siemless_inherit_tenant('endpoints', 'endpoint_id', 'strict')")
    op.execute(f"""
    DO $do$
    BEGIN
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'siemless_tenant') THEN
            GRANT SELECT, INSERT, UPDATE, DELETE ON {T} TO siemless_tenant;
        END IF;
    END
    $do$
    """)
    op.execute(f"ALTER TABLE {T} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {T} FORCE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY siemless_tenant_isolation ON {T} USING {VISIBLE} WITH CHECK {VISIBLE}")


def downgrade() -> None:
    op.drop_table(T)
