"""What devices told the agent that inspected them.

Revision ID: 0042
Revises: 0041
"""
import sqlalchemy as sa
from alembic import op

revision = "0042"
down_revision = "0041"
branch_labels = None
depends_on = None

SETTING = "current_setting('siemless.tenant', true)"
VISIBLE = f"(coalesce({SETTING}, '') IN ('', '*') OR tenant_id = {SETTING})"
T = "network_inspections"


def upgrade() -> None:
    op.create_table(
        T, sa.Column("device_id", sa.String(36), sa.ForeignKey("network_devices.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("tenant_id", sa.String(64), nullable=False, server_default="default"),
        sa.Column("endpoint_id", sa.String(36), sa.ForeignKey("endpoints.id", ondelete="CASCADE"), nullable=False),
        sa.Column("command_id", sa.String(36), nullable=False), sa.Column("asked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("asked_by", sa.String(255), nullable=False), sa.Column("status", sa.String(10), nullable=False),
        sa.Column("error", sa.String(300)), sa.Column("done_at", sa.DateTime(timezone=True)),
        sa.Column("every", sa.Boolean(), nullable=False, server_default="false"), sa.Column("ports", sa.JSON(), nullable=False),
        sa.Column("facts", sa.JSON(), nullable=False))
    for c in ("endpoint_id", "command_id", "tenant_id"):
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
