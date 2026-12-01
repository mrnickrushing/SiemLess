"""Device health over SNMP, its history, and vulnerabilities of network devices.

Revision ID: 0038
Revises: 0037
"""
import sqlalchemy as sa
from alembic import op

revision = "0038"
down_revision = "0037"
branch_labels = None
depends_on = None

SETTING = "current_setting('siemless.tenant', true)"
VISIBLE = f"(coalesce({SETTING}, '') IN ('', '*') OR tenant_id = {SETTING})"
NEW = ("network_health", "network_metrics", "network_cves")


def _tenant() -> sa.Column:
    return sa.Column("tenant_id", sa.String(64), nullable=False, server_default="default")


def _device() -> sa.Column:
    return sa.Column("device_id", sa.String(36), sa.ForeignKey("network_devices.id", ondelete="CASCADE"), primary_key=True)


def _time(name: str, **kw) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), **kw)


def _count(name: str) -> sa.Column:
    return sa.Column(name, sa.Integer(), nullable=False, server_default="0")


def upgrade() -> None:
    op.add_column("network_probes", sa.Column("cve_daily", sa.Boolean(), nullable=False, server_default="false"))
    op.create_table(
        "network_health", _device(),
        sa.Column("endpoint_id", sa.String(36), sa.ForeignKey("endpoints.id", ondelete="CASCADE"), nullable=False), _tenant(),
        _time("reported_at", nullable=False), _time("answered_at"), sa.Column("error", sa.String(300)), _count("failures"),
        sa.Column("sys_name", sa.String(255)), sa.Column("descr", sa.String(500)), sa.Column("object_id", sa.String(255)),
        _count("services"), sa.Column("model", sa.String(100)), sa.Column("firmware", sa.String(100)),
        sa.Column("serial", sa.String(100)), sa.Column("uptime_s", sa.BigInteger()), sa.Column("cpu", sa.Float()),
        sa.Column("mem_used", sa.BigInteger()), sa.Column("mem_total", sa.BigInteger()), _count("high_cpu"), _count("high_mem"),
        sa.Column("ports", sa.JSON(), nullable=False), sa.Column("watched_ports", sa.JSON(), nullable=False),
        sa.Column("ports_down", sa.JSON(), nullable=False), sa.Column("neighbours", sa.JSON(), nullable=False),
        sa.Column("learned", sa.JSON(), nullable=False), _time("mapped_at"), sa.Column("product", sa.String(200)),
        sa.Column("cve_product", sa.String(200)), sa.Column("cve_state", sa.String(20)), _time("cve_at"),
        sa.Column("cve_partial", sa.Boolean(), nullable=False, server_default="false"))
    op.create_index("ix_network_health_endpoint_id", "network_health", ["endpoint_id"])
    op.create_index("ix_network_health_tenant_id", "network_health", ["tenant_id"])
    op.create_table(
        "network_metrics", _device(), _time("bucket", primary_key=True), _tenant(), sa.Column("cpu", sa.Float()),
        sa.Column("mem", sa.Float()), sa.Column("ports", sa.JSON(), nullable=False))
    op.create_index("ix_network_metrics_bucket", "network_metrics", ["bucket"])
    op.create_table(
        "network_cves", _device(), sa.Column("cve_id", sa.String(30), primary_key=True), _tenant(),
        sa.Column("score", sa.Float()), sa.Column("severity", sa.String(10), nullable=False),
        sa.Column("description", sa.String(1000)), sa.Column("published", sa.String(10)),
        sa.Column("exploited", sa.Boolean(), nullable=False), sa.Column("versioned", sa.Boolean(), nullable=False),
        sa.Column("conditional", sa.Boolean(), nullable=False),
        sa.Column("ignored", sa.Boolean(), nullable=False, server_default="false"))
    op.create_index("ix_network_cves_tenant_id", "network_cves", ["tenant_id"])
    if op.get_bind().dialect.name != "postgresql":
        return
    for t in NEW:
        op.execute(f"CREATE TRIGGER siemless_tenant_inherit BEFORE INSERT OR UPDATE OF device_id ON {t} "
                   "FOR EACH ROW EXECUTE FUNCTION siemless_inherit_tenant('network_devices', 'device_id', 'strict')")
        op.execute(f"""
        DO $do$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'siemless_tenant') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON {t} TO siemless_tenant;
            END IF;
        END
        $do$
        """)
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY siemless_tenant_isolation ON {t} USING {VISIBLE} WITH CHECK {VISIBLE}")


def downgrade() -> None:
    for t in reversed(NEW):
        op.drop_table(t)
    op.drop_column("network_probes", "cve_daily")
