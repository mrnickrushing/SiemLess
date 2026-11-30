"""Network probes, devices and checks; tenant isolation for network scans.

Revision ID: 0037
Revises: 0036
"""
import sqlalchemy as sa
from alembic import op

revision = "0037"
down_revision = "0036"
branch_labels = None
depends_on = None

SETTING = "current_setting('siemless.tenant', true)"
VISIBLE = f"(coalesce({SETTING}, '') IN ('', '*') OR tenant_id = {SETTING})"
NEW = ("network_probes", "network_devices", "network_samples")
SCANS = ("network_scans", "network_scan_hosts")


def _tenant() -> sa.Column:
    return sa.Column("tenant_id", sa.String(64), nullable=False, server_default="default")


def _endpoint(**kw) -> sa.Column:
    return sa.Column("endpoint_id", sa.String(36), sa.ForeignKey("endpoints.id", ondelete="CASCADE"), **kw)


def _time(name: str, **kw) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), **kw)


def upgrade() -> None:
    pg = op.get_bind().dialect.name == "postgresql"
    op.create_table(
        "network_probes", _endpoint(primary_key=True), _tenant(),
        sa.Column("networks", sa.JSON(), nullable=False), sa.Column("baselined", sa.JSON(), nullable=False),
        sa.Column("scan_queued", sa.JSON(), nullable=False),
        sa.Column("scan_interval_hours", sa.Integer(), nullable=False, server_default="6"),
        sa.Column("alert_new", sa.Boolean(), nullable=False, server_default="true"),
        _time("reported_at"), _time("offline_since"),
        sa.Column("internet_up", sa.Boolean()), sa.Column("internet_latency_ms", sa.Float()),
        sa.Column("outages", sa.JSON(), nullable=False))
    op.create_table(
        "network_devices", sa.Column("id", sa.String(36), primary_key=True), _endpoint(nullable=False), _tenant(),
        sa.Column("ident", sa.String(64), nullable=False), sa.Column("ip_address", sa.String(45), nullable=False),
        sa.Column("mac_address", sa.String(17)), sa.Column("hostname", sa.String(255)), sa.Column("name", sa.String(120)),
        sa.Column("open_ports", sa.JSON(), nullable=False),
        sa.Column("online", sa.Boolean(), nullable=False, server_default="true"), sa.Column("latency_ms", sa.Float()),
        sa.Column("known", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("watched", sa.Boolean(), nullable=False, server_default="false"), sa.Column("watch_port", sa.Integer()),
        sa.Column("failures", sa.Integer(), nullable=False, server_default="0"), _time("down_since"),
        _time("first_seen", nullable=False, server_default=sa.func.now()),
        _time("last_seen", nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("endpoint_id", "ident", name="uq_network_devices_ident"))
    op.create_index("ix_network_devices_tenant_id", "network_devices", ["tenant_id"])
    op.create_table(
        "network_samples", sa.Column("subject_id", sa.String(36), primary_key=True), _time("bucket", primary_key=True),
        _endpoint(nullable=False), _tenant(), sa.Column("ok", sa.Integer(), nullable=False),
        sa.Column("failed", sa.Integer(), nullable=False), sa.Column("total_ms", sa.Float(), nullable=False))
    op.create_index("ix_network_samples_bucket", "network_samples", ["bucket"])
    op.create_index("ix_network_samples_endpoint_id", "network_samples", ["endpoint_id"])
    # Scans had no tenant. They go to the organization of whoever started them, or stay with the provider.
    for t in SCANS:
        op.add_column(t, _tenant())
        op.create_index(f"ix_{t}_tenant_id", t, ["tenant_id"])
    op.add_column("network_scans", _endpoint(nullable=True))
    op.create_index("ix_network_scans_endpoint_id", "network_scans", ["endpoint_id"])
    op.execute("UPDATE network_scans SET tenant_id = o.org FROM (SELECT username, min(org_id) AS org FROM org_users "
               "GROUP BY username HAVING count(DISTINCT org_id) = 1) o WHERE o.username = network_scans.created_by")
    op.execute("UPDATE network_scan_hosts SET tenant_id = s.tenant_id FROM network_scans s "
               "WHERE s.id = network_scan_hosts.scan_id")
    if not pg:
        return
    for child, parent, fk in [(t, "endpoints", "endpoint_id") for t in NEW + ("network_scans",)] + [
            ("network_scan_hosts", "network_scans", "scan_id")]:
        op.execute(f"CREATE TRIGGER siemless_tenant_inherit BEFORE INSERT OR UPDATE OF {fk} ON {child} "
                   f"FOR EACH ROW EXECUTE FUNCTION siemless_inherit_tenant('{parent}', '{fk}', 'strict')")
    for t in NEW + SCANS:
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
    if op.get_bind().dialect.name == "postgresql":
        for t in SCANS:
            op.execute(f"DROP TRIGGER IF EXISTS siemless_tenant_inherit ON {t}")
            op.execute(f"DROP POLICY IF EXISTS siemless_tenant_isolation ON {t}")
            op.execute(f"ALTER TABLE {t} NO FORCE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE {t} DISABLE ROW LEVEL SECURITY")
    op.execute("DELETE FROM network_scans WHERE endpoint_id IS NOT NULL")
    op.drop_index("ix_network_scans_endpoint_id", "network_scans")
    op.drop_column("network_scans", "endpoint_id")
    for t in SCANS:
        op.drop_index(f"ix_{t}_tenant_id", t)
        op.drop_column(t, "tenant_id")
    for t in reversed(NEW):
        op.drop_table(t)
