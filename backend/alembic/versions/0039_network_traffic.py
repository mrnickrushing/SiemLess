"""Traffic by device and service, and versions of device configurations.

Revision ID: 0039
Revises: 0038
"""
import sqlalchemy as sa
from alembic import op

revision = "0039"
down_revision = "0038"
branch_labels = None
depends_on = None

SETTING = "current_setting('siemless.tenant', true)"
VISIBLE = f"(coalesce({SETTING}, '') IN ('', '*') OR tenant_id = {SETTING})"
# table -> parent and the column that names it
NEW = {"network_exporters": ("endpoints", "endpoint_id"), "network_traffic": ("endpoints", "endpoint_id"),
       "network_flows": ("endpoints", "endpoint_id"), "network_backups": ("network_devices", "device_id"),
       "network_configs": ("network_devices", "device_id")}


def _tenant() -> sa.Column:
    return sa.Column("tenant_id", sa.String(64), nullable=False, server_default="default")


def _endpoint(**kw) -> sa.Column:
    return sa.Column("endpoint_id", sa.String(36), sa.ForeignKey("endpoints.id", ondelete="CASCADE"), nullable=False, **kw)


def _device(**kw) -> sa.Column:
    return sa.Column("device_id", sa.String(36), sa.ForeignKey("network_devices.id", ondelete="CASCADE"), nullable=False, **kw)


def _ip(name: str, **kw) -> sa.Column:
    return sa.Column(name, sa.String(45), nullable=False, **kw)


def _time(name: str, **kw) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), **kw)


def _bytes(name: str) -> sa.Column:
    return sa.Column(name, sa.BigInteger(), nullable=False, server_default="0")


def upgrade() -> None:
    op.create_table(
        "network_exporters", _endpoint(primary_key=True), _ip("ip_address", primary_key=True), _tenant(),
        sa.Column("format", sa.String(20), nullable=False), sa.Column("sampled", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("peers", sa.Boolean(), nullable=False, server_default="false"), _bytes("bad"), _time("reported_at", nullable=False),
        sa.Column("reports", sa.JSON(), nullable=False))
    op.create_table(
        "network_traffic", _endpoint(primary_key=True), _ip("exporter", primary_key=True), _time("bucket", primary_key=True), _tenant(),
        _bytes("bytes_in"), _bytes("bytes_out"), _bytes("internal"), _bytes("v6"), _bytes("other"))
    op.create_index("ix_network_traffic_bucket", "network_traffic", ["bucket"])
    op.create_table(
        "network_flows", _endpoint(primary_key=True), _ip("exporter", primary_key=True), _time("bucket", primary_key=True),
        _ip("device_ip", primary_key=True), _ip("peer_ip", primary_key=True), sa.Column("proto", sa.Integer(), primary_key=True),
        sa.Column("port", sa.Integer(), primary_key=True), _tenant(), _bytes("bytes_in"), _bytes("bytes_out"))
    op.create_index("ix_network_flows_bucket", "network_flows", ["bucket"])
    op.create_table(
        "network_backups", _device(primary_key=True), _endpoint(), _tenant(), sa.Column("type", sa.String(20), nullable=False),
        _time("reported_at", nullable=False), _time("ok_at"), sa.Column("error", sa.String(300)),
        sa.Column("failures", sa.Integer(), nullable=False, server_default="0"), sa.Column("command_id", sa.String(36)),
        sa.Column("alerted", sa.Boolean(), nullable=False, server_default="false"))
    op.create_index("ix_network_backups_endpoint_id", "network_backups", ["endpoint_id"])
    op.create_table(
        "network_configs", sa.Column("id", sa.String(36), primary_key=True), _device(), _tenant(),
        sa.Column("sha256", sa.String(64), nullable=False), sa.Column("text", sa.Text(), nullable=False),
        sa.Column("added", sa.Integer()), sa.Column("removed", sa.Integer()), _time("created_at", nullable=False))
    op.create_index("ix_network_configs_device_id", "network_configs", ["device_id", "created_at"])
    for t in NEW:
        op.create_index(f"ix_{t}_tenant_id", t, ["tenant_id"])
    if op.get_bind().dialect.name != "postgresql":
        return
    for t, (parent, column) in NEW.items():
        op.execute(f"CREATE TRIGGER siemless_tenant_inherit BEFORE INSERT OR UPDATE OF {column} ON {t} "
                   f"FOR EACH ROW EXECUTE FUNCTION siemless_inherit_tenant('{parent}', '{column}', 'strict')")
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
