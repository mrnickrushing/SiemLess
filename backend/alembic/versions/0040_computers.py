"""Health of computers with an agent, and cloud apps.

Revision ID: 0040
Revises: 0039
"""
import sqlalchemy as sa
from alembic import op

revision = "0040"
down_revision = "0039"
branch_labels = None
depends_on = None

SETTING = "current_setting('siemless.tenant', true)"
VISIBLE = f"(coalesce({SETTING}, '') IN ('', '*') OR tenant_id = {SETTING})"
CHILDREN = ("computers", "computer_metrics", "cloud_app_uses")
NEW = (*CHILDREN, "cloud_apps")


def _tenant() -> sa.Column:
    return sa.Column("tenant_id", sa.String(64), nullable=False, server_default="default")


def _endpoint() -> sa.Column:
    return sa.Column("endpoint_id", sa.String(36), sa.ForeignKey("endpoints.id", ondelete="CASCADE"), primary_key=True)


def _time(name: str, **kw) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), **kw)


def _count(name: str, kind=sa.BigInteger) -> sa.Column:
    return sa.Column(name, kind(), nullable=False, server_default="0")


def _float(name: str) -> sa.Column:
    return sa.Column(name, sa.Float())


def _json(name: str) -> sa.Column:
    return sa.Column(name, sa.JSON(), nullable=False)


def upgrade() -> None:
    op.create_table(
        "computers", _endpoint(), _tenant(), _time("reported_at", nullable=False),
        sa.Column("always_on", sa.Boolean(), nullable=False, server_default="false"), sa.Column("os_name", sa.String(100)),
        _count("uptime_s"), _count("cores", sa.Integer), _float("cpu"), _count("mem_used"), _count("mem_total"), _count("swap_used"),
        _count("swap_total"), _float("in_bps"), _float("out_bps"), _json("disks"), _json("services"), _json("processes"),
        sa.Column("wifi", sa.JSON()), _float("gateway_ms"), _float("internet_ms"), _float("mbps"), _time("mbps_at"),
        _count("high_cpu", sa.Integer), _count("high_mem", sa.Integer), _json("full"), _json("stopped"), _time("offline_since"))
    op.create_table(
        "computer_metrics", _endpoint(), _time("bucket", primary_key=True), _tenant(), _float("cpu"), _float("mem"), _float("signal"),
        _float("in_bps"), _float("out_bps"), _float("gateway_ms"), _float("internet_ms"), _float("mbps"))
    op.create_index("ix_computer_metrics_bucket", "computer_metrics", ["bucket"])
    op.create_table(
        "cloud_apps", sa.Column("tenant_id", sa.String(64), primary_key=True, server_default="default"),
        sa.Column("app_id", sa.String(30), primary_key=True), sa.Column("state", sa.String(10), nullable=False, server_default="new"),
        _time("first_seen"), sa.Column("decided_by", sa.String(255)), _time("decided_at"))
    op.create_table(
        "cloud_app_uses", _endpoint(), sa.Column("device_ip", sa.String(45), primary_key=True),
        sa.Column("app_id", sa.String(30), primary_key=True), sa.Column("day", sa.Date(), primary_key=True), _tenant())
    op.create_index("ix_cloud_app_uses_day", "cloud_app_uses", ["day"])
    for t in CHILDREN:
        op.create_index(f"ix_{t}_tenant_id", t, ["tenant_id"])
    if op.get_bind().dialect.name != "postgresql":
        return
    for t in NEW:
        if t in CHILDREN:
            op.execute(f"CREATE TRIGGER siemless_tenant_inherit BEFORE INSERT OR UPDATE OF endpoint_id ON {t} "
                       "FOR EACH ROW EXECUTE FUNCTION siemless_inherit_tenant('endpoints', 'endpoint_id', 'strict')")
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
