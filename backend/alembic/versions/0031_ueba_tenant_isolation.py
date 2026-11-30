"""Isolate UEBA profiles and anomalies by tenant.

Revision ID: 0031
Revises: 0030
"""
from alembic import op
import sqlalchemy as sa

revision = "0031"
down_revision = "0030"
branch_labels = None
depends_on = None

UEBA_TABLES = ("user_behavior_profiles", "ueba_anomalies")
SETTING = "current_setting('siemless.tenant', true)"
VISIBLE = f"(coalesce({SETTING}, '') IN ('', '*') OR tenant_id = {SETTING})"


def upgrade() -> None:
    bind = op.get_bind()
    for table in UEBA_TABLES:
        op.add_column(table, sa.Column("tenant_id", sa.String(64), nullable=False, server_default="default"))

    # Old profiles were keyed only by username. Preserve profiles only when
    # event history proves that username belongs to one tenant; ambiguous
    # profiles may contain merged customer activity and must be rebuilt.
    op.execute("""
        DELETE FROM user_behavior_profiles
        WHERE username IN (
            SELECT "user" FROM security_events
            WHERE "user" IS NOT NULL
            GROUP BY "user" HAVING COUNT(DISTINCT tenant_id) > 1
        )
    """)
    op.execute("""
        UPDATE user_behavior_profiles SET tenant_id = COALESCE((
            SELECT MIN(e.tenant_id) FROM security_events e
            WHERE e."user" = user_behavior_profiles.username
        ), 'default')
    """)
    op.execute(
        "UPDATE ueba_anomalies SET tenant_id = COALESCE(("
        "SELECT e.tenant_id FROM security_events e "
        "WHERE CAST(e.id AS VARCHAR) = ueba_anomalies.event_id LIMIT 1"
        "), 'default')"
    )

    if bind.dialect.name == "postgresql":
        op.drop_constraint("user_behavior_profiles_username_key", "user_behavior_profiles", type_="unique")
    # Older SQLite databases use an unnamed inline unique constraint; local
    # development uses create_all, while production migrations run on Postgres.
    if bind.dialect.name == "postgresql":
        op.create_unique_constraint(
            "uq_ueba_profile_tenant_username", "user_behavior_profiles", ["tenant_id", "username"]
        )

    op.create_index("ix_ueba_profiles_tenant_user", "user_behavior_profiles", ["tenant_id", "username"])
    op.create_index("ix_ueba_anomalies_tenant_created", "ueba_anomalies", ["tenant_id", "created_at"])
    if bind.dialect.name == "postgresql":
        op.execute("""
        DO $do$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'siemless_tenant') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON user_behavior_profiles, ueba_anomalies TO siemless_tenant;
            END IF;
        END
        $do$
        """)
        for table in UEBA_TABLES:
            op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
            op.execute(f"CREATE POLICY siemless_tenant_isolation ON {table} USING {VISIBLE} WITH CHECK {VISIBLE}")


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table in UEBA_TABLES:
            op.execute(f"DROP POLICY IF EXISTS siemless_tenant_isolation ON {table}")
            op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
        op.drop_constraint("uq_ueba_profile_tenant_username", "user_behavior_profiles", type_="unique")
    op.drop_index("ix_ueba_profiles_tenant_user", table_name="user_behavior_profiles")
    op.drop_index("ix_ueba_anomalies_tenant_created", table_name="ueba_anomalies")
    for table in UEBA_TABLES:
        op.drop_column(table, "tenant_id")
