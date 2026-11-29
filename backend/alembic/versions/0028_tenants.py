"""Multi-tenancy (MSSP): tenant_id on customer data, row-level security.

Every row of customer data carries ``tenant_id`` (an ``organizations.id``).
PostgreSQL enforces isolation with row-level security:

* A request bound to one tenant runs each transaction as the NOLOGIN role
  ``siemless_tenant`` with ``siemless.tenant`` set, so policies apply even
  when the application connects as a superuser. If the role cannot be
  created here (no CREATEROLE), FORCE ROW LEVEL SECURITY still applies the
  policies to a non-superuser table owner.
* No setting (background jobs) or ``*`` (provider staff viewing all tenants)
  sees every row.
* Child rows (case comments, asset software, endpoint commands, ...) take
  their parent's tenant in a trigger. A child pointing at a parent the
  writer cannot see is rejected.

Revision ID: 0028
Revises: 0027
Create Date: 2026-11-29
"""
import sqlalchemy as sa
from alembic import op

revision = '0028'
down_revision = '0027'
branch_labels = None
depends_on = None

ROOTS = ["security_events", "alerts", "cases", "assets", "endpoints", "dashboards", "scheduled_searches",
         "saved_searches"]
# child table -> (parent table, foreign key column). Rows whose parent has a real
# foreign key are strict; playbook runs may name alerts that are gone.
CHILDREN = {
    "case_events": ("cases", "case_id"), "case_alerts": ("cases", "case_id"),
    "case_comments": ("cases", "case_id"), "case_artifacts": ("cases", "case_id"),
    "asset_software": ("assets", "asset_id"), "asset_vulnerabilities": ("assets", "asset_id"),
    "endpoint_commands": ("endpoints", "endpoint_id"), "purple_runs": ("endpoints", "endpoint_id"),
    "playbook_runs": ("alerts", "alert_id"), "playbook_approvals": ("playbook_runs", "run_id"),
}
TABLES = ROOTS + list(CHILDREN)
SETTING = "current_setting('siemless.tenant', true)"
VISIBLE = f"(coalesce({SETTING}, '') IN ('', '*') OR tenant_id = {SETTING})"

INHERIT_FN = """
CREATE OR REPLACE FUNCTION siemless_inherit_tenant() RETURNS trigger LANGUAGE plpgsql AS $fn$
DECLARE
    parent_id text;
    parent_tenant text;
BEGIN
    EXECUTE format('SELECT ($1).%I::text', TG_ARGV[1]) INTO parent_id USING NEW;
    IF parent_id IS NULL THEN
        RETURN NEW;
    END IF;
    EXECUTE format('SELECT tenant_id FROM %I WHERE id::text = $1', TG_ARGV[0]) INTO parent_tenant USING parent_id;
    IF parent_tenant IS NULL THEN
        IF TG_ARGV[2] = 'lenient' THEN
            RETURN NEW;  -- e.g. a playbook run for an alert id that no longer exists
        END IF;
        RAISE EXCEPTION 'siemless: % % is not visible to this tenant', TG_ARGV[0], parent_id
            USING ERRCODE = '42501';
    END IF;
    NEW.tenant_id := parent_tenant;
    RETURN NEW;
END
$fn$;
"""

ROLE_SQL = """
DO $do$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'siemless_tenant') THEN
        CREATE ROLE siemless_tenant NOLOGIN;
    END IF;
    EXECUTE format('GRANT siemless_tenant TO %I', current_user);
    GRANT USAGE ON SCHEMA public TO siemless_tenant;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO siemless_tenant;
    GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO siemless_tenant;
    ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO siemless_tenant;
    ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO siemless_tenant;
EXCEPTION WHEN insufficient_privilege THEN
    RAISE NOTICE 'siemless_tenant role not created (no CREATEROLE); relying on FORCE ROW LEVEL SECURITY';
END
$do$;
"""


def upgrade() -> None:
    bind = op.get_bind()
    pg = bind.dialect.name == "postgresql"
    op.execute("INSERT INTO organizations (id, name, slug, created_at) "
               "SELECT 'default', 'Default', 'default', now() "
               "WHERE NOT EXISTS (SELECT 1 FROM organizations WHERE id = 'default')")
    for t in TABLES:
        op.add_column(t, sa.Column("tenant_id", sa.String(64), nullable=False, server_default="default"))
    # A token minted inside a tenant stays in it, whatever username it names.
    op.add_column("api_tokens", sa.Column("tenant_id", sa.String(64), nullable=True))
    op.create_index("ix_security_events_tenant_ts", "security_events", ["tenant_id", "timestamp"])
    op.create_index("ix_alerts_tenant_created", "alerts", ["tenant_id", "created_at"])
    for t in TABLES:
        if t not in ("security_events", "alerts"):
            op.create_index(f"ix_{t}_tenant_id", t, ["tenant_id"])
    # Uniqueness is per tenant: two customers may both have a host called "dc01".
    op.drop_constraint("assets_hostname_key", "assets", type_="unique")
    op.create_unique_constraint("uq_assets_tenant_hostname", "assets", ["tenant_id", "hostname"])
    op.drop_constraint("saved_searches_name_key", "saved_searches", type_="unique")
    op.create_unique_constraint("uq_saved_searches_tenant_name", "saved_searches", ["tenant_id", "name"])
    if not pg:
        return
    op.execute(INHERIT_FN)
    for child, (parent, fk) in CHILDREN.items():
        mode = "lenient" if child in ("playbook_runs", "playbook_approvals") else "strict"
        op.execute(f"CREATE TRIGGER siemless_tenant_inherit BEFORE INSERT OR UPDATE OF {fk} ON {child} "
                   f"FOR EACH ROW EXECUTE FUNCTION siemless_inherit_tenant('{parent}', '{fk}', '{mode}')")
    for t in TABLES:
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY siemless_tenant_isolation ON {t} USING {VISIBLE} WITH CHECK {VISIBLE}")
    op.execute(ROLE_SQL)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for t in TABLES:
            op.execute(f"DROP POLICY IF EXISTS siemless_tenant_isolation ON {t}")
            op.execute(f"ALTER TABLE {t} NO FORCE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE {t} DISABLE ROW LEVEL SECURITY")
        for child in CHILDREN:
            op.execute(f"DROP TRIGGER IF EXISTS siemless_tenant_inherit ON {child}")
        op.execute("DROP FUNCTION IF EXISTS siemless_inherit_tenant()")
    op.drop_constraint("uq_saved_searches_tenant_name", "saved_searches", type_="unique")
    op.create_unique_constraint("saved_searches_name_key", "saved_searches", ["name"])
    op.drop_constraint("uq_assets_tenant_hostname", "assets", type_="unique")
    op.create_unique_constraint("assets_hostname_key", "assets", ["hostname"])
    op.drop_column("api_tokens", "tenant_id")
    op.drop_index("ix_security_events_tenant_ts", "security_events")
    op.drop_index("ix_alerts_tenant_created", "alerts")
    for t in TABLES:
        if t not in ("security_events", "alerts"):
            op.drop_index(f"ix_{t}_tenant_id", t)
        op.drop_column(t, "tenant_id")
