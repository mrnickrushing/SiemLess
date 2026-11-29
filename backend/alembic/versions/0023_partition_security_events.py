"""Range-partition security_events by day on timestamp.

Time-bounded queries (every dashboard, search and correlation lookback) only
touch the partitions in range, indexes stay per-day sized, and expired days
can be dropped as a whole partition instead of deleted row by row.

* The primary key becomes (id, timestamp) — PostgreSQL requires the partition
  key in every unique constraint. ids are UUIDv4, so uniqueness is unchanged.
* A DEFAULT partition catches anything outside the pre-created days (old
  imports, clocks far in the future), so an insert never fails.
* ``siemless_ensure_event_partition(day)`` creates a day's partition, first
  moving that day's rows out of DEFAULT; ``siemless_drop_event_partitions_before
  (day)`` drops whole days. The app calls both from its maintenance loop.
* Existing indexes are recreated on the partitioned parent from their own
  definitions, so whatever indexes a deployment has carry over.

The upgrade copies the table once; on a very large table run it in a
maintenance window.

Revision ID: 0023
Revises: 0022
Create Date: 2026-11-29
"""
from alembic import op

revision = '0023'
down_revision = '0022'
branch_labels = None
depends_on = None

# Days of partitions created up front, around "today".
PAST_DAYS = 30
FUTURE_DAYS = 7

ENSURE_FN = r"""
CREATE OR REPLACE FUNCTION siemless_ensure_event_partition(day date) RETURNS text
LANGUAGE plpgsql AS $fn$
DECLARE
    part text := 'security_events_p' || to_char(day, 'YYYYMMDD');
    lo timestamptz := day::timestamp AT TIME ZONE 'UTC';
    hi timestamptz := (day + 1)::timestamp AT TIME ZONE 'UTC';
BEGIN
    IF to_regclass('public.' || part) IS NOT NULL THEN
        RETURN NULL;
    END IF;
    EXECUTE format('CREATE TABLE %I (LIKE security_events INCLUDING DEFAULTS)', part);
    -- Rows for this day that landed in DEFAULT must move first, or ATTACH fails.
    EXECUTE format(
        'WITH moved AS (DELETE FROM security_events_default WHERE "timestamp" >= %L AND "timestamp" < %L RETURNING *)'
        ' INSERT INTO %I SELECT * FROM moved', lo, hi, part);
    EXECUTE format('ALTER TABLE security_events ATTACH PARTITION %I FOR VALUES FROM (%L) TO (%L)', part, lo, hi);
    RETURN part;
END
$fn$
"""

DROP_FN = r"""
CREATE OR REPLACE FUNCTION siemless_drop_event_partitions_before(day date) RETURNS integer
LANGUAGE plpgsql AS $fn$
DECLARE
    r record;
    n integer := 0;
BEGIN
    FOR r IN
        SELECT c.relname
        FROM pg_inherits i
        JOIN pg_class c ON c.oid = i.inhrelid
        WHERE i.inhparent = 'security_events'::regclass
          AND c.relname ~ '^security_events_p[0-9]{8}$'
          AND to_date(substr(c.relname, 18), 'YYYYMMDD') < day
    LOOP
        EXECUTE format('DROP TABLE %I', r.relname);
        n := n + 1;
    END LOOP;
    RETURN n;
END
$fn$
"""


def _create_functions() -> None:
    op.execute(ENSURE_FN)
    op.execute(DROP_FN)


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    already = bind.exec_driver_sql(
        "SELECT relkind::text FROM pg_class WHERE oid = 'security_events'::regclass").scalar()
    if already == "p":
        _create_functions()
        return

    # 1. Remember the secondary indexes (everything but the primary key).
    index_defs = [row[0] for row in bind.exec_driver_sql(
        """
        SELECT pg_get_indexdef(i.indexrelid)
        FROM pg_index i
        WHERE i.indrelid = 'security_events'::regclass AND NOT i.indisprimary
        ORDER BY i.indexrelid
        """).fetchall()]

    # 2. New partitioned table with the same columns and defaults.
    op.execute("ALTER TABLE security_events RENAME TO security_events_unpartitioned")
    op.execute("ALTER TABLE security_events_unpartitioned RENAME CONSTRAINT security_events_pkey "
               "TO security_events_unpartitioned_pkey")
    op.execute("""
        CREATE TABLE security_events (
            LIKE security_events_unpartitioned INCLUDING DEFAULTS INCLUDING COMMENTS
        ) PARTITION BY RANGE ("timestamp")
    """)
    op.execute('ALTER TABLE security_events ADD CONSTRAINT security_events_pkey PRIMARY KEY (id, "timestamp")')
    op.execute("CREATE TABLE security_events_default PARTITION OF security_events DEFAULT")
    _create_functions()
    op.execute(f"""
        SELECT siemless_ensure_event_partition(d::date)
        FROM generate_series(current_date - {PAST_DAYS}, current_date + {FUTURE_DAYS}, interval '1 day') AS d
    """)

    # 3. Copy, then build indexes once over the loaded data.
    op.execute("INSERT INTO security_events SELECT * FROM security_events_unpartitioned")
    op.execute("DROP TABLE security_events_unpartitioned")
    for definition in index_defs:
        op.execute(definition.replace(" ON public.security_events_unpartitioned ", " ON public.security_events ")
                   .replace(" ON security_events_unpartitioned ", " ON security_events "))
    op.execute("ANALYZE security_events")


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    index_defs = [row[0] for row in bind.exec_driver_sql(
        """
        SELECT pg_get_indexdef(i.indexrelid)
        FROM pg_index i
        WHERE i.indrelid = 'security_events'::regclass AND NOT i.indisprimary
        ORDER BY i.indexrelid
        """).fetchall()]
    op.execute("ALTER TABLE security_events RENAME TO security_events_partitioned")
    op.execute("""
        CREATE TABLE security_events (
            LIKE security_events_partitioned INCLUDING DEFAULTS INCLUDING COMMENTS
        )
    """)
    op.execute("INSERT INTO security_events SELECT * FROM security_events_partitioned")
    op.execute("DROP TABLE security_events_partitioned CASCADE")
    op.execute("ALTER TABLE security_events ADD CONSTRAINT security_events_pkey PRIMARY KEY (id)")
    for definition in index_defs:
        op.execute(definition.replace(" ON ONLY public.security_events_partitioned ", " ON public.security_events ")
                   .replace(" ON public.security_events_partitioned ", " ON public.security_events "))
    op.execute("DROP FUNCTION IF EXISTS siemless_ensure_event_partition(date)")
    op.execute("DROP FUNCTION IF EXISTS siemless_drop_event_partitions_before(date)")
