#!/usr/bin/env bash
# Back up a SiemLess database: compressed, parallel-restorable pg_dump plus a
# manifest (schema revision, row counts, checksum). Keeps the newest $KEEP.
#
#   DATABASE_URL=postgresql://user:pass@host:5432/siemless BACKUP_DIR=/backups ./backup.sh
#
# SECRET_KEY is NOT in the database and must be backed up separately: it
# decrypts stored integration credentials and MFA seeds (docs/operations.md).
set -euo pipefail

: "${DATABASE_URL:?set DATABASE_URL (postgresql://...)}"
BACKUP_DIR="${BACKUP_DIR:-./backups}"
KEEP="${KEEP:-14}"
URL="${DATABASE_URL/postgresql+asyncpg:/postgresql:}"   # accept the app's SQLAlchemy URL too
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
out="${BACKUP_DIR}/siemless-${stamp}"
mkdir -p "${out}"

echo "==> pg_dump -> ${out}/siemless.dump"
pg_dump --format=custom --compress=6 --no-owner --no-privileges --file="${out}/siemless.dump" "${URL}"

revision="$(psql "${URL}" -Atc 'SELECT version_num FROM alembic_version' 2>/dev/null || echo unknown)"
counts="$(psql "${URL}" -Atc "SELECT json_object_agg(t, n) FROM (
  SELECT 'security_events' t, count(*) n FROM security_events UNION ALL
  SELECT 'alerts', count(*) FROM alerts UNION ALL
  SELECT 'correlation_rules', count(*) FROM correlation_rules UNION ALL
  SELECT 'cases', count(*) FROM cases UNION ALL
  SELECT 'playbooks', count(*) FROM playbooks UNION ALL
  SELECT 'org_users', count(*) FROM org_users) x")"
sha="$(sha256sum "${out}/siemless.dump" | cut -d' ' -f1)"
cat > "${out}/manifest.json" <<JSON
{"created_utc": "${stamp}", "alembic_revision": "${revision}", "sha256": "${sha}",
 "bytes": $(stat -c %s "${out}/siemless.dump"), "row_counts": ${counts:-null}}
JSON
echo "==> manifest: $(cat "${out}/manifest.json")"

# retention
ls -1dt "${BACKUP_DIR}"/siemless-* 2>/dev/null | tail -n +"$((KEEP + 1))" | xargs -r rm -rf
echo "==> done: ${out}"
