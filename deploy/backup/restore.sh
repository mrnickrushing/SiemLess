#!/usr/bin/env bash
# Restore a SiemLess backup into an EMPTY database and verify it.
#
#   TARGET_URL=postgresql://user:pass@host:5432/siemless_restore ./restore.sh backups/siemless-20261129T010000Z
#
# Then start SiemLess against TARGET_URL with the SAME SECRET_KEY as the source.
# It runs any newer migrations on start-up.
set -euo pipefail

dir="${1:?usage: restore.sh <backup directory>}"
: "${TARGET_URL:?set TARGET_URL to an empty database}"
URL="${TARGET_URL/postgresql+asyncpg:/postgresql:}"
dump="${dir}/siemless.dump"
manifest="${dir}/manifest.json"

echo "==> verifying checksum"
want="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sha256"])' "${manifest}")"
have="$(sha256sum "${dump}" | cut -d' ' -f1)"
[ "${want}" = "${have}" ] || { echo "checksum mismatch: ${have} != ${want}" >&2; exit 1; }

existing="$(psql "${URL}" -Atc "SELECT count(*) FROM information_schema.tables WHERE table_schema='public'")"
[ "${existing}" = "0" ] || { echo "target database is not empty (${existing} tables); refusing" >&2; exit 1; }

echo "==> pg_restore (parallel)"
pg_restore --no-owner --no-privileges --jobs="${JOBS:-4}" --exit-on-error --dbname="${URL}" "${dump}"

echo "==> comparing row counts with the manifest"
python3 - "${manifest}" "${URL}" <<'PY'
import json, subprocess, sys
want = json.load(open(sys.argv[1]))["row_counts"] or {}
bad = []
for table, n in want.items():
    got = int(subprocess.check_output(["psql", sys.argv[2], "-Atc", f"SELECT count(*) FROM {table}"]).strip())
    print(f"  {table:20s} backup={n:>10} restored={got:>10}")
    if got != n:
        bad.append(table)
if bad:
    sys.exit(f"row counts differ for: {', '.join(bad)}")
print("restore verified")
PY
