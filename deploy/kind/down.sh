#!/usr/bin/env bash
# Delete the SiemLess kind cluster and the rendered configs (which contain the
# ingest API token).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLUSTER_NAME="${CLUSTER_NAME:-siemless}"

if command -v kind >/dev/null 2>&1 && kind get clusters 2>/dev/null | grep -qx "$CLUSTER_NAME"; then
  kind delete cluster --name "$CLUSTER_NAME"
else
  echo "No kind cluster named '${CLUSTER_NAME}'."
fi

rm -rf "${SCRIPT_DIR}/.generated"
echo "Removed ${SCRIPT_DIR}/.generated"
