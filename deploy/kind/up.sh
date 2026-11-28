#!/usr/bin/env bash
# Bring up a local kind cluster running SiemLess, with the cluster's own
# kube-apiserver audit log streamed into SiemLess through the audit webhook.
#
# Order of operations (and why):
#   1. Render a webhook kubeconfig with a placeholder token. kube-apiserver
#      refuses to start if --audit-webhook-config-file is missing, but it does
#      not need the webhook to be reachable: in batch mode failed deliveries
#      are retried with backoff and then dropped, without blocking requests.
#   2. Create the cluster, build and load the image, helm install SiemLess.
#   3. Log in to SiemLess and mint an API token with scope "ingest". Tokens
#      are random and stored hashed server-side, so they cannot be generated
#      up front; this is why the cluster starts with a placeholder.
#   4. Re-render the webhook kubeconfig with the real token and the node IP,
#      then restart the kube-apiserver container so it rereads the file
#      (the kubelet restarts the static pod with the same flags).
#
# Usage: deploy/kind/up.sh
# Environment overrides:
#   CLUSTER_NAME (siemless)          KIND_NODE_IMAGE (kindest/node:v1.30.6)
#   IMAGE (siemless:dev)             NAMESPACE (siemless)
#   ADMIN_PASSWORD (random)          SKIP_BUILD=1 to reuse an existing image
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
GEN_DIR="${SCRIPT_DIR}/.generated"

CLUSTER_NAME="${CLUSTER_NAME:-siemless}"
KIND_NODE_IMAGE="${KIND_NODE_IMAGE:-kindest/node:v1.30.6}"
IMAGE="${IMAGE:-siemless:dev}"
NAMESPACE="${NAMESPACE:-siemless}"
RELEASE="siemless"
ADMIN_USERNAME="admin"
SIEMLESS_URL="http://localhost:8080"   # kind extraPortMappings -> NodePort 30800
NODE="${CLUSTER_NAME}-control-plane"

log() { printf '\n==> %s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

for bin in docker kind kubectl helm curl python3; do
  command -v "$bin" >/dev/null 2>&1 || die "'$bin' is required but not installed"
done

if [[ -z "${ADMIN_PASSWORD:-}" ]]; then
  ADMIN_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')"
fi

render_webhook_kubeconfig() {
  # $1 = host, $2 = token. Written to a temp file and moved into place so the
  # apiserver never reads a half-written file.
  local host="$1" token="$2" tmp
  tmp="$(mktemp "${GEN_DIR}/.kubeconfig.XXXXXX")"
  SIEMLESS_WEBHOOK_HOST="$host" SIEMLESS_INGEST_TOKEN="$token" python3 - \
    "${SCRIPT_DIR}/audit-webhook-kubeconfig.yaml" >"$tmp" <<'PY'
import os, sys
text = open(sys.argv[1]).read()
for key in ("SIEMLESS_WEBHOOK_HOST", "SIEMLESS_INGEST_TOKEN"):
    text = text.replace("${%s}" % key, os.environ[key])
sys.stdout.write(text)
PY
  chmod 600 "$tmp"
  mv "$tmp" "${GEN_DIR}/audit-webhook-kubeconfig.yaml"
}

# ---------------------------------------------------------------------------
log "Rendering kind and audit configuration into ${GEN_DIR}"
mkdir -p "$GEN_DIR"
cp "${SCRIPT_DIR}/audit-policy.yaml" "${GEN_DIR}/audit-policy.yaml"
render_webhook_kubeconfig "127.0.0.1" "placeholder-token-replaced-after-install"
sed "s#__AUDIT_DIR__#${GEN_DIR}#" "${SCRIPT_DIR}/kind-config.yaml" >"${GEN_DIR}/kind-config.yaml"

if kind get clusters 2>/dev/null | grep -qx "$CLUSTER_NAME"; then
  log "kind cluster '${CLUSTER_NAME}' already exists; reusing it"
else
  log "Creating kind cluster '${CLUSTER_NAME}' (${KIND_NODE_IMAGE})"
  kind create cluster --name "$CLUSTER_NAME" --image "$KIND_NODE_IMAGE" \
    --config "${GEN_DIR}/kind-config.yaml" --wait 120s
fi
kubectl config use-context "kind-${CLUSTER_NAME}" >/dev/null

# ---------------------------------------------------------------------------
if [[ "${SKIP_BUILD:-0}" != "1" ]]; then
  log "Building ${IMAGE} from the repository-root Dockerfile (backend + bundled UI)"
  docker build -t "$IMAGE" "$REPO_ROOT"
fi
log "Loading ${IMAGE} into the kind node"
kind load docker-image "$IMAGE" --name "$CLUSTER_NAME"

log "Installing the Helm chart"
helm upgrade --install "$RELEASE" "${REPO_ROOT}/deploy/helm/siemless" \
  --namespace "$NAMESPACE" --create-namespace \
  --set image.repository="${IMAGE%%:*}" \
  --set image.tag="${IMAGE##*:}" \
  --set image.pullPolicy=Never \
  --set nodePort.enabled=true \
  --set nodePort.http=30800 \
  --set nodePort.syslog=30514 \
  --set config.publicBaseUrl="$SIEMLESS_URL" \
  --set-string secrets.adminPassword="$ADMIN_PASSWORD" \
  --wait --timeout 10m

log "Waiting for SiemLess at ${SIEMLESS_URL}/health"
for _ in $(seq 1 60); do
  curl -fsS "${SIEMLESS_URL}/health" >/dev/null 2>&1 && break
  sleep 5
done
curl -fsS "${SIEMLESS_URL}/health" >/dev/null || die "SiemLess did not become healthy"

# ---------------------------------------------------------------------------
log "Minting an ingest-scoped API token for the audit webhook"
# The session cookie is marked Secure when DEBUG=false, and curl will not send
# Secure cookies over plain http, so take the JWT out of Set-Cookie and send
# it as a Bearer token instead (the API accepts both).
LOGIN_BODY="$(python3 -c 'import json,sys; print(json.dumps({"username": sys.argv[1], "password": sys.argv[2]}))' \
  "$ADMIN_USERNAME" "$ADMIN_PASSWORD")"
JWT="$(curl -fsS -D - -o /dev/null -X POST "${SIEMLESS_URL}/api/v1/auth/login" \
  -H 'Content-Type: application/json' --data "$LOGIN_BODY" \
  | tr -d '\r' | sed -n 's/^[Ss]et-[Cc]ookie: access_token=\([^;]*\).*/\1/p' | head -n1)"
[[ -n "$JWT" ]] || die "login failed: no access_token cookie returned"

INGEST_TOKEN="$(curl -fsS -X POST "${SIEMLESS_URL}/api/v1/admin/tokens" \
  -H "Authorization: Bearer ${JWT}" -H 'Content-Type: application/json' \
  --data '{"username": "k8s-audit-webhook", "description": "kind kube-apiserver audit webhook", "scope": "ingest"}' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["raw_token"])')"
[[ -n "$INGEST_TOKEN" ]] || die "could not create ingest token"

NODE_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$NODE" | awk '{print $1}')"
[[ -n "$NODE_IP" ]] || die "could not determine IP of ${NODE}"

log "Pointing the audit webhook at http://${NODE_IP}:30800 and restarting kube-apiserver"
render_webhook_kubeconfig "$NODE_IP" "$INGEST_TOKEN"
docker exec "$NODE" sh -c 'crictl ps -q --name kube-apiserver | xargs -r crictl stop' >/dev/null

# Wait for the old container to go away and the new one to serve.
sleep 5
for _ in $(seq 1 60); do
  kubectl get --raw /readyz >/dev/null 2>&1 && break
  sleep 3
done
kubectl get --raw /readyz >/dev/null || die "kube-apiserver did not come back"

log "Checking that audit events arrive"
kubectl -n "$NAMESPACE" get secrets >/dev/null   # generates an audit event
sleep 10
COUNT="$(curl -fsS "${SIEMLESS_URL}/api/v1/events?log_type=k8s_audit&page_size=1" \
  -H "Authorization: Bearer ${JWT}" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("total", len(d.get("items", []))))' 2>/dev/null || echo "?")"

cat <<EOF

SiemLess is running.
  UI / API:        ${SIEMLESS_URL}   (API docs: ${SIEMLESS_URL}/api/docs)
  Login:           ${ADMIN_USERNAME} / ${ADMIN_PASSWORD}
  Syslog:          localhost:5514 (UDP and TCP)
  k8s_audit events stored so far: ${COUNT}

Generate suspicious activity with the commands in deploy/README.md, then look
at Events (log type k8s_audit) and Alerts in the UI.
Tear down with: ${SCRIPT_DIR}/down.sh
EOF
