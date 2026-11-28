# Deploying SiemLess on Kubernetes

This directory holds:

| Path | What it is |
|------|------------|
| `helm/siemless/` | Helm chart: the SiemLess backend (which also serves the React UI), plus optional in-cluster PostgreSQL 16 and Redis 7 |
| `kind/` | A local [kind](https://kind.sigs.k8s.io/) cluster whose **own kube-apiserver audit log is streamed into SiemLess**, so the cluster you deploy to is also a log source |

## What the kind demo shows

```
kubectl ──► kube-apiserver ──(audit webhook, batched EventList)──► NodePort 30800
                                                                      │
                                         SiemLess  POST /api/v1/ingest/k8s-audit
                                                                      │
                                    k8s_audit parser ─► correlation rules ─► alerts
```

* The kube-apiserver is started with `--audit-policy-file` and
  `--audit-webhook-config-file` (see `kind/kind-config.yaml`).
* `kind/audit-policy.yaml` drops noise (watches, kubelet status updates, leases,
  health checks), records **metadata only** for Secrets, ConfigMaps and tokens
  (secret values never reach the SIEM), and records **full request/response**
  for pod changes and `exec`/`attach`, which is what the privileged-pod and
  exec detections need.
* The webhook authenticates with a SiemLess API token whose scope is `ingest`,
  so it can only call `POST /api/v1/ingest/*`.
* Events are stored with `log_type = k8s_audit`.

## Prerequisites

* Docker
* [kind](https://kind.sigs.k8s.io/docs/user/quick-start/#installation) v0.20 or newer
* kubectl
* Helm 3
* curl and python3 (used by the setup script)

## Run it

```bash
deploy/kind/up.sh
```

The script:

1. Renders the audit config into `deploy/kind/.generated/` (git-ignored; it ends
   up holding an API token) and creates the cluster with a **placeholder**
   webhook token. The apiserver must have a webhook config file to start, and an
   unreachable or rejected webhook does not block it: batched deliveries are
   retried, then dropped.
2. Builds the image from the repository-root `Dockerfile` (backend plus bundled
   UI), loads it into the kind node, and installs the chart with a NodePort
   service on 30800 (HTTP) and 30514 (syslog UDP/TCP).
3. Logs in as `admin` and mints an `ingest`-scoped token. Tokens are random and
   stored hashed, so they cannot be created before SiemLess is running.
4. Re-renders the webhook kubeconfig with the real token and the control-plane
   node's IP, then restarts the kube-apiserver container so it rereads the file.
5. Prints the URL and the admin password.

Then open <http://localhost:8080> (kind maps host port 8080 to NodePort 30800).
Syslog is reachable on `localhost:5514`.

Overrides: `CLUSTER_NAME`, `KIND_NODE_IMAGE` (default `kindest/node:v1.30.6`),
`IMAGE`, `NAMESPACE`, `ADMIN_PASSWORD`, `SKIP_BUILD=1`.

> The kind config uses the kubeadm v1beta3 `extraArgs` map form, which matches
> the pinned Kubernetes 1.30 node image. If you move to a node image that kind
> configures with kubeadm v1beta4, `extraArgs` becomes a list of
> `{name, value}` pairs.

## Generate activity the k8s audit detections should catch

Run these against the kind cluster (`kubectl config use-context kind-siemless`):

```bash
# 1. Interactive exec into a running pod
kubectl run shell-test --image=busybox:1.36 --restart=Never -- sleep 3600
kubectl wait --for=condition=Ready pod/shell-test --timeout=60s
kubectl exec shell-test -- id
```

```bash
# 2. Reading secrets (recorded at Metadata level: who listed which secrets, never the values)
kubectl get secrets -A
kubectl -n siemless get secret siemless -o yaml > /dev/null
```

```bash
# 3. Creating a privileged pod
kubectl apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: privileged-test
spec:
  containers:
    - name: c
      image: busybox:1.36
      command: ["sleep", "3600"]
      securityContext:
        privileged: true
EOF
```

```bash
# 4. Anonymous requests to the API server (one allowed, one denied)
APISERVER="$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')"
curl -sk "${APISERVER}/version"
curl -sk "${APISERVER}/api/v1/namespaces/kube-system/secrets"
```

```bash
# 5. RBAC change: bind cluster-admin to a service account
kubectl create clusterrolebinding demo-escalation --clusterrole=cluster-admin \
  --serviceaccount=default:default
```

Audit events arrive within about 5 seconds (`--audit-webhook-batch-max-wait`).
In the UI, filter Events by log type `k8s_audit`, then check Alerts.

Note: kubectl 1.30 and newer run `exec` over WebSockets, so the audit event for
an exec has verb `get` (older clients send `create`). Either way the event has
`objectRef.resource = pods` and `objectRef.subresource = exec`.

Clean up the test objects:

```bash
kubectl delete pod shell-test privileged-test --ignore-not-found
kubectl delete clusterrolebinding demo-escalation --ignore-not-found
```

## Troubleshooting

```bash
# Is the apiserver writing audit events at all? (local copy on the node)
docker exec siemless-control-plane tail -n 5 /var/log/kubernetes/audit/audit.log

# Webhook delivery errors show up in the apiserver log
kubectl -n kube-system logs -l component=kube-apiserver --tail=50 | grep -i audit

# SiemLess logs
kubectl -n siemless logs deploy/siemless
```

## Tear down

```bash
deploy/kind/down.sh
```

This deletes the cluster and `deploy/kind/.generated/`.

## Using the chart elsewhere

```bash
docker build -t registry.example.com/siemless:1.0.0 .
docker push registry.example.com/siemless:1.0.0

helm install siemless deploy/helm/siemless -n siemless --create-namespace \
  --set image.repository=registry.example.com/siemless \
  --set image.tag=1.0.0 \
  --set config.corsOrigins=https://siem.example.com \
  --set config.publicBaseUrl=https://siem.example.com \
  --set ingress.enabled=true \
  --set ingress.hosts[0].host=siem.example.com \
  --set ingress.hosts[0].paths[0].path=/ \
  --set ingress.hosts[0].paths[0].pathType=Prefix
```

Notes:

* **Keep `replicaCount: 1`.** The correlation engine's sliding-window counters,
  the syslog listener and the background loops all run inside the process; more
  replicas would split the counts. The Deployment uses the `Recreate` strategy
  for the same reason.
* Secrets (`SECRET_KEY`, `ADMIN_PASSWORD`, the database password) are generated
  on first install and kept on upgrade. Supply your own with
  `secrets.existingSecret`; it needs the keys `SECRET_KEY`, `ADMIN_PASSWORD`,
  `DATABASE_URL` (and `POSTGRES_PASSWORD` if the bundled PostgreSQL is enabled).
* Use a managed database with `postgresql.enabled=false` and
  `externalDatabase.url=postgresql+asyncpg://...`; likewise `redis.enabled=false`
  and `externalRedis.url`.
* The base image runs as root, but the chart runs the app as UID 10001 with all
  capabilities dropped; it needs no privileges.
* `networkPolicy.enabled=true` restricts PostgreSQL and Redis to the backend pods.
