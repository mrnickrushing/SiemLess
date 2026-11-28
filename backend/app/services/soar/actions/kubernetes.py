"""
Kubernetes response actions (raw Kubernetes API over HTTPS).

Integration type ``kubernetes``: ``{"api_server": "https://...:6443",
"token": "<service-account token>", "ca_cert": "<PEM>"}``. Bind the service
account to a ClusterRole that can patch pods/nodes, create/delete
networkpolicies, delete pods and rolebindings, and get pods + pods/log —
docs/playbooks.md has the manifest.
"""
from __future__ import annotations

import ssl
from typing import Literal, Optional

from pydantic import Field

from app.services.soar.actions.base import (
    ActionContext, ActionError, ActionParams, action, http_plan, raise_for_status,
)

DNS_LABEL = r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$"
QUARANTINE_LABEL = "siemless.io/quarantine"


async def _k8s(ctx: ActionContext, p: ActionParams):
    cfg = await ctx.integration("kubernetes", p.integration)
    if not cfg.get("api_server") or not cfg.get("token"):
        raise ActionError("kubernetes integration needs 'api_server' and 'token'")
    context = None
    if cfg.get("ca_cert"):
        context = ssl.create_default_context(cadata=cfg["ca_cert"])
    elif cfg.get("insecure_skip_tls_verify"):
        # Explicit opt-in for lab clusters (kind/minikube) whose self-signed CA is not configured.
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return ctx.http(cfg["api_server"].rstrip("/"), ssl_context=context, headers={
        "Authorization": f"Bearer {cfg['token']}", "Accept": "application/json"})


class PodParams(ActionParams):
    namespace: str = Field(..., pattern=DNS_LABEL)
    pod: str = Field(..., pattern=DNS_LABEL)


def _netpol(p: PodParams) -> dict:
    return {
        "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
        "metadata": {"name": f"siemless-quarantine-{p.pod}"[:253], "namespace": p.namespace,
                     "labels": {"app.kubernetes.io/managed-by": "siemless"}},
        "spec": {"podSelector": {"matchLabels": {QUARANTINE_LABEL: p.pod[:63]}},
                 "policyTypes": ["Ingress", "Egress"], "ingress": [], "egress": []},
    }


@action("k8s.isolate_pod", title="Isolate pod (label + deny-all NetworkPolicy)", provider="kubernetes",
        category="containment", side_effects="external", risk="medium", params=PodParams,
        integration_type="kubernetes",
        plan=lambda p: {**http_plan("PATCH", f"/api/v1/namespaces/{p.namespace}/pods/{p.pod}",
                                    {"metadata": {"labels": {QUARANTINE_LABEL: p.pod}}}),
                        "then": http_plan("POST", f"/apis/networking.k8s.io/v1/namespaces/{p.namespace}/networkpolicies",
                                          _netpol(p))})
async def isolate_pod(ctx: ActionContext, p: PodParams) -> dict:
    """Cut all ingress/egress for one pod while keeping it running for forensics. Needs a CNI that enforces NetworkPolicy."""
    async with await _k8s(ctx, p) as c:
        r = await c.patch(f"/api/v1/namespaces/{p.namespace}/pods/{p.pod}",
                          json={"metadata": {"labels": {QUARANTINE_LABEL: p.pod[:63]}}},
                          headers={"Content-Type": "application/merge-patch+json"})
        await raise_for_status(r, "label pod")
        r = await c.post(f"/apis/networking.k8s.io/v1/namespaces/{p.namespace}/networkpolicies",
                         json=_netpol(p))
        if r.status_code == 409:
            created = "already existed"
        else:
            await raise_for_status(r, "create NetworkPolicy")
            created = "created"
    return {"namespace": p.namespace, "pod": p.pod, "network_policy": f"siemless-quarantine-{p.pod}",
            "policy": created}


class DeletePodParams(PodParams):
    grace_period_seconds: int = Field(0, ge=0, le=300)


@action("k8s.delete_pod", title="Delete pod", provider="kubernetes", category="eradication",
        side_effects="external", risk="high", params=DeletePodParams, integration_type="kubernetes",
        plan=lambda p: http_plan("DELETE", f"/api/v1/namespaces/{p.namespace}/pods/{p.pod}"
                                 f"?gracePeriodSeconds={p.grace_period_seconds}"))
async def delete_pod(ctx: ActionContext, p: DeletePodParams) -> dict:
    async with await _k8s(ctx, p) as c:
        r = await c.delete(f"/api/v1/namespaces/{p.namespace}/pods/{p.pod}",
                           params={"gracePeriodSeconds": p.grace_period_seconds})
        if r.status_code == 404:
            return {"namespace": p.namespace, "pod": p.pod, "deleted": "already gone"}
        await raise_for_status(r, "delete pod")
    return {"namespace": p.namespace, "pod": p.pod, "deleted": True}


class NodeParams(ActionParams):
    node: str = Field(..., pattern=DNS_LABEL)


@action("k8s.cordon_node", title="Cordon node", provider="kubernetes", category="containment",
        side_effects="external", risk="medium", params=NodeParams, integration_type="kubernetes",
        plan=lambda p: http_plan("PATCH", f"/api/v1/nodes/{p.node}", {"spec": {"unschedulable": True}}))
async def cordon_node(ctx: ActionContext, p: NodeParams) -> dict:
    """Stop new pods landing on a node that may be compromised (container escape)."""
    async with await _k8s(ctx, p) as c:
        r = await c.patch(f"/api/v1/nodes/{p.node}", json={"spec": {"unschedulable": True}},
                          headers={"Content-Type": "application/merge-patch+json"})
        await raise_for_status(r, "cordon node")
    return {"node": p.node, "unschedulable": True, "rollback": f"kubectl uncordon {p.node}"}


class BindingParams(ActionParams):
    kind: Literal["RoleBinding", "ClusterRoleBinding"] = "RoleBinding"
    name: str = Field(..., pattern=DNS_LABEL)
    namespace: Optional[str] = Field(None, pattern=DNS_LABEL)


def _binding_path(p: BindingParams) -> str:
    if p.kind == "ClusterRoleBinding":
        return f"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/{p.name}"
    if not p.namespace:
        raise ActionError("RoleBinding needs a namespace")
    return f"/apis/rbac.authorization.k8s.io/v1/namespaces/{p.namespace}/rolebindings/{p.name}"


@action("k8s.revoke_binding", title="Delete a RoleBinding / ClusterRoleBinding", provider="kubernetes",
        category="eradication", side_effects="external", risk="high", params=BindingParams,
        integration_type="kubernetes",
        plan=lambda p: http_plan("GET+DELETE", _binding_path(p), note="the binding is saved in the run output first"))
async def revoke_binding(ctx: ActionContext, p: BindingParams) -> dict:
    """Remove an RBAC grant (e.g. one binding system:anonymous). The object is saved so it can be re-applied."""
    path = _binding_path(p)
    async with await _k8s(ctx, p) as c:
        r = await c.get(path)
        if r.status_code == 404:
            return {"binding": p.name, "deleted": "already gone"}
        await raise_for_status(r, "read binding")
        saved = r.json()
        saved.get("metadata", {}).pop("managedFields", None)
        r = await c.delete(path)
        await raise_for_status(r, "delete binding")
    return {"binding": f"{p.kind}/{p.name}", "deleted": True, "saved_object": saved}


class EvidenceParams(PodParams):
    container: Optional[str] = Field(None, pattern=DNS_LABEL)
    tail_lines: int = Field(500, ge=1, le=5000)


@action("k8s.capture_pod_evidence", title="Capture pod spec + logs as evidence", provider="kubernetes",
        category="evidence", side_effects="external", risk="low", params=EvidenceParams,
        integration_type="kubernetes",
        plan=lambda p: {**http_plan("GET", f"/api/v1/namespaces/{p.namespace}/pods/{p.pod}"),
                        "then": http_plan("GET", f"/api/v1/namespaces/{p.namespace}/pods/{p.pod}/log"
                                                 f"?tailLines={p.tail_lines}&timestamps=true")})
async def capture_pod_evidence(ctx: ActionContext, p: EvidenceParams) -> dict:
    """Read-only: pod manifest (image digests, securityContext, node) and recent logs before anything is changed."""
    async with await _k8s(ctx, p) as c:
        r = await c.get(f"/api/v1/namespaces/{p.namespace}/pods/{p.pod}")
        await raise_for_status(r, "get pod")
        pod = r.json()
        params = {"tailLines": p.tail_lines, "timestamps": "true"}
        if p.container:
            params["container"] = p.container
        r = await c.get(f"/api/v1/namespaces/{p.namespace}/pods/{p.pod}/log", params=params)
        logs = r.text[-200_000:] if r.status_code < 400 else f"<logs unavailable: HTTP {r.status_code}>"
    pod.get("metadata", {}).pop("managedFields", None)
    statuses = pod.get("status", {}).get("containerStatuses") or []
    return {
        "namespace": p.namespace, "pod": p.pod, "node": pod.get("spec", {}).get("nodeName"),
        "images": [{"name": s.get("name"), "image": s.get("image"), "image_id": s.get("imageID")} for s in statuses],
        "service_account": pod.get("spec", {}).get("serviceAccountName"),
        "manifest": pod, "logs": logs,
    }
