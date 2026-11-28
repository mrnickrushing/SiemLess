"""Kubernetes API-server audit event parser (``audit.k8s.io/v1`` Event)."""
from typing import Any

from app.services.parsers._util import dig, parse_ts, valid_ip


def is_k8s_audit(data: Any) -> bool:
    return (
        isinstance(data, dict)
        and data.get("kind") == "Event"
        and str(data.get("apiVersion", "")).startswith("audit.k8s.io")
    )


def parse_k8s_audit(event: dict) -> dict:
    obj = event.get("objectRef") or {}
    user = dig(event, "user", "username")
    code = dig(event, "responseStatus", "code")
    decision = (event.get("annotations") or {}).get("authorization.k8s.io/decision")
    verb = event.get("verb", "")
    resource = obj.get("resource", "")
    sub = obj.get("subresource")
    ns = obj.get("namespace")
    name = obj.get("name")

    if decision == "forbid" or code in (401, 403):
        action = "deny"
    elif isinstance(code, int) and code >= 400:
        action = "failed"
    else:
        action = "success"

    severity = "low"
    if action == "deny":
        severity = "medium"
    if sub in ("exec", "attach") or (user or "").startswith("system:anonymous"):
        severity = "medium" if action != "success" else "high"

    target = "/".join(p for p in (resource, name) if p) + (f"/{sub}" if sub else "")
    where = f" in {ns}" if ns else ""
    source_ips = event.get("sourceIPs") or []

    parsed_fields = dict(event)
    parsed_fields.update({
        "verb": verb,
        "resource": resource,
        "subresource": sub,
        "namespace": ns,
        "object_name": name,
        "response_code": code,
        "decision": decision,
        "groups": dig(event, "user", "groups"),
    })

    return {
        "timestamp": parse_ts(event.get("requestReceivedTimestamp") or event.get("stageTimestamp")),
        "source_ip": valid_ip(source_ips[0]) if source_ips else None,
        "hostname": "kubernetes",
        "user": user,
        "process": event.get("userAgent", "")[:255] or None,
        "action": action,
        "message": f"{verb} {target or event.get('requestURI', '')}{where} by {user} -> {code}",
        "severity": severity,
        "category": "kubernetes",
        "log_type": "k8s_audit",
        "parsed_fields": parsed_fields,
    }
