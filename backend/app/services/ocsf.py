"""
OCSF (Open Cybersecurity Schema Framework) 1.3 mapping for stored events.

SiemLess stores one normalised event model; this module renders any event as
an OCSF event, the schema used by Amazon Security Lake, AWS Security Hub and
a growing list of SIEMs and data lakes. Events are classified into an OCSF
class from their category, log type and parsed fields:

=================================  =====  ==================================
OCSF class                         uid    chosen when
=================================  =====  ==================================
Authentication                     3002   category ``authentication``
Account Change                     3001   identity changes (MFA reset, key created, user changes)
API Activity                       6003   cloud / control-plane API calls (CloudTrail, k8s audit)
Network Activity                   4001   category ``network`` / firewall
Process Activity                   1007   category ``process`` / process creation
File System Activity               1001   category ``file``
Base Event                         0      anything else
=================================  =====  ==================================

``type_uid`` is ``class_uid * 100 + activity_id`` as the spec requires.
Fields SiemLess has but OCSF has no slot for go into ``unmapped``.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

OCSF_VERSION = "1.3.0"

SEVERITY_ID = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
SEVERITY_NAME = {1: "Informational", 2: "Low", 3: "Medium", 4: "High", 5: "Critical", 0: "Unknown"}

CLASSES = {
    3002: ("Authentication", 3, "Identity & Access Management"),
    3001: ("Account Change", 3, "Identity & Access Management"),
    6003: ("API Activity", 6, "Application Activity"),
    4001: ("Network Activity", 4, "Network Activity"),
    1007: ("Process Activity", 1, "System Activity"),
    1001: ("File System Activity", 1, "System Activity"),
    0: ("Base Event", 0, "Uncategorized"),
}

_ACCOUNT_CHANGE_HINTS = (
    "createaccesskey", "createuser", "deleteuser", "attachuserpolicy", "attachrolepolicy",
    "putuserpolicy", "addusertogroup", "updateloginprofile", "deactivatemfadevice",
    "user.mfa.factor", "user.account", "user.lifecycle", "group.user_membership",
    "reset_factors", "password.reset", "add member to role",
)
_SUCCESS = {"success", "succeeded", "allowed", "allow", "accepted", "ok", "permitted"}
_FAILURE = {"failed", "failure", "denied", "deny", "blocked", "rejected", "dropped", "error"}


def _get(obj: Any, name: str, default=None):
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _event_name(pf: dict) -> str:
    return str(pf.get("eventName") or pf.get("eventType") or pf.get("verb") or pf.get("operationName") or "")


def classify(event: Any) -> int:
    category = (_get(event, "category") or "").lower()
    log_type = (_get(event, "log_type") or "").lower()
    pf = _get(event, "parsed_fields") or {}
    name = _event_name(pf).lower()
    if any(h in name for h in _ACCOUNT_CHANGE_HINTS):
        return 3001
    if category == "authentication":
        return 3002
    if log_type in ("cloudtrail", "k8s_audit", "kubernetes_audit") or category == "cloud":
        return 6003
    if category == "network" or log_type in ("iptables", "firewall", "cef"):
        return 4001
    if category == "process":
        return 1007
    if category == "file":
        return 1001
    return 0


def _status(action: str | None) -> tuple[int, str]:
    a = (action or "").lower()
    if a in _SUCCESS:
        return 1, "Success"
    if a in _FAILURE:
        return 2, "Failure"
    return 0, "Unknown"


def _activity(class_uid: int, event: Any) -> tuple[int, str]:
    action = (_get(event, "action") or "").lower()
    name = _event_name(_get(event, "parsed_fields") or {}).lower()
    if class_uid == 3002:
        if "logoff" in action or "logout" in action or "session.end" in name:
            return 2, "Logoff"
        return 1, "Logon"
    if class_uid == 6003:
        verb = name.split(":")[-1]
        for prefix, (aid, label) in (("create", (1, "Create")), ("put", (1, "Create")), ("get", (2, "Read")),
                                     ("list", (2, "Read")), ("describe", (2, "Read")), ("watch", (2, "Read")),
                                     ("update", (3, "Update")), ("patch", (3, "Update")),
                                     ("modify", (3, "Update")), ("delete", (4, "Delete")),
                                     ("remove", (4, "Delete"))):
            if verb.startswith(prefix):
                return aid, label
        return 99, "Other"
    if class_uid == 4001:
        if action in ("blocked", "denied", "dropped", "deny", "rejected"):
            return 5, "Refuse"
        return 6, "Traffic"
    if class_uid == 1007:
        return 1, "Launch"
    if class_uid == 3001:
        if ("mfa" in name or "factor" in name) and any(k in name for k in ("deactivate", "reset", "delete")):
            return 11, "MFA Factor Disable"
        if "attach" in name and "policy" in name or name.startswith("put") and "policy" in name:
            return 7, "Attach Policy"
        if "password" in name or "loginprofile" in name:
            return 3, "Password Change"
        if name.startswith("create") or "createuser" in name or "createaccesskey" in name:
            return 1, "Create"
        if "delete" in name:
            return 6, "Delete"
        return 99, "Other"
    return 0, "Unknown"


def _endpoint(ip, port=None, hostname=None) -> dict | None:
    out = {k: v for k, v in (("ip", ip), ("port", port), ("hostname", hostname)) if v not in (None, "")}
    return out or None


def _epoch_ms(ts) -> int | None:
    if isinstance(ts, datetime):
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        return int(ts.timestamp() * 1000)
    return None


def to_ocsf(event: Any) -> dict:
    """Render a SecurityEvent (ORM object or dict) as an OCSF 1.3 event."""
    class_uid = classify(event)
    class_name, category_uid, category_name = CLASSES[class_uid]
    activity_id, activity_name = _activity(class_uid, event)
    severity_id = SEVERITY_ID.get((_get(event, "severity") or "").lower(), 0)
    status_id, status = _status(_get(event, "action"))
    user = _get(event, "user")
    hostname = _get(event, "hostname")
    pf = _get(event, "parsed_fields") or {}

    out: dict[str, Any] = {
        "class_uid": class_uid,
        "class_name": class_name,
        "category_uid": category_uid,
        "category_name": category_name,
        "activity_id": activity_id,
        "activity_name": activity_name,
        "type_uid": class_uid * 100 + activity_id,
        "type_name": f"{class_name}: {activity_name}",
        "severity_id": severity_id,
        "severity": SEVERITY_NAME[severity_id],
        "status_id": status_id,
        "status": status,
        "time": _epoch_ms(_get(event, "timestamp")),
        "message": _get(event, "message"),
        "metadata": {
            "version": OCSF_VERSION,
            "uid": str(_get(event, "id")) if _get(event, "id") else None,
            "product": {"name": "SiemLess", "vendor_name": "SiemLess"},
            "log_name": _get(event, "log_type"),
            "log_provider": _get(event, "log_source"),
            "logged_time": _epoch_ms(_get(event, "received_at")),
        },
        "src_endpoint": _endpoint(_get(event, "source_ip"), _get(event, "source_port")),
        "dst_endpoint": _endpoint(_get(event, "destination_ip"), _get(event, "destination_port")),
        "device": {"hostname": hostname} if hostname else None,
        "raw_data": _get(event, "raw_log"),
    }
    if user:
        if class_uid == 3002:
            out["user"] = {"name": user}
        else:
            out["actor"] = {"user": {"name": user}}
    if class_uid == 6003:
        out["api"] = {"operation": _event_name(pf) or None,
                      "service": {"name": pf.get("eventSource") or (pf.get("objectRef") or {}).get("resource")}}
        out["cloud"] = {"provider": "AWS" if (_get(event, "log_type") or "") == "cloudtrail" else "Kubernetes",
                        "region": pf.get("awsRegion")}
    if class_uid == 1007 and _get(event, "process"):
        out["process"] = {"name": _get(event, "process")}
    country = _get(event, "country")
    if country and out.get("src_endpoint"):
        out["src_endpoint"]["location"] = {"country": country}
    unmapped = {k: v for k, v in (("category", _get(event, "category")), ("tags", _get(event, "tags")),
                                  ("risk_score", _get(event, "risk_score"))) if v not in (None, [], "")}
    if unmapped:
        out["unmapped"] = unmapped
    return {k: v for k, v in out.items() if v is not None}
