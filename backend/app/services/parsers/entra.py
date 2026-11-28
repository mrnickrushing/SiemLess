"""Microsoft Entra ID (Azure AD) sign-in log parser.

Handles both shapes Microsoft publishes:
* Microsoft Graph ``signIn`` resource (``/auditLogs/signIns``)
* Azure Monitor diagnostic export (``category: SignInLogs`` with the
  sign-in in ``properties``), as streamed to Event Hubs / storage.
"""
from typing import Any

from app.services.parsers._util import parse_ts, valid_ip

_SIGNIN_CATEGORIES = {
    "SignInLogs", "NonInteractiveUserSignInLogs", "ServicePrincipalSignInLogs",
    "ManagedIdentitySignInLogs",
}
# Interrupts that are not credential failures
_MFA_INTERRUPTS = {50074, 50076, 50079, 500121}


def is_entra_signin(data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    if data.get("category") in _SIGNIN_CATEGORIES and isinstance(data.get("properties"), dict):
        return True
    return "userPrincipalName" in data and "status" in data and (
        "createdDateTime" in data or "appDisplayName" in data
    )


def parse_entra_signin(data: dict) -> dict:
    envelope = {}
    if isinstance(data.get("properties"), dict) and data.get("category") in _SIGNIN_CATEGORIES:
        envelope = {k: v for k, v in data.items() if k != "properties"}
        signin = {**data["properties"]}
    else:
        signin = dict(data)

    status = signin.get("status") or {}
    try:
        error_code = int(status.get("errorCode", envelope.get("resultType", 0)) or 0)
    except (TypeError, ValueError):
        error_code = -1
    location = signin.get("location") or {}
    coords = location.get("geoCoordinates") or {}
    upn = signin.get("userPrincipalName") or envelope.get("identity")
    app = signin.get("appDisplayName") or signin.get("resourceDisplayName")
    auth_req = signin.get("authenticationRequirement")

    if error_code == 0:
        action = "success"
    elif error_code in _MFA_INTERRUPTS:
        action = "mfa_required"
    else:
        action = "failed"

    risk = str(signin.get("riskLevelDuringSignIn") or signin.get("riskLevelAggregated") or "").lower()
    severity = "low"
    if risk == "high":
        severity = "high"
    elif risk == "medium" or action == "failed":
        severity = "medium"

    parsed_fields = {**envelope, **signin}
    parsed_fields.update({
        "ResultType": str(error_code),  # Log Analytics column name used by Sigma rules
        "error_code": error_code,
        "result_status": "Success" if error_code == 0 else "Failure",
        "failure_reason": status.get("failureReason"),
        "app": app,
        "auth_requirement": auth_req,
        "geo_lat": coords.get("latitude"),
        "geo_lon": coords.get("longitude"),
        "geo_city": location.get("city"),
        "geo_country": location.get("countryOrRegion"),
    })

    outcome = "succeeded" if action == "success" else f"failed ({error_code}: {status.get('failureReason') or 'n/a'})"
    return {
        "timestamp": parse_ts(signin.get("createdDateTime") or envelope.get("time")),
        "source_ip": valid_ip(signin.get("ipAddress") or envelope.get("callerIpAddress")),
        "hostname": "entra-id",
        "user": upn,
        "process": app,
        "action": action,
        "message": f"Sign-in to {app or 'unknown app'} by {upn} {outcome}",
        "severity": severity,
        "category": "authentication",
        "country": location.get("countryOrRegion"),
        "log_type": "entra_id",
        "parsed_fields": parsed_fields,
    }
