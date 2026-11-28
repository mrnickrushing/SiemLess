"""AWS CloudTrail record parser.

Accepts a single CloudTrail record (the objects inside a log file's
``Records`` array, an EventBridge ``detail``, or the ``CloudTrailEvent``
JSON string returned by ``lookup_events``).  The full record is kept in
``parsed_fields`` with its original field names so Sigma rules written for
CloudTrail (``eventSource``, ``userIdentity.type``,
``additionalEventData.MFAUsed``…) work unchanged.
"""
from typing import Any

from app.services.parsers._util import dig, parse_ts, valid_ip

_AUTH_EVENTS = {"ConsoleLogin", "GetSessionToken", "AssumeRole", "AssumeRoleWithSAML",
                "AssumeRoleWithWebIdentity", "GetFederationToken", "CheckMfa"}


def is_cloudtrail(data: Any) -> bool:
    return (
        isinstance(data, dict)
        and "eventSource" in data
        and "eventName" in data
        and ("eventVersion" in data or "awsRegion" in data or "userIdentity" in data)
    )


def _principal(ui: dict) -> str | None:
    if ui.get("type") == "Root":
        return "root"
    if ui.get("userName"):
        return ui["userName"]
    issuer = dig(ui, "sessionContext", "sessionIssuer", "userName")
    arn = ui.get("arn") or ""
    if ui.get("type") == "AssumedRole" and "/" in arn:
        # arn:aws:sts::123:assumed-role/RoleName/session-name
        parts = arn.split("/")
        return f"{parts[1]}/{parts[-1]}" if len(parts) >= 3 else (issuer or arn)
    if arn:
        return arn.rsplit("/", 1)[-1] if "/" in arn else arn
    return issuer or ui.get("principalId") or ui.get("invokedBy")


def parse_cloudtrail(record: dict) -> dict:
    ui = record.get("userIdentity") or {}
    event_name = record.get("eventName", "")
    event_source = record.get("eventSource", "")
    error_code = record.get("errorCode")
    response = record.get("responseElements") or {}
    extra = record.get("additionalEventData") or {}
    user = _principal(ui)

    if event_name == "ConsoleLogin":
        outcome = (response.get("ConsoleLogin") if isinstance(response, dict) else None) or ""
        action = "success" if outcome == "Success" and not error_code else "failed"
    else:
        action = "failed" if error_code else "success"

    category = "authentication" if event_name in _AUTH_EVENTS or event_source == "signin.amazonaws.com" else "cloud"

    severity = "low"
    if ui.get("type") == "Root":
        severity = "high"
    elif error_code and ("AccessDenied" in str(error_code) or "Unauthorized" in str(error_code)):
        severity = "medium"
    elif action == "failed" and category == "authentication":
        severity = "medium"

    account = record.get("recipientAccountId") or ui.get("accountId")
    message = f"{event_name} by {user or 'unknown'} via {event_source}"
    if error_code:
        detail = record.get("errorMessage")
        message += f" ({error_code}: {detail})" if detail else f" ({error_code})"

    parsed_fields = dict(record)
    parsed_fields.update({
        "event_name": event_name,
        "event_source": event_source,
        "aws_account": account,
        "aws_region": record.get("awsRegion"),
        "user_type": ui.get("type"),
        "user_arn": ui.get("arn"),
        "mfa_used": extra.get("MFAUsed") if isinstance(extra, dict) else None,
        "source_address": record.get("sourceIPAddress"),
    })

    return {
        "timestamp": parse_ts(record.get("eventTime")),
        "source_ip": valid_ip(record.get("sourceIPAddress")),
        "hostname": f"aws:{account}" if account else record.get("awsRegion"),
        "user": user,
        "process": event_source,
        "action": action,
        "message": message,
        "severity": severity,
        "category": category,
        "log_type": "cloudtrail",
        "parsed_fields": parsed_fields,
    }
